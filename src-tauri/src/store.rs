//! Penyimpanan profil di `%APPDATA%\SplitForti\profiles.json`.
//!
//! - Penulisan atomik: tulis `profiles.json.tmp`, `flush` + `sync_all`, lalu
//!   `rename` menimpa berkas lama.
//! - Berkas JSON rusak dicadangkan ke `profiles.json.bak` dan aplikasi mulai
//!   dengan daftar kosong disertai peringatan.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::{AllowlistPreview, VpnProfile};

pub const PROFILE_FILE_VERSION: u32 = 1;

fn default_version() -> u32 {
    PROFILE_FILE_VERSION
}

/// Allowlist global yang disimpan bersama profil di `profiles.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct AllowlistFile {
    #[serde(default)]
    routes: Vec<String>,
    #[serde(default)]
    domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfileFile {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    allowlist: AllowlistFile,
    #[serde(default)]
    profiles: Vec<VpnProfile>,
}

/// Kumpulan profil dan allowlist global yang tersinkron dengan berkas JSON.
#[derive(Debug, Clone)]
pub struct ProfileStore {
    path: PathBuf,
    profiles: Vec<VpnProfile>,
    allowlist: AllowlistFile,
}

impl ProfileStore {
    /// Muat profil dari `path`.
    ///
    /// Mengembalikan store dan daftar peringatan (mis. berkas rusak yang sudah
    /// dicadangkan). Berkas yang belum ada bukan error.
    pub fn load(path: impl Into<PathBuf>) -> (Self, Vec<String>) {
        let path = path.into();
        let mut warnings: Vec<String> = Vec::new();
        let mut store = Self {
            path: path.clone(),
            profiles: Vec::new(),
            allowlist: AllowlistFile::default(),
        };

        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return (store, warnings),
            Err(e) => {
                warnings.push(format!(
                    "Gagal membaca berkas profil '{}': {e}",
                    path.display()
                ));
                return (store, warnings);
            }
        };

        let parse_result: Result<ProfileFile, String> = serde_json::from_slice(&bytes)
            .map_err(|e| format!("JSON tidak valid: {e}"))
            .and_then(|file: ProfileFile| -> Result<ProfileFile, String> {
                if file.version != PROFILE_FILE_VERSION {
                    Err(format!(
                        "versi berkas {} tidak didukung (didukung: {PROFILE_FILE_VERSION})",
                        file.version
                    ))
                } else {
                    Ok(file)
                }
            });

        match parse_result {
            Ok(file) => {
                // Migrasi berkas lama: allowlist per-profil digabung ke allowlist
                // global lalu field per-profil dikosongkan.
                let mut profiles = file.profiles;
                let mut allowlist = file.allowlist;
                let mut migrated = false;
                for profile in &mut profiles {
                    let routes = std::mem::take(&mut profile.split_routes);
                    for route in routes {
                        migrated = true;
                        if !allowlist.routes.contains(&route) {
                            allowlist.routes.push(route);
                        }
                    }
                    let domains = std::mem::take(&mut profile.internal_domains);
                    for domain in domains {
                        migrated = true;
                        if !allowlist.domains.contains(&domain) {
                            allowlist.domains.push(domain);
                        }
                    }
                }
                let order_migrated = assign_missing_orders(&mut profiles);
                sort_profiles(&mut profiles);
                store.profiles = profiles;
                store.allowlist = allowlist;
                if migrated || order_migrated {
                    if let Err(e) = store.persist(&store.profiles) {
                        warnings.push(format!(
                            "Gagal menyimpan migrasi profil ke '{}': {e}",
                            path.display()
                        ));
                    }
                }
            }
            Err(reason) => {
                let backup = backup_path(&path);
                let backup_note = match fs::copy(&path, &backup) {
                    Ok(_) => format!("dicadangkan ke '{}'", backup.display()),
                    Err(e) => format!("gagal mencadangkan ke '{}': {e}", backup.display()),
                };
                warnings.push(format!(
                    "Berkas profil '{}' rusak ({reason}); {backup_note}. Daftar profil dimulai kosong.",
                    path.display()
                ));
            }
        }
        (store, warnings)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn backup_path(&self) -> PathBuf {
        backup_path(&self.path)
    }

    pub fn profiles(&self) -> &[VpnProfile] {
        &self.profiles
    }

    /// Allowlist global dalam bentuk kanonik.
    pub fn allowlist(&self) -> AllowlistPreview {
        AllowlistPreview::from_lists(self.allowlist.routes.clone(), self.allowlist.domains.clone())
    }

    /// Ganti allowlist global dan simpan atomik. Bila penyimpanan gagal, state
    /// memori tidak berubah.
    pub fn set_allowlist(&mut self, routes: Vec<String>, domains: Vec<String>) -> Result<(), String> {
        let next = AllowlistFile { routes, domains };
        self.persist_with(&self.profiles, &next)?;
        self.allowlist = next;
        Ok(())
    }

    /// Tambahkan entri allowlist hasil impor (tanpa duplikat) lalu simpan.
    pub fn merge_allowlist(&mut self, routes: &[String], domains: &[String]) -> Result<(), String> {
        let mut next = self.allowlist.clone();
        let mut changed = false;
        for route in routes {
            if !next.routes.contains(route) {
                next.routes.push(route.clone());
                changed = true;
            }
        }
        for domain in domains {
            if !next.domains.contains(domain) {
                next.domains.push(domain.clone());
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        self.persist_with(&self.profiles, &next)?;
        self.allowlist = next;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&VpnProfile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    /// Ganti seluruh profil dan allowlist global (dipakai impor backup mode
    /// replace) lalu simpan atomik. Bila penyimpanan gagal, state memori tidak
    /// berubah.
    pub fn replace_all(
        &mut self,
        mut profiles: Vec<VpnProfile>,
        routes: Vec<String>,
        domains: Vec<String>,
    ) -> Result<(), String> {
        assign_missing_orders(&mut profiles);
        sort_profiles(&mut profiles);
        let next_allowlist = AllowlistFile { routes, domains };
        self.persist_with(&profiles, &next_allowlist)?;
        self.profiles = profiles;
        self.allowlist = next_allowlist;
        Ok(())
    }

    /// Tambah/perbarui banyak profil sekaligus dan gabungkan entri allowlist
    /// global hasil impor dalam satu penulisan atomik.
    pub fn upsert_many_with_allowlist(
        &mut self,
        profiles: Vec<VpnProfile>,
        routes: &[String],
        domains: &[String],
    ) -> Result<Vec<VpnProfile>, String> {
        let mut next_profiles = self.profiles.clone();
        let mut saved = Vec::with_capacity(profiles.len());
        for mut profile in profiles {
            if profile.id.trim().is_empty() {
                profile.id = Uuid::new_v4().to_string();
            }
            if let Some(existing) = next_profiles.iter_mut().find(|p| p.id == profile.id) {
                if profile.order <= 0 {
                    profile.order = existing.order;
                }
                if profile.last_used_at.is_none() {
                    profile.last_used_at = existing.last_used_at;
                }
                *existing = profile.clone();
            } else {
                if profile.order <= 0 {
                    profile.order = next_order(&next_profiles);
                }
                next_profiles.push(profile.clone());
            }
            saved.push(profile);
        }
        sort_profiles(&mut next_profiles);
        let mut next_allowlist = self.allowlist.clone();
        for route in routes {
            if !next_allowlist.routes.contains(route) {
                next_allowlist.routes.push(route.clone());
            }
        }
        for domain in domains {
            if !next_allowlist.domains.contains(domain) {
                next_allowlist.domains.push(domain.clone());
            }
        }
        self.persist_with(&next_profiles, &next_allowlist)?;
        self.profiles = next_profiles;
        self.allowlist = next_allowlist;
        Ok(saved)
    }

    /// Tambah profil baru (ID kosong → UUID baru) atau perbarui yang sudah ada,
    /// lalu simpan atomik. Bila penyimpanan gagal, state memori tidak berubah.
    pub fn upsert(&mut self, mut profile: VpnProfile) -> Result<VpnProfile, String> {
        if profile.id.trim().is_empty() {
            profile.id = Uuid::new_v4().to_string();
        }
        let mut next = self.profiles.clone();
        if let Some(existing) = next.iter_mut().find(|p| p.id == profile.id) {
            if profile.order <= 0 {
                profile.order = existing.order;
            }
            if profile.last_used_at.is_none() {
                profile.last_used_at = existing.last_used_at;
            }
            *existing = profile.clone();
        } else {
            if profile.order <= 0 {
                profile.order = next_order(&next);
            }
            next.push(profile.clone());
        }
        sort_profiles(&mut next);
        self.persist(&next)?;
        self.profiles = next;
        Ok(profile)
    }

    /// Perbarui waktu terakhir profil dipakai (Unix ms) lalu simpan atomik.
    /// Mengembalikan `true` bila profil ditemukan.
    pub fn touch_last_used(&mut self, id: &str, timestamp_ms: i64) -> Result<bool, String> {
        let mut next = self.profiles.clone();
        let Some(profile) = next.iter_mut().find(|p| p.id == id) else {
            return Ok(false);
        };
        if profile
            .last_used_at
            .map_or(false, |previous| previous >= timestamp_ms)
        {
            return Ok(true);
        }
        profile.last_used_at = Some(timestamp_ms);
        self.persist(&next)?;
        self.profiles = next;
        Ok(true)
    }

    /// Hapus profil berdasarkan ID. Mengembalikan `true` bila ada yang dihapus.
    /// Bila penyimpanan gagal, state memori tidak berubah.
    pub fn delete(&mut self, id: &str) -> Result<bool, String> {
        let next: Vec<VpnProfile> = self
            .profiles
            .iter()
            .filter(|p| p.id != id)
            .cloned()
            .collect();
        if next.len() == self.profiles.len() {
            return Ok(false);
        }
        self.persist(&next)?;
        self.profiles = next;
        Ok(true)
    }

    /// Simpan ulang seluruh profil saat ini.
    pub fn save(&self) -> Result<(), String> {
        self.persist(&self.profiles)
    }

    fn persist(&self, profiles: &[VpnProfile]) -> Result<(), String> {
        self.persist_with(profiles, &self.allowlist)
    }

    fn persist_with(&self, profiles: &[VpnProfile], allowlist: &AllowlistFile) -> Result<(), String> {
        let file = ProfileFile {
            version: PROFILE_FILE_VERSION,
            allowlist: allowlist.clone(),
            profiles: profiles.to_vec(),
        };
        let mut bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| format!("Gagal menserialisasi profil: {e}"))?;
        bytes.push(b'\n');
        atomic_write(&self.path, &bytes)
    }
}

fn next_order(profiles: &[VpnProfile]) -> i64 {
    profiles
        .iter()
        .map(|p| p.order)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

/// Profil lama tanpa field `order` (0) diberi urutan berurutan sesuai posisi
/// di berkas agar urutan kustom tetap stabil setelah restart.
fn assign_missing_orders(profiles: &mut [VpnProfile]) -> bool {
    let mut next = profiles
        .iter()
        .map(|p| p.order)
        .filter(|o| *o > 0)
        .max()
        .unwrap_or(0);
    let mut changed = false;
    for profile in profiles.iter_mut() {
        if profile.order <= 0 {
            next = next.saturating_add(1);
            profile.order = next;
            changed = true;
        }
    }
    changed
}

fn sort_profiles(profiles: &mut [VpnProfile]) {
    profiles.sort_by(|a, b| {
        a.order
            .cmp(&b.order)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn backup_path(path: &Path) -> PathBuf {
    with_suffix(path, ".bak")
}

fn temp_path(path: &Path) -> PathBuf {
    with_suffix(path, ".tmp")
}

/// Tulis berkas secara atomik: temp → flush → sync_all → rename.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Gagal membuat direktori '{}': {e}",
                    parent.display()
                )
            })?;
        }
    }
    let tmp = temp_path(path);

    let write_result: io::Result<()> = (|| {
        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Gagal menulis berkas sementara '{}': {e}",
            tmp.display()
        ));
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Gagal memindahkan berkas profil ke '{}': {e}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::VpnProfile;
    use tempfile::tempdir;

    fn sample(name: &str) -> VpnProfile {
        VpnProfile {
            id: String::new(),
            name: name.to_string(),
            gateway: "vpn.example.com:10443".into(),
            username: "alice".into(),
            ..VpnProfile::default()
        }
    }

    #[test]
    fn missing_file_starts_empty_without_warning() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("SplitForti").join("profiles.json");
        let (store, warnings) = ProfileStore::load(&path);
        assert!(store.profiles().is_empty());
        assert!(warnings.is_empty());
        assert_eq!(store.path(), path);
    }

    #[test]
    fn save_creates_file_and_round_trips_atomic() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nested").join("profiles.json");
        let (mut store, warnings) = ProfileStore::load(&path);
        assert!(warnings.is_empty());

        let saved = store.upsert(sample("Kantor")).unwrap();
        assert!(!saved.id.is_empty());
        assert_eq!(store.profiles().len(), 1);
        assert!(path.exists());
        assert!(!temp_path(&path).exists());

        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"version\": 1"));
        assert!(!text.to_lowercase().contains("password"));

        let (reloaded, warnings) = ProfileStore::load(&path);
        assert!(warnings.is_empty());
        assert_eq!(reloaded.profiles(), store.profiles());
        assert_eq!(reloaded.get(&saved.id).unwrap().name, "Kantor");

        // Simpan ulang menimpa berkas lama tanpa sisa .tmp.
        let mut updated = saved.clone();
        updated.name = "Kantor Baru".into();
        let saved2 = reloaded_upsert(&path, updated);
        assert_eq!(saved2.id, saved.id);
        let (again, _) = ProfileStore::load(&path);
        assert_eq!(again.profiles().len(), 1);
        assert_eq!(again.profiles()[0].name, "Kantor Baru");
        assert!(!temp_path(&path).exists());
    }

    fn reloaded_upsert(path: &Path, profile: VpnProfile) -> VpnProfile {
        let (mut store, _) = ProfileStore::load(path);
        store.upsert(profile).unwrap()
    }

    #[test]
    fn delete_removes_profile_and_persists() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let (mut store, _) = ProfileStore::load(&path);
        let a = store.upsert(sample("A")).unwrap();
        let b = store.upsert(sample("B")).unwrap();

        assert!(store.delete(&a.id).unwrap());
        assert!(!store.delete(&a.id).unwrap());
        assert_eq!(store.profiles().len(), 1);
        assert!(store.get(&a.id).is_none());
        assert!(store.get(&b.id).is_some());

        let (reloaded, _) = ProfileStore::load(&path);
        assert_eq!(reloaded.profiles().len(), 1);
        assert_eq!(reloaded.profiles()[0].id, b.id);
    }

    #[test]
    fn corrupt_json_is_backed_up_and_starts_empty() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        fs::write(&path, b"{ ini bukan json").unwrap();

        let (store, warnings) = ProfileStore::load(&path);
        assert!(store.profiles().is_empty());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("rusak"), "{:?}", warnings);
        let backup = backup_path(&path);
        assert!(backup.exists());
        assert_eq!(fs::read(&backup).unwrap(), b"{ ini bukan json");
    }

    #[test]
    fn unknown_version_is_backed_up_as_corrupt() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        fs::write(&path, br#"{"version": 99, "profiles": []}"#).unwrap();
        let (store, warnings) = ProfileStore::load(&path);
        assert!(store.profiles().is_empty());
        assert!(warnings[0].contains("versi"), "{:?}", warnings);
        assert!(backup_path(&path).exists());
    }

    #[test]
    fn failed_persist_does_not_change_memory_state() {
        let dir = tempdir().unwrap();
        // Jadikan parent path sebuah FILE sehingga create_dir_all gagal.
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"x").unwrap();
        let bad_path = blocker.join("profiles.json");

        let (mut store, _) = ProfileStore::load(&bad_path);
        let err = store.upsert(sample("Gagal")).unwrap_err();
        assert!(err.contains("Gagal"), "{err}");
        assert!(store.profiles().is_empty());
        assert!(!store.delete("apa-saja").unwrap());
    }

    #[test]
    fn missing_version_field_defaults_to_v1() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        fs::write(&path, br#"{"profiles": []}"#).unwrap();
        let (store, warnings) = ProfileStore::load(&path);
        assert!(store.profiles().is_empty());
        assert!(warnings.is_empty());
    }

    #[test]
    fn legacy_per_profile_allowlist_is_migrated_to_global() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        fs::write(
            &path,
            br#"{
  "version": 1,
  "profiles": [
    {"name": "A", "gateway": "a.example.com:443", "split_routes": ["10.0.0.0/8"], "internal_domains": [".corp.local"]},
    {"name": "B", "gateway": "b.example.com:443", "split_routes": ["10.0.0.0/8", "192.168.0.0/16"], "internal_domains": ["gitlab.corp.local"]}
  ]
}"#,
        )
        .unwrap();
        let (store, warnings) = ProfileStore::load(&path);
        assert!(warnings.is_empty(), "{warnings:?}");
        let allowlist = store.allowlist();
        assert_eq!(
            allowlist.routes,
            vec!["10.0.0.0/8", "192.168.0.0/16"]
        );
        assert_eq!(
            allowlist.domains,
            vec![".corp.local", "gitlab.corp.local"]
        );
        assert!(store
            .profiles()
            .iter()
            .all(|p| p.split_routes.is_empty() && p.internal_domains.is_empty()));

        // Berkas di disk sudah ditulis ulang dalam bentuk global.
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("\"split_routes\""), "{text}");
        assert!(!text.contains("\"internal_domains\""), "{text}");
        let (reloaded, warnings) = ProfileStore::load(&path);
        assert!(warnings.is_empty());
        assert_eq!(reloaded.allowlist(), allowlist);
    }

    #[test]
    fn legacy_profiles_without_metadata_load_with_stable_order() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        fs::write(
            &path,
            br#"{
  "version": 1,
  "profiles": [
    {"name": "Lama A", "gateway": "a.example.com:443", "username": "alice"},
    {"name": "Lama B", "gateway": "b.example.com:443", "username": "bob"}
  ]
}"#,
        )
        .unwrap();
        let (store, warnings) = ProfileStore::load(&path);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(store.profiles().len(), 2);
        assert_eq!(store.profiles()[0].name, "Lama A");
        assert_eq!(store.profiles()[0].order, 1);
        assert_eq!(store.profiles()[0].group, None);
        assert!(store.profiles()[0].tags.is_empty());
        assert_eq!(store.profiles()[0].last_used_at, None);
        assert_eq!(store.profiles()[1].name, "Lama B");
        assert_eq!(store.profiles()[1].order, 2);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"order\": 1"), "{text}");
        let (reloaded, warnings) = ProfileStore::load(&path);
        assert!(warnings.is_empty());
        assert_eq!(reloaded.profiles(), store.profiles());
    }

    #[test]
    fn metadata_order_and_last_used_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let (mut store, _) = ProfileStore::load(&path);
        let mut second = sample("Beta");
        second.group = Some("Cabang".into());
        second.tags = vec!["produksi".into(), "vpn".into()];
        second.order = 2;
        let second = store.upsert(second).unwrap();
        let mut first = sample("Alpha");
        first.order = 1;
        let first = store.upsert(first).unwrap();
        assert_eq!(store.profiles()[0].id, first.id);
        assert_eq!(store.profiles()[1].id, second.id);

        assert!(store.touch_last_used(&first.id, 1_700_000_000_000).unwrap());
        assert!(!store.touch_last_used("tidak-ada", 1).unwrap());
        let (reloaded, warnings) = ProfileStore::load(&path);
        assert!(warnings.is_empty());
        assert_eq!(reloaded.profiles()[0].group.as_deref(), None);
        let beta = reloaded.get(&second.id).unwrap();
        assert_eq!(beta.group.as_deref(), Some("Cabang"));
        assert_eq!(beta.tags, vec!["produksi", "vpn"]);
        assert_eq!(beta.order, 2);
        assert_eq!(
            reloaded.get(&first.id).unwrap().last_used_at,
            Some(1_700_000_000_000)
        );

        // Update tanpa last_used_at/order tidak menghapus metadata lama.
        let mut edited = beta.clone();
        edited.name = "Beta Baru".into();
        edited.order = 0;
        edited.last_used_at = None;
        let saved = reloaded_upsert(&path, edited);
        assert_eq!(saved.order, 2);
        let (again, _) = ProfileStore::load(&path);
        let beta = again.get(&second.id).unwrap();
        assert_eq!(beta.name, "Beta Baru");
        assert_eq!(beta.group.as_deref(), Some("Cabang"));
    }

    #[test]
    fn set_and_merge_global_allowlist_persist_atomically() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let (mut store, _) = ProfileStore::load(&path);
        store
            .set_allowlist(vec!["10.0.0.0/8".into()], vec![".corp.local".into()])
            .unwrap();
        assert_eq!(
            store.allowlist(),
            AllowlistPreview::from_lists(
                vec!["10.0.0.0/8".into()],
                vec![".corp.local".into()]
            )
        );
        store
            .merge_allowlist(
                &["10.0.0.0/8".into(), "192.168.0.0/16".into()],
                &["gitlab.corp.local".into()],
            )
            .unwrap();
        assert_eq!(
            store.allowlist().routes,
            vec!["10.0.0.0/8", "192.168.0.0/16"]
        );
        assert_eq!(
            store.allowlist().domains,
            vec![".corp.local", "gitlab.corp.local"]
        );
        let (reloaded, _) = ProfileStore::load(&path);
        assert_eq!(reloaded.allowlist(), store.allowlist());

        // upsert_many_with_allowlist menyimpan profil + allowlist dalam satu langkah.
        let saved = store
            .upsert_many_with_allowlist(
                vec![sample("Satu"), sample("Dua")],
                &["172.16.0.0/12".into()],
                &[".bar.local".into()],
            )
            .unwrap();
        assert_eq!(saved.len(), 2);
        assert_ne!(saved[0].id, saved[1].id);
        let (reloaded, _) = ProfileStore::load(&path);
        assert_eq!(reloaded.profiles().len(), 2);
        assert!(reloaded
            .allowlist()
            .routes
            .contains(&"172.16.0.0/12".to_string()));
        assert!(reloaded
            .allowlist()
            .domains
            .contains(&".bar.local".to_string()));
    }
}
