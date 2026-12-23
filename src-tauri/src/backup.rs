//! Backup dan restore konfigurasi SplitForti.
//!
//! Berkas backup JSON berversi berisi profil, allowlist global, dan preferensi
//! aplikasi yang relevan. Password, secret TOTP, token, `last_profile_id`, dan
//! isi Credential Manager tidak pernah diekspor.
//!
//! Modul ini murni (tanpa state Tauri) agar mudah diuji; `app` memakai fungsi
//! di sini untuk perintah ekspor, pratinjau, dan impor.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::allowlist::{normalize_allowlist_lists, normalize_profile};
use crate::models::{AllowlistPreview, AppSettings, VpnProfile};
use crate::settings::validate_settings;
use crate::store::atomic_write;

pub const BACKUP_FORMAT: &str = "splitforti-backup";
pub const BACKUP_VERSION: u32 = 1;

/// Preferensi aplikasi yang disertakan dalam backup. `last_profile_id` sengaja
/// tidak disertakan karena merupakan state runtime yang terikat pada profil
/// lokal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupSettings {
    pub language: Option<String>,
    pub start_with_windows: bool,
    pub start_minimized: bool,
    pub auto_check_updates: bool,
    pub close_to_tray: bool,
    pub notifications_enabled: bool,
    pub auto_reconnect: bool,
    pub auto_connect: bool,
}

impl Default for BackupSettings {
    fn default() -> Self {
        Self::from(&AppSettings::default())
    }
}

impl From<&AppSettings> for BackupSettings {
    fn from(settings: &AppSettings) -> Self {
        Self {
            language: settings.language.clone(),
            start_with_windows: settings.start_with_windows,
            start_minimized: settings.start_minimized,
            auto_check_updates: settings.auto_check_updates,
            close_to_tray: settings.close_to_tray,
            notifications_enabled: settings.notifications_enabled,
            auto_reconnect: settings.auto_reconnect,
            auto_connect: settings.auto_connect,
        }
    }
}

impl BackupSettings {
    pub fn to_app_settings(&self, last_profile_id: Option<String>) -> AppSettings {
        AppSettings {
            language: self.language.clone(),
            start_with_windows: self.start_with_windows,
            start_minimized: self.start_minimized,
            auto_check_updates: self.auto_check_updates,
            close_to_tray: self.close_to_tray,
            notifications_enabled: self.notifications_enabled,
            auto_reconnect: self.auto_reconnect,
            auto_connect: self.auto_connect,
            last_profile_id,
        }
    }
}

pub fn settings_with_last_id(settings: &AppSettings, last_profile_id: Option<String>) -> AppSettings {
    let mut next = settings.clone();
    next.last_profile_id = last_profile_id;
    next
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupAllowlist {
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
}

/// Dokumen backup yang ditulis ke berkas JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupFile {
    pub format: String,
    pub version: u32,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub exported_at_ms: u64,
    #[serde(default)]
    pub allowlist: BackupAllowlist,
    #[serde(default)]
    pub profiles: Vec<VpnProfile>,
    #[serde(default)]
    pub settings: BackupSettings,
}

/// Hasil perintah ekspor: nama berkas, isi JSON, dan salinan di folder backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupExport {
    pub filename: String,
    pub content: String,
    pub saved_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackupImportMode {
    Merge,
    Replace,
}

impl BackupImportMode {
    pub fn as_str(self) -> &'static str {
        match self {
            BackupImportMode::Merge => "merge",
            BackupImportMode::Replace => "replace",
        }
    }
}

/// Hasil parsing backup sebelum diterapkan ke state aplikasi.
#[derive(Debug, Clone)]
pub struct ParsedBackup {
    pub version: u32,
    pub app_version: String,
    pub exported_at_ms: u64,
    pub profiles: Vec<VpnProfile>,
    pub routes: Vec<String>,
    pub domains: Vec<String>,
    pub settings: Option<AppSettings>,
    pub skipped: Vec<String>,
    pub raw_profile_count: usize,
}

/// Rencana impor yang dihitung terhadap data yang sedang aktif.
#[derive(Debug, Clone)]
pub struct ImportPlan {
    pub mode: BackupImportMode,
    pub added: usize,
    pub updated: usize,
    pub skipped: Vec<String>,
    pub profiles_to_save: Vec<VpnProfile>,
    pub final_profiles: Vec<VpnProfile>,
    pub incoming_routes: Vec<String>,
    pub incoming_domains: Vec<String>,
    pub routes: Vec<String>,
    pub domains: Vec<String>,
    pub settings: Option<AppSettings>,
    pub profile_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPreview {
    pub version: u32,
    pub app_version: String,
    pub exported_at_ms: u64,
    pub added_profiles: usize,
    pub updated_profiles: usize,
    pub route_count: usize,
    pub domain_count: usize,
    pub has_settings: bool,
    pub settings_language: Option<String>,
    pub profile_names: Vec<String>,
    pub skipped: Vec<String>,
    pub total_profiles_after: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupImportResult {
    pub mode: BackupImportMode,
    pub added_profiles: usize,
    pub updated_profiles: usize,
    pub skipped_count: usize,
    pub skipped: Vec<String>,
    pub total_profiles: usize,
    pub route_count: usize,
    pub domain_count: usize,
    pub settings_applied: bool,
    pub backup_files: Vec<String>,
}

fn sanitize_profile(profile: &VpnProfile) -> VpnProfile {
    let mut copy = profile.clone();
    copy.split_routes.clear();
    copy.internal_domains.clear();
    copy
}

pub fn build_backup(
    profiles: &[VpnProfile],
    allowlist: &AllowlistPreview,
    settings: &AppSettings,
    app_version: &str,
    exported_at_ms: u64,
) -> BackupFile {
    BackupFile {
        format: BACKUP_FORMAT.to_string(),
        version: BACKUP_VERSION,
        app_version: app_version.to_string(),
        exported_at_ms,
        allowlist: BackupAllowlist {
            routes: allowlist.routes.clone(),
            domains: allowlist.domains.clone(),
        },
        profiles: profiles.iter().map(sanitize_profile).collect(),
        settings: BackupSettings::from(settings),
    }
}

pub fn serialize_backup(file: &BackupFile) -> Result<String, String> {
    let mut text = serde_json::to_string_pretty(file)
        .map_err(|e| format!("Gagal menserialisasi backup: {e}"))?;
    text.push('\n');
    Ok(text)
}

fn profile_signature(profile: &VpnProfile) -> String {
    format!(
        "{}\u{1f}{}\u{1f}{}",
        profile.name.trim().to_lowercase(),
        profile.gateway.trim().to_lowercase(),
        profile.username.trim().to_lowercase()
    )
}

fn format_profile_issue(index: usize, name: Option<&str>, reason: &str) -> String {
    match name.map(str::trim).filter(|n| !n.is_empty()) {
        Some(name) => format!("Profil #{index} ('{name}'): {reason}"),
        None => format!("Profil #{index}: {reason}"),
    }
}

fn string_list_field(
    map: &serde_json::Map<String, Value>,
    key: &str,
    path: &str,
    skipped: &mut Vec<String>,
) -> Result<Vec<String>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                match item.as_str() {
                    Some(text) => out.push(text.to_string()),
                    None => skipped.push(format!(
                        "Allowlist {path}: entri #{} dilewati (harus berupa teks).",
                        idx + 1
                    )),
                }
            }
            Ok(out)
        }
        Some(_) => Err(format!(
            "Skema backup tidak valid: field '{path}' harus berupa array."
        )),
    }
}

/// Parse dan validasi isi berkas backup.
///
/// Kerusakan JSON, format asing, versi tidak dikenal, dan skema top-level yang
/// salah menghasilkan `Err`. Entri profil/allowlist yang tidak valid atau
/// duplikat di dalam berkas dilewati dan dilaporkan di [`ParsedBackup::skipped`].
pub fn parse_backup(content: &str) -> Result<ParsedBackup, String> {
    if content.trim().is_empty() {
        return Err("Berkas backup kosong.".into());
    }
    let value: Value = serde_json::from_str(content)
        .map_err(|e| format!("Berkas backup rusak: JSON tidak valid ({e})."))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "Format backup tidak dikenal: akar berkas harus berupa objek JSON.".to_string())?;

    let format = obj
        .get("format")
        .and_then(Value::as_str)
        .ok_or_else(|| "Berkas bukan backup SplitForti: field 'format' tidak ditemukan.".to_string())?;
    if format != BACKUP_FORMAT {
        return Err(format!(
            "Berkas bukan backup SplitForti: format '{format}' tidak dikenal."
        ));
    }

    let version_value = obj
        .get("version")
        .ok_or_else(|| "Berkas backup tidak memiliki field 'version'.".to_string())?;
    let version_num = version_value
        .as_u64()
        .ok_or_else(|| "Skema backup tidak valid: field 'version' harus berupa bilangan bulat.".to_string())?;
    if version_num != BACKUP_VERSION as u64 {
        return Err(if version_num > BACKUP_VERSION as u64 {
            format!(
                "Versi backup {version_num} tidak didukung oleh versi SplitForti ini (didukung: {BACKUP_VERSION}). Perbarui SplitForti terlebih dahulu."
            )
        } else {
            format!("Versi backup {version_num} tidak didukung (didukung: {BACKUP_VERSION}).")
        });
    }

    let app_version = obj
        .get("app_version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let exported_at_ms = obj.get("exported_at_ms").and_then(Value::as_u64).unwrap_or(0);

    let profiles_arr = obj
        .get("profiles")
        .ok_or_else(|| "Skema backup tidak valid: field 'profiles' wajib ada dan berupa array.".to_string())?
        .as_array()
        .ok_or_else(|| "Skema backup tidak valid: field 'profiles' harus berupa array.".to_string())?;

    let mut skipped: Vec<String> = Vec::new();

    let (routes, domains) = match obj.get("allowlist") {
        None | Some(Value::Null) => (Vec::new(), Vec::new()),
        Some(value) => {
            let map = value
                .as_object()
                .ok_or_else(|| "Skema backup tidak valid: field 'allowlist' harus berupa objek.".to_string())?;
            let raw_routes = string_list_field(map, "routes", "allowlist.routes", &mut skipped)?;
            let raw_domains = string_list_field(map, "domains", "allowlist.domains", &mut skipped)?;
            let normalized = normalize_allowlist_lists(&raw_routes, &raw_domains);
            for error in normalized.errors {
                skipped.push(format!("Allowlist: {error}"));
            }
            (normalized.routes, normalized.domains)
        }
    };

    let settings = match obj.get("settings") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let parsed: BackupSettings = serde_json::from_value(value.clone())
                .map_err(|e| format!("Skema backup tidak valid: bagian 'settings' tidak dikenali ({e})."))?;
            match validate_settings(parsed.to_app_settings(None)) {
                Ok(valid) => Some(valid),
                Err(error) => {
                    skipped.push(format!("Pengaturan aplikasi dilewati: {error}"));
                    None
                }
            }
        }
    };

    let mut profiles: Vec<VpnProfile> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut seen_signatures: HashSet<String> = HashSet::new();
    for (idx, item) in profiles_arr.iter().enumerate() {
        let index = idx + 1;
        let raw_name = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string);
        let parsed_profile: VpnProfile = match serde_json::from_value(item.clone()) {
            Ok(profile) => profile,
            Err(error) => {
                skipped.push(format_profile_issue(
                    index,
                    raw_name.as_deref(),
                    &format!("struktur tidak valid: {error}"),
                ));
                continue;
            }
        };
        let mut cleaned = parsed_profile;
        cleaned.id = cleaned.id.trim().to_string();
        cleaned.split_routes.clear();
        cleaned.internal_domains.clear();
        let normalized = match normalize_profile(cleaned) {
            Ok(profile) => profile,
            Err(error) => {
                skipped.push(format_profile_issue(index, raw_name.as_deref(), &error));
                continue;
            }
        };
        let signature = profile_signature(&normalized);
        let duplicate_id = !normalized.id.is_empty() && seen_ids.contains(&normalized.id);
        let duplicate_signature = seen_signatures.contains(&signature);
        if duplicate_id || duplicate_signature {
            skipped.push(format_profile_issue(
                index,
                Some(&normalized.name),
                "duplikat di dalam berkas backup",
            ));
            continue;
        }
        if !normalized.id.is_empty() {
            seen_ids.insert(normalized.id.clone());
        }
        seen_signatures.insert(signature);
        profiles.push(normalized);
    }

    Ok(ParsedBackup {
        version: version_num as u32,
        app_version,
        exported_at_ms,
        profiles,
        routes,
        domains,
        settings,
        skipped,
        raw_profile_count: profiles_arr.len(),
    })
}

fn new_unique_id(used: &HashSet<String>) -> String {
    loop {
        let id = Uuid::new_v4().to_string();
        if !used.contains(&id) {
            return id;
        }
    }
}

fn new_unique_id_map(used: &HashMap<String, usize>) -> String {
    loop {
        let id = Uuid::new_v4().to_string();
        if !used.contains_key(&id) {
            return id;
        }
    }
}

/// Hitung profil/allowlist/pengaturan hasil impor terhadap data aktif tanpa
/// mengubah apa pun. Dipakai bersama oleh pratinjau dan impor sebenarnya.
pub fn plan_import(
    parsed: &ParsedBackup,
    mode: BackupImportMode,
    existing_profiles: &[VpnProfile],
    existing_allowlist: &AllowlistPreview,
) -> Result<ImportPlan, String> {
    if mode == BackupImportMode::Replace
        && parsed.raw_profile_count > 0
        && parsed.profiles.is_empty()
    {
        return Err(
            "Tidak ada profil valid dalam berkas backup; data lama tidak diubah.".to_string(),
        );
    }

    let mut skipped = parsed.skipped.clone();
    let mut profile_names: Vec<String> = Vec::new();

    match mode {
        BackupImportMode::Replace => {
            let mut used_ids: HashSet<String> = HashSet::new();
            let mut final_profiles = Vec::with_capacity(parsed.profiles.len());
            for profile in &parsed.profiles {
                let mut next = profile.clone();
                if next.id.is_empty() {
                    next.id = new_unique_id(&used_ids);
                }
                used_ids.insert(next.id.clone());
                profile_names.push(next.name.clone());
                final_profiles.push(next);
            }
            let added = final_profiles.len();
            Ok(ImportPlan {
                mode,
                added,
                updated: 0,
                skipped,
                profiles_to_save: final_profiles.clone(),
                final_profiles,
                incoming_routes: parsed.routes.clone(),
                incoming_domains: parsed.domains.clone(),
                routes: parsed.routes.clone(),
                domains: parsed.domains.clone(),
                settings: parsed.settings.clone(),
                profile_names,
            })
        }
        BackupImportMode::Merge => {
            let mut final_profiles: Vec<VpnProfile> = existing_profiles.to_vec();
            let mut id_to_index: HashMap<String, usize> = HashMap::new();
            let mut signature_to_index: HashMap<String, usize> = HashMap::new();
            for (idx, profile) in final_profiles.iter().enumerate() {
                if !profile.id.is_empty() {
                    id_to_index.insert(profile.id.clone(), idx);
                }
                signature_to_index
                    .entry(profile_signature(profile))
                    .or_insert(idx);
            }

            let mut profiles_to_save: Vec<VpnProfile> = Vec::new();
            let mut added = 0usize;
            let mut updated = 0usize;
            for profile in &parsed.profiles {
                let signature = profile_signature(profile);
                let existing_idx = if profile.id.is_empty() {
                    None
                } else {
                    id_to_index.get(&profile.id).copied()
                };
                match existing_idx {
                    Some(idx) => {
                        if let Some(&other_idx) = signature_to_index.get(&signature) {
                            if other_idx != idx {
                                skipped.push(format!(
                                    "Profil '{}' dilewati: duplikat dengan profil yang sudah ada ('{}').",
                                    profile.name, final_profiles[other_idx].name
                                ));
                                continue;
                            }
                        }
                        let old_signature = profile_signature(&final_profiles[idx]);
                        if old_signature != signature {
                            if signature_to_index.get(&old_signature) == Some(&idx) {
                                signature_to_index.remove(&old_signature);
                            }
                        }
                        let mut next = profile.clone();
                        if next.order <= 0 {
                            next.order = final_profiles[idx].order;
                        }
                        if next.last_used_at.is_none() {
                            next.last_used_at = final_profiles[idx].last_used_at;
                        }
                        final_profiles[idx] = next.clone();
                        signature_to_index.insert(signature, idx);
                        profiles_to_save.push(next);
                        profile_names.push(profile.name.clone());
                        updated += 1;
                    }
                    None => {
                        if let Some(&other_idx) = signature_to_index.get(&signature) {
                            skipped.push(format!(
                                "Profil '{}' dilewati: duplikat dengan profil yang sudah ada ('{}').",
                                profile.name, final_profiles[other_idx].name
                            ));
                            continue;
                        }
                        let mut next = profile.clone();
                        if next.id.is_empty() {
                            next.id = new_unique_id_map(&id_to_index);
                        }
                        let idx = final_profiles.len();
                        id_to_index.insert(next.id.clone(), idx);
                        signature_to_index.insert(signature, idx);
                        final_profiles.push(next.clone());
                        profiles_to_save.push(next);
                        profile_names.push(profile.name.clone());
                        added += 1;
                    }
                }
            }

            let mut routes = existing_allowlist.routes.clone();
            for route in &parsed.routes {
                if !routes.contains(route) {
                    routes.push(route.clone());
                }
            }
            let mut domains = existing_allowlist.domains.clone();
            for domain in &parsed.domains {
                if !domains.contains(domain) {
                    domains.push(domain.clone());
                }
            }

            Ok(ImportPlan {
                mode,
                added,
                updated,
                skipped,
                profiles_to_save,
                final_profiles,
                incoming_routes: parsed.routes.clone(),
                incoming_domains: parsed.domains.clone(),
                routes,
                domains,
                settings: parsed.settings.clone(),
                profile_names,
            })
        }
    }
}

pub fn preview_from_plan(parsed: &ParsedBackup, plan: &ImportPlan) -> BackupPreview {
    BackupPreview {
        version: parsed.version,
        app_version: parsed.app_version.clone(),
        exported_at_ms: parsed.exported_at_ms,
        added_profiles: plan.added,
        updated_profiles: plan.updated,
        route_count: plan.incoming_routes.len(),
        domain_count: plan.incoming_domains.len(),
        has_settings: plan.settings.is_some(),
        settings_language: plan.settings.as_ref().and_then(|s| s.language.clone()),
        profile_names: plan.profile_names.clone(),
        skipped: plan.skipped.clone(),
        total_profiles_after: plan.final_profiles.len(),
    }
}

pub fn export_filename(exported_at_ms: u64) -> String {
    format!("splitforti-backup-{exported_at_ms}.json")
}

fn unique_in_dir(dir: &Path, base_name: &str) -> PathBuf {
    let mut candidate = dir.join(base_name);
    if !candidate.exists() {
        return candidate;
    }
    let path = Path::new(base_name);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("splitforti-backup");
    let ext = path.extension().and_then(|s| s.to_str());
    let mut n = 1u32;
    loop {
        let name = match ext {
            Some(ext) => format!("{stem}-{n}.{ext}"),
            None => format!("{stem}-{n}"),
        };
        candidate = dir.join(name);
        if !candidate.exists() {
            return candidate;
        }
        n = n.saturating_add(1);
    }
}

/// Simpan salinan berkas hasil ekspor ke folder `backups` di direktori config.
pub fn save_export_copy(backup_dir: &Path, filename: &str, content: &str) -> Result<PathBuf, String> {
    fs::create_dir_all(backup_dir).map_err(|e| {
        format!(
            "Gagal membuat direktori backup '{}': {e}",
            backup_dir.display()
        )
    })?;
    let safe_name = Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("splitforti-backup.json");
    let path = unique_in_dir(backup_dir, safe_name);
    atomic_write(&path, content.as_bytes())?;
    Ok(path)
}

/// Salin berkas lama (bila ada) ke folder backup sebelum replace. Mengembalikan
/// `None` bila berkas sumber belum ada.
pub fn backup_existing_file(
    source: &Path,
    backup_dir: &Path,
    tag: &str,
) -> Result<Option<PathBuf>, String> {
    if !source.exists() {
        return Ok(None);
    }
    fs::create_dir_all(backup_dir).map_err(|e| {
        format!(
            "Gagal membuat direktori backup '{}': {e}",
            backup_dir.display()
        )
    })?;
    let base_name = source
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("data.json");
    let desired = format!("{base_name}.{tag}.bak");
    let destination = unique_in_dir(backup_dir, &desired);
    fs::copy(source, &destination).map_err(|e| {
        format!(
            "Gagal mencadangkan '{}' ke '{}': {e}",
            source.display(),
            destination.display()
        )
    })?;
    Ok(Some(destination))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{VpnProtocol, DEFAULT_MTU};

    fn sample_profile(name: &str, gateway: &str) -> VpnProfile {
        VpnProfile {
            id: format!("id-{}", name.to_lowercase()),
            name: name.to_string(),
            protocol: VpnProtocol::Fortinet,
            gateway: gateway.to_string(),
            username: "budi".into(),
            mtu: DEFAULT_MTU,
            no_dtls: true,
            group: Some("Pusat".into()),
            tags: vec!["produksi".into()],
            order: 1,
            ..VpnProfile::default()
        }
    }

    fn export_sample() -> String {
        let mut second = sample_profile("Cabang", "vpn2.example.com:443");
        second.id = "id-cabang".into();
        second.order = 2;
        second.username = "siti".into();
        let profiles = vec![sample_profile("Kantor", "vpn.example.com:443"), second];
        let allowlist = AllowlistPreview::from_lists(
            vec!["10.0.0.0/8".into()],
            vec![".corp.local".into(), "gitlab.corp.local".into()],
        );
        let mut settings = AppSettings::default();
        settings.language = Some("id".into());
        settings.auto_reconnect = true;
        settings.auto_connect = true;
        settings.last_profile_id = Some("id-kantor".into());
        let doc = build_backup(&profiles, &allowlist, &settings, "0.2.0", 1_700_000_000_000);
        serialize_backup(&doc).unwrap()
    }

    #[test]
    fn build_and_serialize_never_exports_secrets_or_last_profile_id() {
        let mut profiles = vec![sample_profile("Kantor", "vpn.example.com:443")];
        // Field allowlist per-profil lama tidak boleh ikut diekspor.
        profiles[0].split_routes = vec!["10.0.0.0/8".into()];
        profiles[0].internal_domains = vec![".corp.local".into()];
        let allowlist = AllowlistPreview::from_lists(vec!["10.0.0.0/8".into()], vec![]);
        let mut settings = AppSettings::default();
        settings.language = Some("en".into());
        settings.last_profile_id = Some("id-kantor".into());
        let doc = build_backup(&profiles, &allowlist, &settings, "0.2.0", 1);
        let text = serialize_backup(&doc).unwrap();
        let lower = text.to_lowercase();
        assert!(text.contains("\"format\": \"splitforti-backup\""), "{text}");
        assert!(text.contains("\"version\": 1"), "{text}");
        assert!(!lower.contains("password"), "{text}");
        assert!(!lower.contains("totp"), "{text}");
        assert!(!lower.contains("token"), "{text}");
        assert!(!lower.contains("last_profile_id"), "{text}");
        assert!(!lower.contains("split_routes"), "{text}");
        assert!(!lower.contains("internal_domains"), "{text}");

        // Metadata TOTP boleh ikut backup, tetapi secret tidak pernah ada di
        // struct backup karena secret hanya hidup di Credential Manager.
        let mut with_totp = sample_profile("TOTP", "vpn3.example.com:443");
        with_totp.totp = Some(crate::models::TotpConfig {
            issuer: Some("Kantor".into()),
            account: Some("budi".into()),
            digits: 6,
            period: 30,
        });
        let doc = build_backup(&[with_totp], &allowlist, &settings, "0.2.0", 2);
        let text = serialize_backup(&doc).unwrap();
        assert!(text.contains("\"totp\""), "{text}");
        assert!(text.contains("\"issuer\": \"Kantor\""), "{text}");
        assert!(!text.contains("secret"), "{text}");
        assert!(!text.contains("password"), "{text}");
    }

    #[test]
    fn export_parse_round_trip_preserves_profiles_allowlist_and_settings() {
        let text = export_sample();
        let parsed = parse_backup(&text).unwrap();
        assert!(parsed.skipped.is_empty(), "{:?}", parsed.skipped);
        assert_eq!(parsed.version, BACKUP_VERSION);
        assert_eq!(parsed.app_version, "0.2.0");
        assert_eq!(parsed.exported_at_ms, 1_700_000_000_000);
        assert_eq!(parsed.profiles.len(), 2);
        assert_eq!(parsed.profiles[0].name, "Kantor");
        assert_eq!(parsed.profiles[0].group.as_deref(), Some("Pusat"));
        assert_eq!(parsed.profiles[0].tags, vec!["produksi"]);
        assert_eq!(parsed.routes, vec!["10.0.0.0/8"]);
        assert_eq!(parsed.domains, vec![".corp.local", "gitlab.corp.local"]);
        let settings = parsed.settings.unwrap();
        assert_eq!(settings.language.as_deref(), Some("id"));
        assert!(settings.auto_reconnect);
        assert!(settings.auto_connect);
        assert_eq!(settings.last_profile_id, None);
    }

    #[test]
    fn corrupt_json_and_wrong_format_are_rejected_with_clear_messages() {
        let err = parse_backup("{ bukan json").unwrap_err();
        assert!(err.contains("rusak") && err.contains("JSON"), "{err}");

        let err = parse_backup(r#"{"format":"other","version":1,"profiles":[]}"#).unwrap_err();
        assert!(err.contains("bukan backup SplitForti"), "{err}");

        let err = parse_backup(r#"{"version":1,"profiles":[]}"#).unwrap_err();
        assert!(err.contains("format"), "{err}");

        let err = parse_backup("[]").unwrap_err();
        assert!(err.contains("objek JSON"), "{err}");

        let err = parse_backup("   ").unwrap_err();
        assert!(err.contains("kosong"), "{err}");
    }

    #[test]
    fn unknown_and_missing_version_are_rejected() {
        let err = parse_backup(r#"{"format":"splitforti-backup","version":99,"profiles":[]}"#)
            .unwrap_err();
        assert!(err.contains("Versi backup 99 tidak didukung"), "{err}");
        assert!(err.contains("Perbarui"), "{err}");

        let err = parse_backup(r#"{"format":"splitforti-backup","profiles":[]}"#).unwrap_err();
        assert!(err.contains("version"), "{err}");

        let err = parse_backup(r#"{"format":"splitforti-backup","version":"1","profiles":[]}"#)
            .unwrap_err();
        assert!(err.contains("bilangan bulat"), "{err}");
    }

    #[test]
    fn schema_validation_rejects_non_array_profiles_and_allowlist() {
        let err = parse_backup(r#"{"format":"splitforti-backup","version":1,"profiles":{}}"#)
            .unwrap_err();
        assert!(err.contains("'profiles'") && err.contains("array"), "{err}");

        let err = parse_backup(r#"{"format":"splitforti-backup","version":1}"#).unwrap_err();
        assert!(err.contains("'profiles'"), "{err}");

        let err = parse_backup(
            r#"{"format":"splitforti-backup","version":1,"profiles":[],"allowlist":[]}"#,
        )
        .unwrap_err();
        assert!(err.contains("'allowlist'"), "{err}");

        let err = parse_backup(
            r#"{"format":"splitforti-backup","version":1,"profiles":[],"allowlist":{"routes":"10.0.0.0/8"}}"#,
        )
        .unwrap_err();
        assert!(err.contains("allowlist.routes"), "{err}");

        let err = parse_backup(
            r#"{"format":"splitforti-backup","version":1,"profiles":[],"settings":{"start_minimized":"ya"}}"#,
        )
        .unwrap_err();
        assert!(err.contains("'settings'"), "{err}");
    }

    #[test]
    fn invalid_and_duplicate_entries_are_skipped_and_reported() {
        let content = r#"{
          "format": "splitforti-backup",
          "version": 1,
          "profiles": [
            {"id":"a","name":"Kantor","gateway":"vpn.example.com:443","username":"budi","order":1,"mtu":1354},
            {"id":"a","name":"Duplikat ID","gateway":"vpn2.example.com:443","username":"budi"},
            {"id":"c","name":"Kantor","gateway":"vpn.example.com:443","username":"budi"},
            {"id":"bad","name":"","gateway":"vpn3.example.com:443","username":"budi"},
            {"id":"bad2","name":"Gateway Salah","gateway":"bukan gateway","username":"budi"},
            "bukan objek",
            {"id":"b","name":"Cabang","gateway":"vpn4.example.com:443","username":"siti","order":2,"mtu":1354}
          ],
          "allowlist": {"routes": ["10.0.0.0/8", "bukan rute"], "domains": [".corp.local"]},
          "settings": {"language": "fr", "auto_reconnect": true}
        }"#;
        let parsed = parse_backup(content).unwrap();
        assert_eq!(parsed.profiles.len(), 2, "{:?}", parsed.profiles);
        assert_eq!(parsed.profiles[0].name, "Kantor");
        assert_eq!(parsed.profiles[1].name, "Cabang");
        assert_eq!(parsed.routes, vec!["10.0.0.0/8"]);
        assert_eq!(parsed.domains, vec![".corp.local"]);
        assert!(parsed.settings.is_none());
        let joined = parsed.skipped.join("\n");
        assert!(joined.contains("duplikat di dalam berkas"), "{joined}");
        assert!(joined.contains("Nama profil wajib diisi"), "{joined}");
        assert!(joined.contains("Gateway 'bukan gateway' tidak valid"), "{joined}");
        assert!(joined.contains("struktur tidak valid"), "{joined}");
        assert!(joined.contains("bukan rute"), "{joined}");
        assert!(joined.contains("Pengaturan aplikasi dilewati"), "{joined}");
    }

    #[test]
    fn merge_plan_updates_matching_ids_and_skips_duplicates_against_existing() {
        let parsed = ParsedBackup {
            version: 1,
            app_version: "0.2.0".into(),
            exported_at_ms: 0,
            profiles: vec![
                {
                    let mut p = sample_profile("Kantor", "vpn.example.com:443");
                    p.id = "a".into();
                    p.name = "Kantor Baru".into();
                    p
                },
                {
                    let mut p = sample_profile("Kantor Baru", "vpn.example.com:443");
                    p.id = "other".into();
                    p
                },
                {
                    let mut p = sample_profile("Cabang", "vpn.cabang.example.com:443");
                    p.id = "new".into();
                    p.order = 2;
                    p
                },
            ],
            routes: vec!["192.168.0.0/16".into()],
            domains: vec!["bar.corp.local".into()],
            settings: Some({
                let mut s = AppSettings::default();
                s.auto_reconnect = true;
                s
            }),
            skipped: vec!["Allowlist: contoh".into()],
            raw_profile_count: 3,
        };
        let mut existing = sample_profile("Kantor", "vpn.example.com:443");
        existing.id = "a".into();
        let existing_allowlist = AllowlistPreview::from_lists(vec!["10.0.0.0/8".into()], vec![]);

        let plan = plan_import(
            &parsed,
            BackupImportMode::Merge,
            &[existing],
            &existing_allowlist,
        )
        .unwrap();
        assert_eq!(plan.added, 1);
        assert_eq!(plan.updated, 1);
        assert_eq!(plan.final_profiles.len(), 2);
        assert_eq!(plan.profiles_to_save.len(), 2);
        assert_eq!(plan.final_profiles[0].name, "Kantor Baru");
        assert_eq!(plan.final_profiles[1].name, "Cabang");
        assert_eq!(plan.routes, vec!["10.0.0.0/8", "192.168.0.0/16"]);
        assert_eq!(plan.domains, vec!["bar.corp.local"]);
        assert_eq!(plan.skipped.len(), 2, "{:?}", plan.skipped);
        assert!(plan.skipped[0].contains("contoh"));
        assert!(plan.skipped[1].contains("duplikat dengan profil yang sudah ada"));
    }

    #[test]
    fn replace_plan_replaces_everything_and_guards_all_invalid_profiles() {
        let parsed = ParsedBackup {
            version: 1,
            app_version: "0.2.0".into(),
            exported_at_ms: 0,
            profiles: vec![sample_profile("Kantor", "vpn.example.com:443")],
            routes: vec!["10.0.0.0/8".into()],
            domains: vec![".corp.local".into()],
            settings: None,
            skipped: vec![],
            raw_profile_count: 1,
        };
        let existing = vec![sample_profile("Lama", "old.example.com:443")];
        let existing_allowlist = AllowlistPreview::from_lists(vec!["172.16.0.0/12".into()], vec![]);
        let plan = plan_import(
            &parsed,
            BackupImportMode::Replace,
            &existing,
            &existing_allowlist,
        )
        .unwrap();
        assert_eq!(plan.final_profiles.len(), 1);
        assert_eq!(plan.final_profiles[0].name, "Kantor");
        assert_eq!(plan.routes, vec!["10.0.0.0/8"]);
        assert_eq!(plan.profiles_to_save.len(), 1);

        let all_invalid = ParsedBackup {
            profiles: vec![],
            raw_profile_count: 2,
            ..parsed
        };
        let err = plan_import(
            &all_invalid,
            BackupImportMode::Replace,
            &existing,
            &existing_allowlist,
        )
        .unwrap_err();
        assert!(err.contains("Tidak ada profil valid"), "{err}");
    }

    #[test]
    fn backup_existing_and_export_copy_create_unique_files() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("profiles.json");
        fs::write(&source, b"lama").unwrap();
        let backups = dir.path().join("backups");
        let first = backup_existing_file(&source, &backups, "pre-replace-1")
            .unwrap()
            .unwrap();
        let second = backup_existing_file(&source, &backups, "pre-replace-1")
            .unwrap()
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(fs::read(&first).unwrap(), b"lama");
        assert_eq!(fs::read(&second).unwrap(), b"lama");
        assert_eq!(
            backup_existing_file(&dir.path().join("missing.json"), &backups, "x").unwrap(),
            None
        );

        let export = save_export_copy(&backups, "splitforti-backup-1.json", "{\"a\":1}").unwrap();
        assert_eq!(fs::read_to_string(&export).unwrap(), "{\"a\":1}");
        assert_eq!(export_file_name(&export), "splitforti-backup-1.json");
        let again = save_export_copy(&backups, "splitforti-backup-1.json", "{}").unwrap();
        assert_ne!(export, again);
    }

    fn export_file_name(path: &Path) -> String {
        path.file_name().unwrap().to_string_lossy().to_string()
    }
}
