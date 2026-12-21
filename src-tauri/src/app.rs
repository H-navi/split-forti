//! State aplikasi dan logika perintah Tauri.
//!
//! Modul ini sengaja tidak bergantung pada widget/jendela Tauri agar dapat
//! diuji dengan `MemoryCredentialStore` dan `NetworkConfigurator` palsu.

use std::collections::VecDeque;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::allowlist::{
    build_openconnect_args, normalize_profile, set_allowlist_from_text, validate_for_connect,
};
use crate::credentials::CredentialStore;
use crate::engine::{SessionSpec, StatusObserver, VpnEngine};
use crate::importers::{parse_import_with, ImportOptions};
use crate::models::{
    AppInfo, Bootstrap, ConnectionPhase, ImportCommitResult, ImportPreview, LogEntry,
    ProfileListItem, VpnProfile, VpnStatus,
};
use crate::network::NetworkConfigurator;
use crate::paths::{self, AppPaths, ResourcePaths};
use crate::store::ProfileStore;

pub const MAX_LOG_ENTRIES: usize = 1000;

/// Buffer log di memori (maksimal [`MAX_LOG_ENTRIES`] entri terakhir).
pub struct LogBuffer {
    capacity: usize,
    entries: Mutex<VecDeque<LogEntry>>,
}

impl LogBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: Mutex::new(VecDeque::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, VecDeque<LogEntry>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn push(&self, entry: LogEntry) {
        let mut entries = self.lock();
        while entries.len() >= self.capacity {
            entries.pop_front();
        }
        entries.push_back(entry);
    }

    pub fn snapshot(&self) -> Vec<LogEntry> {
        self.lock().iter().cloned().collect()
    }

    pub fn clear(&self) {
        self.lock().clear();
    }
}

/// Parameter konstruksi [`AppState`].
pub struct AppStateConfig {
    pub paths: AppPaths,
    /// Direktori resource yang sudah ditemukan (lihat `resolve_resources_dir`).
    pub resources_dir: Option<PathBuf>,
    pub credentials: Arc<dyn CredentialStore>,
    pub network: Arc<dyn NetworkConfigurator>,
    pub observer: Arc<dyn StatusObserver>,
    pub logs: Arc<LogBuffer>,
    pub elevation: bool,
    pub credential_backend: String,
}

/// State bersama untuk semua perintah Tauri.
pub struct AppState {
    paths: AppPaths,
    resources: Option<ResourcePaths>,
    profiles: Mutex<ProfileStore>,
    credentials: Arc<dyn CredentialStore>,
    network: Arc<dyn NetworkConfigurator>,
    engine: Arc<VpnEngine>,
    observer: Arc<dyn StatusObserver>,
    logs: Arc<LogBuffer>,
    elevation: bool,
    credential_backend: String,
    openconnect_version: OnceLock<Option<String>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn absolutize(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&path))
            .unwrap_or(path)
    }
}

/// Ambil IP gateway literal dari gateway ternormalisasi (`host:port`).
fn gateway_ipv4(gateway: &str) -> Option<String> {
    let host = if let Some(rest) = gateway.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        gateway.rsplit_once(':').map(|(host, _)| host).unwrap_or(gateway)
    };
    host.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string())
}

/// Hapus berkas runtime sesi (best-effort).
pub fn cleanup_runtime_files(paths: &AppPaths) {
    for file in [&paths.routes_path, &paths.info_path, &paths.gateway_path] {
        match fs::remove_file(file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {}
        }
    }
}

impl AppState {
    pub fn new(config: AppStateConfig) -> Self {
        let AppStateConfig {
            paths,
            resources_dir,
            credentials,
            network,
            observer,
            logs,
            elevation,
            credential_backend,
        } = config;

        let mut warnings: Vec<String> = Vec::new();
        if let Err(e) = paths.ensure_dirs() {
            warnings.push(e);
        }
        let (store, store_warnings) = ProfileStore::load(&paths.profiles_path);
        warnings.extend(store_warnings);

        let resources = resources_dir.map(|dir| ResourcePaths::from_root(absolutize(dir)));
        let engine = Arc::new(VpnEngine::new(network.clone(), observer.clone()));

        let state = Self {
            paths,
            resources,
            profiles: Mutex::new(store),
            credentials,
            network,
            engine,
            observer,
            logs,
            elevation,
            credential_backend,
            openconnect_version: OnceLock::new(),
        };

        for warning in warnings {
            state.app_log("app", warning.clone());
            state.engine.add_warning(warning);
        }
        state
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn engine(&self) -> Arc<VpnEngine> {
        self.engine.clone()
    }

    pub fn logs(&self) -> Arc<LogBuffer> {
        self.logs.clone()
    }

    pub fn app_log(&self, stream: &str, line: impl Into<String>) {
        self.observer.on_log(&LogEntry {
            timestamp_ms: now_ms(),
            stream: stream.to_string(),
            line: line.into(),
        });
    }

    fn lock_profiles(&self) -> MutexGuard<'_, ProfileStore> {
        self.profiles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn has_saved_password(&self, profile_id: &str) -> bool {
        match self.credentials.get_password(profile_id) {
            Ok(Some(password)) => !password.is_empty(),
            _ => false,
        }
    }

    fn list_item(&self, profile: VpnProfile) -> ProfileListItem {
        let has_saved_password = self.has_saved_password(&profile.id);
        ProfileListItem {
            profile,
            has_saved_password,
        }
    }

    fn ready_resources(&self) -> Result<&ResourcePaths, String> {
        let Some(resources) = self.resources.as_ref() else {
            return Err(
                "Resource OpenConnect belum lengkap (openconnect.exe, wintun.dll, vpnc-script-win.js, splitforti-script.js). Pastikan folder resources tersedia di samping aplikasi."
                    .into(),
            );
        };
        if !resources.is_ready() {
            return Err(format!(
                "Resource OpenConnect belum lengkap di '{}'. Pastikan openconnect.exe, wintun.dll, vpnc-script-win.js, dan splitforti-script.js tersedia.",
                resources.root.display()
            ));
        }
        Ok(resources)
    }

    pub fn list_profiles(&self) -> Vec<ProfileListItem> {
        let profiles: Vec<VpnProfile> = self.lock_profiles().profiles().to_vec();
        profiles
            .into_iter()
            .map(|profile| self.list_item(profile))
            .collect()
    }

    /// Simpan profil (baru atau perbarui) beserta allowlist dan opsinya.
    pub fn save_profile(
        &self,
        mut profile: VpnProfile,
        allowlist_text: &str,
        password: Option<String>,
        save_password: bool,
    ) -> Result<ProfileListItem, String> {
        profile.id = profile.id.trim().to_string();
        set_allowlist_from_text(&mut profile, allowlist_text)?;
        let normalized = normalize_profile(profile)?;
        let saved = self.lock_profiles().upsert(normalized)?;
        self.apply_password(&saved.id, password, save_password)?;
        Ok(self.list_item(saved))
    }

    fn apply_password(
        &self,
        profile_id: &str,
        password: Option<String>,
        save_password: bool,
    ) -> Result<(), String> {
        if save_password {
            if let Some(password) = password.filter(|p| !p.is_empty()) {
                self.credentials
                    .set_password(profile_id, &password)
                    .map_err(|e| format!("Profil tersimpan, tetapi gagal menyimpan password: {e}"))?;
            }
            // Password kosong + checkbox aktif: password lama dipertahankan.
        } else {
            self.credentials
                .delete_password(profile_id)
                .map_err(|e| {
                    format!("Profil tersimpan, tetapi gagal menghapus password tersimpan: {e}")
                })?;
        }
        Ok(())
    }

    pub fn delete_profile(&self, id: &str) -> Result<(), String> {
        self.lock_profiles().delete(id)?;
        if let Err(e) = self.credentials.delete_password(id) {
            self.app_log(
                "app",
                format!("Peringatan: gagal menghapus password tersimpan profil: {e}"),
            );
        }
        Ok(())
    }

    pub fn preview_import(
        &self,
        content: &str,
        hint: Option<&str>,
        export_password: Option<&str>,
        connection: Option<usize>,
    ) -> Result<ImportPreview, String> {
        let parsed = parse_import_with(
            content,
            &ImportOptions {
                hint,
                export_password,
                connection,
            },
        )?;
        Ok(parsed.preview)
    }

    pub fn import_profile(
        &self,
        content: &str,
        hint: Option<&str>,
        export_password: Option<&str>,
        connection: Option<usize>,
        save_password: bool,
    ) -> Result<ImportCommitResult, String> {
        let parsed = parse_import_with(
            content,
            &ImportOptions {
                hint,
                export_password,
                connection,
            },
        )?;
        let profile = normalize_profile(parsed.preview.profile)?;
        let saved = self.lock_profiles().upsert(profile)?;

        let mut has_password_imported = false;
        if save_password {
            if let Some(password) = parsed.password.as_deref().filter(|p| !p.is_empty()) {
                self.credentials
                    .set_password(&saved.id, password)
                    .map_err(|e| {
                        format!(
                            "Profil hasil impor tersimpan, tetapi gagal menyimpan password: {e}"
                        )
                    })?;
                has_password_imported = true;
            }
        }

        Ok(ImportCommitResult {
            item: self.list_item(saved),
            format: parsed.preview.format,
            warnings: parsed.preview.warnings,
            has_password_imported,
        })
    }

    /// Validasi profil, siapkan berkas runtime, lalu mulai sesi engine.
    pub fn connect(
        &self,
        profile_id: &str,
        password: Option<String>,
        remember_password: bool,
    ) -> Result<(), String> {
        let profile = {
            let store = self.lock_profiles();
            store
                .get(profile_id)
                .cloned()
                .ok_or_else(|| format!("Profil tidak ditemukan: {profile_id}"))?
        };

        if self.engine.phase() != ConnectionPhase::Disconnected {
            return Err("Masih ada sesi VPN yang aktif; putuskan terlebih dahulu".into());
        }

        let effective = validate_for_connect(&profile)?;

        if !self.elevation {
            return Err(
                "SplitForti harus dijalankan sebagai Administrator untuk mengubah rute dan aturan NRPT. Tutup lalu jalankan ulang aplikasi."
                    .into(),
            );
        }

        let resources = self.ready_resources()?;
        let args = build_openconnect_args(&profile, &resources.wrapper_script)?;

        // Password: argumen eksplisit → Credential Manager (bila diminta),
        // selain itu ambil dari Credential Manager.
        let password = match password.filter(|p| !p.is_empty()) {
            Some(password) => {
                if remember_password {
                    self.credentials
                        .set_password(&profile.id, &password)
                        .map_err(|e| format!("Gagal menyimpan password ke Credential Manager: {e}"))?;
                } else if let Err(e) = self.credentials.delete_password(&profile.id) {
                    self.app_log(
                        "app",
                        format!("Peringatan: gagal menghapus password tersimpan: {e}"),
                    );
                }
                password
            }
            None => {
                let stored = self
                    .credentials
                    .get_password(&profile.id)
                    .map_err(|e| format!("Gagal membaca password tersimpan: {e}"))?;
                match stored.filter(|p| !p.is_empty()) {
                    Some(password) => password,
                    None => {
                        return Err(
                            "Password belum tersimpan untuk profil ini; masukkan password terlebih dahulu."
                                .into(),
                        )
                    }
                }
            }
        };

        // Berkas rute aktif yang dibaca wrapper JScript.
        let allowed_routes: Vec<String> = effective.routes.iter().map(|r| r.cidr()).collect();
        let mut routes_content = String::from("# SplitForti active routes (satu CIDR per baris)\n");
        for route in &allowed_routes {
            routes_content.push_str(route);
            routes_content.push('\n');
        }
        fs::write(&self.paths.routes_path, routes_content).map_err(|e| {
            format!(
                "Gagal menulis berkas rute aktif '{}': {e}",
                self.paths.routes_path.display()
            )
        })?;

        let gateway_ip = gateway_ipv4(&profile.gateway);
        match &gateway_ip {
            Some(ip) => {
                if let Err(e) = fs::write(&self.paths.gateway_path, format!("{ip}\n")) {
                    self.app_log(
                        "app",
                        format!("Peringatan: gagal menulis berkas gateway aktif: {e}"),
                    );
                }
            }
            None => {
                let _ = fs::remove_file(&self.paths.gateway_path);
            }
        }

        let env = vec![
            (
                "SPLITFORTI_ROUTES_FILE".to_string(),
                self.paths.routes_path.display().to_string(),
            ),
            (
                "SPLITFORTI_INFO_FILE".to_string(),
                self.paths.info_path.display().to_string(),
            ),
            (
                "SPLITFORTI_BASE_SCRIPT".to_string(),
                resources.base_script.display().to_string(),
            ),
            ("SPLITFORTI_MTU".to_string(), profile.mtu.to_string()),
        ];

        let spec = SessionSpec {
            profile_id: profile.id.clone(),
            profile_name: profile.name.clone(),
            program: resources.openconnect_exe.clone(),
            args,
            env,
            allowed_routes,
            internal_domains: effective.domains.clone(),
            gateway_ip,
            info_path: self.paths.info_path.clone(),
        };
        self.engine.begin(spec, password)
    }

    pub fn disconnect(&self) -> Result<(), String> {
        self.engine.request_disconnect()
    }

    pub fn submit_otp(&self, code: &str) -> Result<(), String> {
        self.engine.submit_otp(code)
    }

    pub fn status(&self) -> VpnStatus {
        self.engine.status()
    }

    pub fn get_logs(&self) -> Vec<LogEntry> {
        self.logs.snapshot()
    }

    pub fn clear_logs(&self) {
        self.logs.clear();
    }

    pub fn app_info(&self) -> AppInfo {
        let (resources_ready, resources_dir, openconnect_path, openconnect_version) =
            match self.resources.as_ref() {
                Some(resources) => {
                    let ready = resources.is_ready();
                    let version = if ready {
                        self.openconnect_version
                            .get_or_init(|| paths::openconnect_version(&resources.openconnect_exe))
                            .clone()
                    } else {
                        None
                    };
                    (
                        ready,
                        resources.root.display().to_string(),
                        resources.openconnect_exe.display().to_string(),
                        version,
                    )
                }
                None => (false, String::new(), String::new(), None),
            };
        AppInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            is_elevated: self.elevation,
            resources_ready,
            resources_dir,
            openconnect_path,
            openconnect_version,
            config_dir: self.paths.config_dir.display().to_string(),
            runtime_dir: self.paths.runtime_dir.display().to_string(),
            credential_backend: self.credential_backend.clone(),
        }
    }

    pub fn bootstrap(&self) -> Bootstrap {
        Bootstrap {
            profiles: self.list_profiles(),
            status: self.status(),
            logs: self.get_logs(),
            app_info: self.app_info(),
        }
    }

    /// Bersihkan aturan NRPT sisa sesi sebelumnya. Dipanggil sekali saat
    /// startup, sebelum UI dapat memulai sesi baru.
    pub fn startup_cleanup_nrpt(&self) {
        match self.network.cleanup_nrpt() {
            Ok(()) => {
                self.app_log("app", "Pembersihan aturan NRPT sisa saat startup selesai.");
            }
            Err(e) => {
                let message = if e.starts_with("Gagal membersihkan aturan NRPT") {
                    e
                } else {
                    format!("Gagal membersihkan aturan NRPT sisa saat startup: {e}")
                };
                self.app_log("app", format!("Peringatan: {message}"));
                self.engine.add_warning(message);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::MemoryCredentialStore;
    use crate::models::{PromptKind, VpnProtocol};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use tempfile::tempdir;

    struct TestObserver {
        logs: Arc<LogBuffer>,
        statuses: Mutex<Vec<VpnStatus>>,
    }

    impl TestObserver {
        fn new(logs: Arc<LogBuffer>) -> Self {
            Self {
                logs,
                statuses: Mutex::new(Vec::new()),
            }
        }
        fn logs_text(&self) -> String {
            self.logs
                .snapshot()
                .iter()
                .map(|l| format!("[{}] {}", l.stream, l.line))
                .collect::<Vec<_>>()
                .join("\n")
        }
    }

    impl StatusObserver for TestObserver {
        fn on_status(&self, status: &VpnStatus) {
            self.statuses.lock().unwrap().push(status.clone());
        }
        fn on_log(&self, entry: &LogEntry) {
            self.logs.push(entry.clone());
        }
    }

    struct TestNetwork {
        applied: Mutex<Vec<(Vec<String>, Vec<String>)>>,
        cleanup_count: AtomicUsize,
        fail_cleanup: AtomicBool,
    }

    impl TestNetwork {
        fn new() -> Self {
            Self {
                applied: Mutex::new(Vec::new()),
                cleanup_count: AtomicUsize::new(0),
                fail_cleanup: AtomicBool::new(false),
            }
        }
    }

    impl NetworkConfigurator for TestNetwork {
        fn apply_nrpt(&self, domains: &[String], dns_servers: &[String]) -> Result<(), String> {
            self.applied
                .lock()
                .unwrap()
                .push((domains.to_vec(), dns_servers.to_vec()));
            Ok(())
        }
        fn cleanup_nrpt(&self) -> Result<(), String> {
            self.cleanup_count.fetch_add(1, Ordering::SeqCst);
            if self.fail_cleanup.load(Ordering::SeqCst) {
                return Err("akses ditolak".into());
            }
            Ok(())
        }
        fn remove_gateway_route(&self, _gateway_ip: &str) {}
    }

    struct Harness {
        _dir: tempfile::TempDir,
        state: AppState,
        credentials: Arc<MemoryCredentialStore>,
        network: Arc<TestNetwork>,
        logs: Arc<LogBuffer>,
        observer: Arc<TestObserver>,
    }

    fn make_resource_fixture(root: &std::path::Path) {
        let oc = root.join("openconnect");
        let scripts = root.join("scripts");
        fs::create_dir_all(&oc).unwrap();
        fs::create_dir_all(&scripts).unwrap();
        fs::write(oc.join("openconnect.exe"), b"bukan-exe").unwrap();
        fs::write(oc.join("wintun.dll"), b"dll").unwrap();
        fs::write(oc.join("vpnc-script-win.js"), b"base").unwrap();
        fs::write(scripts.join("splitforti-script.js"), b"wrapper").unwrap();
    }

    impl Harness {
        fn new(elevation: bool, with_resources: bool) -> Self {
            let dir = tempdir().unwrap();
            let paths = AppPaths::from_dirs(dir.path().join("cfg"), dir.path().join("run"));
            let resources_dir = if with_resources {
                let root = dir.path().join("resources");
                make_resource_fixture(&root);
                Some(root)
            } else {
                None
            };
            let logs = Arc::new(LogBuffer::new(MAX_LOG_ENTRIES));
            let observer = Arc::new(TestObserver::new(logs.clone()));
            let credentials = Arc::new(MemoryCredentialStore::new());
            let network = Arc::new(TestNetwork::new());
            let state = AppState::new(AppStateConfig {
                paths,
                resources_dir,
                credentials: credentials.clone() as Arc<dyn CredentialStore>,
                network: network.clone() as Arc<dyn NetworkConfigurator>,
                observer: observer.clone() as Arc<dyn StatusObserver>,
                logs: logs.clone(),
                elevation,
                credential_backend: "Memori (uji)".into(),
            });
            Self {
                _dir: dir,
                state,
                credentials,
                network,
                logs,
                observer,
            }
        }

        fn draft(&self, name: &str, gateway: &str) -> VpnProfile {
            VpnProfile {
                name: name.into(),
                protocol: VpnProtocol::Fortinet,
                gateway: gateway.into(),
                username: "budi".into(),
                mtu: 1354,
                no_dtls: true,
                ..VpnProfile::default()
            }
        }

        async fn wait_disconnected(&self) -> VpnStatus {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(8);
            loop {
                let status = self.state.status();
                if status.phase == ConnectionPhase::Disconnected {
                    return status;
                }
                if tokio::time::Instant::now() >= deadline {
                    panic!(
                        "timeout menunggu disconnected; status: {status:?}\nlog:\n{}",
                        self.observer.logs_text()
                    );
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }

    #[test]
    fn save_profile_normalizes_allowlist_and_manages_password() {
        let h = Harness::new(true, false);
        let allowlist = "# halaman internal\n10.1.2.3/24\nhttps://GitLab.Example.com/path\n*.example.co.id\n10.0.0.0/8\n10.0.0.0/8\n";
        let profile = h.draft(" Kantor ", "https://VPN.Example.com/");
        let item = h
            .state
            .save_profile(profile.clone(), allowlist, Some("rahasia".into()), true)
            .unwrap();

        assert!(!item.profile.id.is_empty());
        assert_eq!(item.profile.name, "Kantor");
        assert_eq!(item.profile.gateway, "vpn.example.com:443");
        assert_eq!(item.profile.username, "budi");
        assert_eq!(item.profile.split_routes, vec!["10.1.2.0/24", "10.0.0.0/8"]);
        assert_eq!(
            item.profile.internal_domains,
            vec!["gitlab.example.com", ".example.co.id"]
        );
        assert!(item.has_saved_password);
        assert_eq!(
            h.credentials.get_password(&item.profile.id).unwrap().as_deref(),
            Some("rahasia")
        );

        // Password tidak boleh masuk profiles.json.
        let json = fs::read_to_string(h.state.paths().profiles_path.clone()).unwrap();
        assert!(!json.contains("rahasia"), "{json}");
        let (reloaded, warnings) = ProfileStore::load(h.state.paths().profiles_path.clone());
        assert!(warnings.is_empty());
        assert_eq!(reloaded.profiles().len(), 1);
        assert_eq!(reloaded.profiles()[0].name, "Kantor");

        // Simpan ulang dengan password kosong + checkbox aktif → password lama tetap.
        let mut edited = item.profile.clone();
        edited.name = "Kantor Baru".into();
        let updated = h
            .state
            .save_profile(edited.clone(), "10.0.0.0/8", None, true)
            .unwrap();
        assert_eq!(updated.profile.id, item.profile.id);
        assert_eq!(updated.profile.name, "Kantor Baru");
        assert!(updated.has_saved_password);
        assert_eq!(
            h.credentials.get_password(&item.profile.id).unwrap().as_deref(),
            Some("rahasia")
        );

        // Password baru menggantikan yang lama.
        let updated = h
            .state
            .save_profile(edited.clone(), "10.0.0.0/8", Some("baru".into()), true)
            .unwrap();
        assert_eq!(
            h.credentials.get_password(&updated.profile.id).unwrap().as_deref(),
            Some("baru")
        );

        // Checkbox nonaktif → password terhapus.
        let updated = h
            .state
            .save_profile(edited.clone(), "10.0.0.0/8", None, false)
            .unwrap();
        assert!(!updated.has_saved_password);
        assert_eq!(h.credentials.get_password(&updated.profile.id).unwrap(), None);
        assert_eq!(h.state.list_profiles().len(), 1);

        // Allowlist salah → error bernomor baris dan profil tidak berubah.
        let err = h
            .state
            .save_profile(edited, "10.0.0.0/8\nbukan entri valid!\n", None, true)
            .unwrap_err();
        assert!(err.contains("Baris 2"), "{err}");
        let stored = h.state.list_profiles();
        assert_eq!(stored[0].profile.name, "Kantor Baru");
        assert_eq!(stored[0].profile.split_routes, vec!["10.0.0.0/8"]);
    }

    #[test]
    fn delete_profile_removes_profile_and_credential() {
        let h = Harness::new(true, false);
        let item = h
            .state
            .save_profile(h.draft("Kantor", "vpn.example.com"), "10.0.0.0/8", Some("pw".into()), true)
            .unwrap();
        h.state.delete_profile(&item.profile.id).unwrap();
        assert!(h.state.list_profiles().is_empty());
        assert_eq!(h.credentials.get_password(&item.profile.id).unwrap(), None);
        // Idempoten.
        h.state.delete_profile(&item.profile.id).unwrap();
        h.state.delete_profile("tidak-ada").unwrap();
    }

    #[test]
    fn preview_import_hides_password_and_import_profile_stores_it() {
        let h = Harness::new(true, false);
        let config = "\
host = vpn.example.com
port = 10443
username = budi
password = rahasia-impor
trusted-cert = 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
set-routes = 1
";
        let preview = h.state.preview_import(config, Some("vpn.conf"), None, None).unwrap();
        assert_eq!(preview.format, "openfortivpn-config");
        assert!(preview.has_password);
        assert_eq!(preview.profile.gateway, "vpn.example.com:10443");
        assert_eq!(preview.profile.username, "budi");
        assert!(preview
            .profile
            .server_cert
            .as_deref()
            .unwrap()
            .starts_with("pin-sha256:"));
        let preview_json = serde_json::to_string(&preview).unwrap();
        assert!(!preview_json.contains("rahasia-impor"), "{preview_json}");
        // Profil hasil pratinjau belum tersimpan.
        assert!(h.state.list_profiles().is_empty());

        let result = h.state.import_profile(config, Some("vpn.conf"), None, None, true).unwrap();
        assert_eq!(result.format, "openfortivpn-config");
        assert!(result.has_password_imported);
        assert!(result.item.has_saved_password);
        assert_eq!(
            h.credentials
                .get_password(&result.item.profile.id)
                .unwrap()
                .as_deref(),
            Some("rahasia-impor")
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("0.0.0.0/0")),
            "{:?}",
            result.warnings
        );
        let json = fs::read_to_string(h.state.paths().profiles_path.clone()).unwrap();
        assert!(!json.contains("rahasia-impor"), "{json}");

        // Impor tanpa menyimpan password, juga dengan hint CLI.
        let cli = "openfortivpn vpn-lain.example.com:443 -u budi -p rahasia-cli";
        let result = h.state.import_profile(cli, None, None, None, false).unwrap();
        assert_eq!(result.format, "openfortivpn-cli");
        assert!(!result.has_password_imported);
        assert!(!result.item.has_saved_password);
        assert_eq!(
            h.credentials.get_password(&result.item.profile.id).unwrap(),
            None
        );
        assert_eq!(h.state.list_profiles().len(), 2);
    }

    #[test]
    fn preview_import_rejects_garbage() {
        let h = Harness::new(true, false);
        let err = h.state.preview_import("halo dunia", None, None, None).unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn forticlient_xml_import_decrypts_with_export_password_and_saves_vpn_password() {
        let h = Harness::new(true, false);
        let xml = r#"<?xml version="1.0" encoding="UTF-8" ?>
<forticlient_configuration generatedby="FCT-7.4.3.6002">
  <vpn><sslvpn><connections>
    <connection>
      <name>Kantor Pusat</name>
      <server>vpn.example.co.id:10443</server>
      <username><![CDATA[EncX 0001020304050607A2F4D67AB27019A214FEBA01A602C1EC85]]></username>
    </connection>
    <connection>
      <name>Cabang</name>
      <server>203.0.113.5:443</server>
      <username>plain-user</username>
    </connection>
  </connections></sslvpn></vpn>
  <user_configuration>
    <value key="Sslvpn\Tunnels\Kantor Pusat" name="DATA2" type="1" data="EncX 08090A0B0C0D0E0F8E6F62EAF549D6FB7DCC175781870E9ED4280C785C4EB4E1" enc="1" />
  </user_configuration>
</forticlient_configuration>"#;

        let preview = h
            .state
            .preview_import(xml, Some("vpn.conf"), Some("12345678"), None)
            .unwrap();
        assert_eq!(preview.format, "forticlient-xml");
        assert_eq!(preview.selected_option, Some(0));
        assert_eq!(preview.options.len(), 2);
        assert_eq!(preview.profile.username, "alice");
        assert!(preview.has_password);
        let preview_json = serde_json::to_string(&preview).unwrap();
        assert!(!preview_json.contains("s3cr3t"), "{preview_json}");
        assert!(!preview_json.contains("12345678"), "{preview_json}");

        let err = h
            .state
            .preview_import(xml, Some("vpn.conf"), Some("salah"), None)
            .unwrap_err();
        assert!(err.contains("password ekspor"), "{err}");

        let result = h
            .state
            .import_profile(xml, Some("vpn.conf"), Some("12345678"), Some(0), true)
            .unwrap();
        assert_eq!(result.format, "forticlient-xml");
        assert!(result.has_password_imported);
        assert!(result.item.has_saved_password);
        assert_eq!(result.item.profile.username, "alice");
        assert_eq!(
            h.credentials
                .get_password(&result.item.profile.id)
                .unwrap()
                .as_deref(),
            Some("s3cr3t")
        );
        let json = fs::read_to_string(&h.state.paths().profiles_path).unwrap();
        assert!(!json.contains("s3cr3t"), "{json}");
        assert!(!json.contains("12345678"), "{json}");

        // Koneksi lain dapat dipilih dan tidak punya password tersimpan.
        let result = h
            .state
            .import_profile(xml, Some("vpn.conf"), Some("12345678"), Some(1), true)
            .unwrap();
        assert_eq!(result.item.profile.name, "Cabang");
        assert!(!result.has_password_imported);
        assert!(!result.item.has_saved_password);
        assert_eq!(h.state.list_profiles().len(), 2);
    }

    #[test]
    fn connect_preflight_errors_are_clear() {
        // 1. Profil tidak ditemukan.
        let ready = Harness::new(true, true);
        let err = ready.state.connect("tidak-ada", Some("pw".into()), false).unwrap_err();
        assert!(err.contains("tidak ditemukan"), "{err}");

        // 2. Allowlist kosong.
        let no_allow = ready
            .state
            .save_profile(ready.draft("Kosong", "103.229.164.113:10443"), "", Some("pw".into()), true)
            .unwrap();
        let err = ready
            .state
            .connect(&no_allow.profile.id, None, false)
            .unwrap_err();
        assert!(err.contains("Daftar halaman internal masih kosong"), "{err}");

        // 3. Bukan Administrator.
        let not_admin = Harness::new(false, true);
        let admin_item = not_admin
            .state
            .save_profile(
                not_admin.draft("Kantor", "103.229.164.113:10443"),
                "10.0.0.0/8\n",
                Some("pw".into()),
                true,
            )
            .unwrap();
        let err = not_admin
            .state
            .connect(&admin_item.profile.id, None, false)
            .unwrap_err();
        assert!(err.contains("Administrator"), "{err}");

        // 4. Resource belum lengkap.
        let no_res = Harness::new(true, false);
        let item = no_res
            .state
            .save_profile(no_res.draft("Kantor", "103.229.164.113:10443"), "10.0.0.0/8\n", Some("pw".into()), true)
            .unwrap();
        let err = no_res.state.connect(&item.profile.id, None, false).unwrap_err();
        assert!(err.contains("Resource OpenConnect belum lengkap"), "{err}");

        // 5. Password belum tersimpan.
        let no_pw = Harness::new(true, true);
        let item = no_pw
            .state
            .save_profile(no_pw.draft("Kantor", "103.229.164.113:10443"), "10.0.0.0/8\n", None, true)
            .unwrap();
        let err = no_pw.state.connect(&item.profile.id, None, false).unwrap_err();
        assert!(err.contains("Password belum tersimpan"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_writes_runtime_files_manages_password_and_reports_spawn_failure() {
        let h = Harness::new(true, true);
        let item = h
            .state
            .save_profile(
                h.draft("Kantor", "103.229.164.113:10443"),
                "10.0.0.0/8\n192.168.15.0/24\n*.example.co.id\n",
                Some("pw-awal".into()),
                true,
            )
            .unwrap();
        let id = item.profile.id.clone();

        // Password tersimpan dipakai saat argumen password kosong.
        h.state.connect(&id, None, false).unwrap();
        assert_eq!(h.state.status().phase, ConnectionPhase::Connecting);

        // Berkas runtime ditulis sebelum proses dijalankan.
        let routes = fs::read_to_string(&h.state.paths().routes_path).unwrap();
        assert!(routes.contains("# SplitForti active routes"), "{routes}");
        assert!(routes.contains("10.0.0.0/8\n"), "{routes}");
        assert!(routes.contains("192.168.15.0/24\n"), "{routes}");
        assert!(!routes.contains("example.co.id"), "{routes}");
        let gateway = fs::read_to_string(&h.state.paths().gateway_path).unwrap();
        assert_eq!(gateway.trim(), "103.229.164.113");

        // Exe palsu bukan executable valid → engine melaporkan kegagalan spawn.
        let status = h.wait_disconnected().await;
        let err = status.last_error.unwrap();
        assert!(err.contains("Gagal menjalankan"), "{err}");
        assert!(h.observer.logs_text().contains("Gagal menjalankan"));
        // Password tidak bocor ke log.
        assert!(!h.observer.logs_text().contains("pw-awal"));

        // Argumen eksplisit + remember=true → tersimpan.
        h.state.connect(&id, Some("pw-baru".into()), true).unwrap();
        assert_eq!(
            h.credentials.get_password(&id).unwrap().as_deref(),
            Some("pw-baru")
        );
        let _ = h.wait_disconnected().await;

        // Argumen eksplisit + remember=false → password tersimpan dihapus.
        h.state.connect(&id, Some("pw-sementara".into()), false).unwrap();
        assert_eq!(h.credentials.get_password(&id).unwrap(), None);
        let _ = h.wait_disconnected().await;

        // Tanpa password tersimpan harus gagal sebelum spawn.
        let err = h.state.connect(&id, None, false).unwrap_err();
        assert!(err.contains("Password belum tersimpan"), "{err}");
        assert_eq!(h.state.status().phase, ConnectionPhase::Disconnected);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_rejects_when_already_connecting() {
        let h = Harness::new(true, true);
        let item = h
            .state
            .save_profile(
                h.draft("Kantor", "103.229.164.113:10443"),
                "10.0.0.0/8\n",
                Some("pw".into()),
                true,
            )
            .unwrap();
        h.state.connect(&item.profile.id, None, false).unwrap();
        let err = h
            .state
            .connect(&item.profile.id, None, false)
            .unwrap_err();
        assert!(err.contains("Masih ada sesi VPN yang aktif"), "{err}");
        let _ = h.wait_disconnected().await;
    }

    #[test]
    fn corrupt_profile_file_warns_in_status_and_logs() {
        let dir = tempdir().unwrap();
        let paths = AppPaths::from_dirs(dir.path().join("cfg"), dir.path().join("run"));
        fs::create_dir_all(&paths.config_dir).unwrap();
        fs::write(&paths.profiles_path, "{ json rusak").unwrap();

        let logs = Arc::new(LogBuffer::new(MAX_LOG_ENTRIES));
        let observer = Arc::new(TestObserver::new(logs.clone()));
        let state = AppState::new(AppStateConfig {
            paths,
            resources_dir: None,
            credentials: Arc::new(MemoryCredentialStore::new()),
            network: Arc::new(TestNetwork::new()),
            observer: observer.clone() as Arc<dyn StatusObserver>,
            logs: logs.clone(),
            elevation: false,
            credential_backend: "Memori (uji)".into(),
        });

        let boot = state.bootstrap();
        assert!(boot.profiles.is_empty());
        assert!(
            boot.status.warnings.iter().any(|w| w.contains("rusak")),
            "{:?}",
            boot.status.warnings
        );
        assert!(
            boot.logs.iter().any(|l| l.line.contains("rusak")),
            "{:?}",
            boot.logs
        );
        assert!(state.paths().profiles_backup_path.exists());
        assert_eq!(boot.app_info.version, env!("CARGO_PKG_VERSION"));
        assert!(!boot.app_info.is_elevated);
        assert!(!boot.app_info.resources_ready);
        assert_eq!(boot.app_info.credential_backend, "Memori (uji)");
        assert_eq!(boot.status.phase, ConnectionPhase::Disconnected);
        // Peringatan status juga dikirim ke observer.
        assert!(observer.statuses.lock().unwrap().iter().any(|s| !s.warnings.is_empty()));
    }

    #[test]
    fn startup_cleanup_logs_success_and_failure() {
        let h = Harness::new(true, false);
        h.state.startup_cleanup_nrpt();
        assert_eq!(h.network.cleanup_count.load(Ordering::SeqCst), 1);
        assert!(h.observer.logs_text().contains("Pembersihan aturan NRPT"));
        assert!(h.state.status().warnings.is_empty());

        h.network.fail_cleanup.store(true, Ordering::SeqCst);
        h.state.startup_cleanup_nrpt();
        assert_eq!(h.network.cleanup_count.load(Ordering::SeqCst), 2);
        let text = h.observer.logs_text();
        assert!(text.contains("akses ditolak"), "{text}");
        let warnings = h.state.status().warnings;
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("NRPT"), "{warnings:?}");
    }

    #[test]
    fn log_buffer_keeps_last_entries_and_clears() {
        let buffer = LogBuffer::new(3);
        for i in 0..5 {
            buffer.push(LogEntry {
                timestamp_ms: i,
                stream: "app".into(),
                line: format!("baris {i}"),
            });
        }
        let lines: Vec<String> = buffer.snapshot().into_iter().map(|l| l.line).collect();
        assert_eq!(lines, vec!["baris 2", "baris 3", "baris 4"]);
        buffer.clear();
        assert!(buffer.snapshot().is_empty());
    }

    #[test]
    fn gateway_ip_extraction() {
        assert_eq!(gateway_ipv4("103.229.164.113:10443").as_deref(), Some("103.229.164.113"));
        assert_eq!(gateway_ipv4("vpn.example.com:443"), None);
        assert_eq!(gateway_ipv4("[2001:db8::1]:443"), None);
    }

    #[test]
    fn app_info_reports_ready_resources() {
        let h = Harness::new(true, true);
        let info = h.state.app_info();
        assert!(info.resources_ready);
        assert!(info.is_elevated);
        assert!(info.openconnect_path.ends_with("openconnect.exe"));
        assert!(info.resources_dir.ends_with("resources"));
        // Exe palsu bukan executable valid → versi None, tidak error.
        assert_eq!(info.openconnect_version, None);
    }

    #[test]
    fn preview_allowlist_helpers_still_available() {
        let preview = crate::allowlist::parse_allowlist_text("10.0.0.0/8\n# komentar\n*.internal\n");
        assert_eq!(preview.routes, vec!["10.0.0.0/8"]);
        assert_eq!(preview.domains, vec![".internal"]);
        assert!(preview.errors.is_empty());
    }

    #[test]
    fn warning_from_startup_is_logged_with_correct_streams() {
        let h = Harness::new(true, false);
        h.state.app_log("app", "halo");
        let entries = h.logs.snapshot();
        let last = entries.last().unwrap();
        assert_eq!(last.stream, "app");
        assert_eq!(last.line, "halo");
        assert!(last.timestamp_ms > 0);
    }

    #[test]
    fn prompt_kind_untouched_sanity() {
        // Memastikan model prompt tetap tersedia untuk UI.
        let _ = PromptKind::Otp;
        let _ = PromptKind::Prompt;
    }
}
