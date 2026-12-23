//! State aplikasi dan logika perintah Tauri.
//!
//! Modul ini sengaja tidak bergantung pada widget/jendela Tauri agar dapat
//! diuji dengan `MemoryCredentialStore` dan `NetworkConfigurator` palsu.

use std::collections::VecDeque;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::allowlist::{
    build_openconnect_args, normalize_profile, parse_allowlist_text, validate_for_connect,
    AllowlistTestResult,
};
use crate::backup::{
    self, BackupExport, BackupImportMode, BackupImportResult, BackupPreview,
};
use crate::credentials::CredentialStore;
use crate::diagnostics::{
    self, DiagnosticsBundle, DiagnosticsInput, LogExport, SystemNetworkSnapshot,
};
use crate::netdiag::{self, NetworkDiagnosticsContext, NetworkDiagnosticsReport};
use crate::engine::{SessionSpec, StatusObserver, VpnEngine};
use crate::importers::{parse_import_all_with, parse_import_with, ImportOptions};
use crate::models::{
    AllowlistPreview, AppInfo, AppSettings, Bootstrap, ConnectionPhase, ImportAllResult,
    ImportCommitResult, ImportPreview, LogEntry, ProfileListItem, TotpCode, VpnProfile,
    VpnStatus,
};
use crate::network::NetworkConfigurator;
use crate::paths::{self, AppPaths, ResourcePaths};
use crate::reconnect::{AutoReconnect, ReconnectOutcome, ReconnectPolicy, TriggerOutcome};
use crate::runtime_info::RuntimeInfo;
use crate::settings::{validate_settings, AutostartManager, SettingsStore};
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
    /// Pengelola autostart Windows; pada pengujian memakai implementasi palsu.
    pub autostart: Arc<dyn AutostartManager>,
}

/// State bersama untuk semua perintah Tauri.
pub struct AppState {
    paths: AppPaths,
    resources: Option<ResourcePaths>,
    profiles: Mutex<ProfileStore>,
    settings: Mutex<SettingsStore>,
    autostart: Arc<dyn AutostartManager>,
    credentials: Arc<dyn CredentialStore>,
    network: Arc<dyn NetworkConfigurator>,
    engine: Arc<VpnEngine>,
    observer: Arc<dyn StatusObserver>,
    logs: Arc<LogBuffer>,
    elevation: bool,
    credential_backend: String,
    openconnect_version: OnceLock<Option<String>>,
    reconnect: Mutex<AutoReconnect>,
    /// Menserialkan connect manual/startup, percobaan reconnect, disconnect,
    /// dan shutdown agar tidak pernah ada dua sesi dimulai bersamaan.
    connect_gate: Mutex<()>,
    shutting_down: AtomicBool,
}

/// Observer yang meneruskan status ke `AppState` (untuk auto-reconnect dan
/// overlay status reconnect) sebelum diteruskan ke observer asli.
struct HookObserver {
    inner: Arc<dyn StatusObserver>,
    target: OnceLock<Weak<AppState>>,
}

impl StatusObserver for HookObserver {
    fn on_status(&self, status: &VpnStatus) {
        if let Some(state) = self.target.get().and_then(|weak| weak.upgrade()) {
            let adjusted = state.handle_engine_status(status);
            self.inner.on_status(&adjusted);
        } else {
            self.inner.on_status(status);
        }
    }

    fn on_log(&self, entry: &LogEntry) {
        self.inner.on_log(entry);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectOrigin {
    Manual,
    Startup,
    Reconnect,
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

/// Nama unik untuk hasil duplikasi profil (maksimal 100 karakter).
fn unique_copy_name(base: &str, existing_lower: &[String]) -> String {
    let base = base.trim();
    let mut attempt: u32 = 1;
    loop {
        let suffix = if attempt == 1 {
            " (copy)".to_string()
        } else {
            format!(" (copy {attempt})")
        };
        let max_base = 100usize.saturating_sub(suffix.chars().count());
        let mut truncated: String = base.chars().take(max_base).collect();
        truncated = truncated.trim_end().to_string();
        if truncated.is_empty() {
            truncated = "VPN".to_string();
        }
        let candidate = format!("{truncated}{suffix}");
        if !existing_lower
            .iter()
            .any(|name| name == &candidate.to_lowercase())
        {
            return candidate;
        }
        attempt += 1;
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
    pub fn new(config: AppStateConfig) -> Arc<Self> {
        let AppStateConfig {
            paths,
            resources_dir,
            credentials,
            network,
            observer,
            logs,
            elevation,
            credential_backend,
            autostart,
        } = config;

        let mut warnings: Vec<String> = Vec::new();
        if let Err(e) = paths.ensure_dirs() {
            warnings.push(e);
        }
        let (store, store_warnings) = ProfileStore::load(&paths.profiles_path);
        warnings.extend(store_warnings);
        let (settings_store, settings_warnings) = SettingsStore::load(&paths.settings_path);
        warnings.extend(settings_warnings);

        let resources = resources_dir.map(|dir| ResourcePaths::from_root(absolutize(dir)));
        let hook = Arc::new(HookObserver {
            inner: observer.clone(),
            target: OnceLock::new(),
        });
        let engine = Arc::new(VpnEngine::new(network.clone(), hook.clone()));

        let state = Arc::new(Self {
            paths,
            resources,
            profiles: Mutex::new(store),
            settings: Mutex::new(settings_store),
            autostart,
            credentials,
            network,
            engine,
            observer,
            logs,
            elevation,
            credential_backend,
            openconnect_version: OnceLock::new(),
            reconnect: Mutex::new(AutoReconnect::new(ReconnectPolicy::default())),
            connect_gate: Mutex::new(()),
            shutting_down: AtomicBool::new(false),
        });
        let _ = hook.target.set(Arc::downgrade(&state));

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

    fn lock_settings(&self) -> MutexGuard<'_, SettingsStore> {
        self.settings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_reconnect(&self) -> MutexGuard<'_, AutoReconnect> {
        self.reconnect
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_connect_gate(&self) -> MutexGuard<'_, ()> {
        self.connect_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Preferensi aplikasi yang sedang aktif.
    pub fn settings(&self) -> AppSettings {
        self.lock_settings().settings().clone()
    }

    /// Kirim status engine saat ini (dengan overlay reconnect) ke observer.
    fn emit_current_status(&self) {
        let status = self.status();
        self.observer.on_status(&status);
    }

    /// Dipanggil dari `HookObserver` setiap engine mengirim status.
    fn handle_engine_status(self: &Arc<Self>, status: &VpnStatus) -> VpnStatus {
        let enabled = self.lock_settings().settings().auto_reconnect;
        let shutting_down = self.shutting_down.load(Ordering::SeqCst);
        let (out, outcome) = {
            let mut rec = self.lock_reconnect();
            let outcome = if shutting_down {
                rec.cancel_for_shutdown();
                ReconnectOutcome::None
            } else {
                match status.phase {
                    ConnectionPhase::Connected => {
                        rec.on_connected();
                        ReconnectOutcome::None
                    }
                    ConnectionPhase::Disconnected => {
                        rec.on_engine_disconnected(status.last_error.as_deref(), enabled)
                    }
                    ConnectionPhase::Connecting | ConnectionPhase::Disconnecting => {
                        ReconnectOutcome::None
                    }
                }
            };
            let mut out = status.clone();
            out.reconnect = rec.status().cloned();
            (out, outcome)
        };
        match outcome {
            ReconnectOutcome::Schedule {
                generation,
                attempt,
                delay,
            } => {
                let status = self.lock_reconnect();
                let max = status.policy().max_attempts;
                drop(status);
                self.app_log(
                    "app",
                    format!(
                        "Reconnect otomatis dijadwalkan (percobaan {attempt}/{max}) dalam {} detik.",
                        delay.as_secs() + if delay.subsec_nanos() > 0 { 1 } else { 0 }
                    ),
                );
                self.spawn_reconnect_timer(generation, delay);
            }
            ReconnectOutcome::Failed { attempt } => {
                self.app_log(
                    "app",
                    format!("Reconnect otomatis gagal setelah {attempt} percobaan."),
                );
            }
            ReconnectOutcome::None | ReconnectOutcome::Cleared => {}
        }
        out
    }

    fn spawn_reconnect_timer(self: &Arc<Self>, generation: u64, delay: Duration) {
        let weak = Arc::downgrade(self);
        let task = async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if let Some(state) = weak.upgrade() {
                state.reconnect_timer_fired(generation);
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(task);
            }
            Err(_) => {
                self.app_log(
                    "app",
                    "Peringatan: timer reconnect tidak dapat dijadwalkan tanpa runtime Tokio.",
                );
            }
        }
    }

    fn reconnect_timer_fired(self: &Arc<Self>, generation: u64) {
        let _gate = self.lock_connect_gate();
        if self.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let enabled = self.lock_settings().settings().auto_reconnect;
        if !enabled {
            let changed = self.lock_reconnect().set_enabled(false);
            if changed {
                self.emit_current_status();
            }
            return;
        }
        let attempt = self.lock_reconnect().on_attempt_started(generation);
        let Some(attempt) = attempt else {
            return;
        };
        let profile_id = self
            .lock_reconnect()
            .target_profile()
            .map(str::to_string)
            .unwrap_or_default();
        if profile_id.is_empty() {
            self.reconnect_attempt_failed(generation, "Profil target reconnect tidak diketahui".into());
            return;
        }
        if self.engine.phase() != ConnectionPhase::Disconnected {
            self.reconnect_attempt_failed(
                generation,
                "Masih ada sesi VPN yang aktif; reconnect ditunda".into(),
            );
            return;
        }
        let max = self.lock_reconnect().policy().max_attempts;
        self.app_log(
            "app",
            format!("Mencoba reconnect otomatis (percobaan {attempt}/{max})."),
        );
        self.emit_current_status();
        if let Err(error) =
            self.start_connect_inner(&profile_id, None, false, ConnectOrigin::Reconnect)
        {
            self.reconnect_attempt_failed(generation, error);
        }
    }

    fn reconnect_attempt_failed(self: &Arc<Self>, generation: u64, error: String) {
        let enabled = self.lock_settings().settings().auto_reconnect;
        let outcome = if enabled {
            self.lock_reconnect()
                .on_attempt_preflight_failed(generation, &error)
        } else {
            self.lock_reconnect().set_enabled(false);
            ReconnectOutcome::None
        };
        if outcome == ReconnectOutcome::None {
            return;
        }
        self.app_log(
            "app",
            format!("Percobaan reconnect gagal: {error}"),
        );
        self.emit_current_status();
        match outcome {
            ReconnectOutcome::Schedule {
                generation,
                attempt,
                delay,
            } => {
                let max = self.lock_reconnect().policy().max_attempts;
                self.app_log(
                    "app",
                    format!(
                        "Reconnect otomatis dijadwalkan ulang (percobaan {attempt}/{max}) dalam {} detik.",
                        delay.as_secs() + if delay.subsec_nanos() > 0 { 1 } else { 0 }
                    ),
                );
                self.spawn_reconnect_timer(generation, delay);
            }
            ReconnectOutcome::Failed { attempt } => {
                self.app_log(
                    "app",
                    format!("Reconnect otomatis gagal setelah {attempt} percobaan: {error}"),
                );
            }
            ReconnectOutcome::None | ReconnectOutcome::Cleared => {}
        }
    }

    /// Simpan ID profil terakhir yang berhasil memulai sesi (best-effort).
    fn remember_last_profile(&self, profile_id: &str) {
        let error = {
            let mut store = self.lock_settings();
            if store.settings().last_profile_id.as_deref() == Some(profile_id) {
                None
            } else {
                let mut next = store.settings().clone();
                next.last_profile_id = Some(profile_id.to_string());
                match validate_settings(next).and_then(|next| store.set(next)) {
                    Ok(_) => None,
                    Err(e) => Some(e),
                }
            }
        };
        if let Some(error) = error {
            self.app_log(
                "app",
                format!("Peringatan: gagal menyimpan profil terakhir: {error}"),
            );
        }
    }

    /// Perbarui metadata `last_used_at` profil (best-effort setelah sesi dimulai).
    fn mark_profile_used(&self, profile_id: &str) {
        let timestamp = now_ms();
        if timestamp == 0 {
            return;
        }
        if let Err(error) = self
            .lock_profiles()
            .touch_last_used(profile_id, timestamp as i64)
        {
            self.app_log(
                "app",
                format!("Peringatan: gagal memperbarui waktu terakhir profil dipakai: {error}"),
            );
        }
    }

    fn clear_last_profile_if(&self, profile_id: &str) {
        let error = {
            let mut store = self.lock_settings();
            if store.settings().last_profile_id.as_deref() != Some(profile_id) {
                None
            } else {
                let mut next = store.settings().clone();
                next.last_profile_id = None;
                match validate_settings(next).and_then(|next| store.set(next)) {
                    Ok(_) => None,
                    Err(e) => Some(e),
                }
            }
        };
        if let Some(error) = error {
            self.app_log(
                "app",
                format!("Peringatan: gagal menghapus profil terakhir: {error}"),
            );
        }
    }

    /// Terapkan perubahan preferensi yang memengaruhi auto-reconnect.
    fn handle_settings_saved(&self, previous: &AppSettings, saved: &AppSettings) {
        let _ = previous;
        if !saved.auto_reconnect {
            let changed = self.lock_reconnect().set_enabled(false);
            if changed {
                self.emit_current_status();
            }
        }
    }

    /// Terapkan preferensi yang dikirim dari halaman Settings. `last_profile_id`
    /// dimiliki backend (diperbarui saat connect dan dihapus saat profil dihapus)
    /// sehingga salinan lama dari UI tidak boleh menimpa atau menghapusnya.
    pub fn apply_ui_settings(&self, mut settings: AppSettings) -> Result<AppSettings, String> {
        settings.last_profile_id = self.settings().last_profile_id;
        self.set_settings(settings)
    }

    /// Validasi, terapkan perubahan autostart Windows bila perlu, lalu simpan
    /// preferensi secara atomik. Registry tidak disentuh saat autostart tetap
    /// nonaktif. Bila penulisan gagal, perubahan registry dikembalikan.
    pub fn set_settings(&self, settings: AppSettings) -> Result<AppSettings, String> {
        let next = validate_settings(settings)?;
        let mut store = self.lock_settings();
        let previous = store.settings().clone();
        let autostart_changed = previous.start_with_windows != next.start_with_windows
            || (next.start_with_windows
                && previous.start_minimized != next.start_minimized);
        if autostart_changed {
            self.autostart
                .apply(next.start_with_windows, next.start_minimized)?;
        }
        match store.set(next) {
            Ok(saved) => {
                drop(store);
                self.app_log("app", "Pengaturan aplikasi disimpan.");
                self.handle_settings_saved(&previous, &saved);
                Ok(saved)
            }
            Err(error) => {
                if autostart_changed {
                    if let Err(revert_error) = self
                        .autostart
                        .apply(previous.start_with_windows, previous.start_minimized)
                    {
                        self.app_log(
                            "app",
                            format!(
                                "Peringatan: gagal mengembalikan autostart Windows: {revert_error}"
                            ),
                        );
                    }
                }
                Err(error)
            }
        }
    }

    fn has_saved_password(&self, profile_id: &str) -> bool {
        match self.credentials.get_password(profile_id) {
            Ok(Some(password)) => !password.is_empty(),
            _ => false,
        }
    }

    fn has_saved_totp_secret(&self, profile_id: &str) -> bool {
        match self.credentials.get_totp_secret(profile_id) {
            Ok(Some(secret)) => !secret.trim().is_empty(),
            _ => false,
        }
    }

    fn list_item(&self, profile: VpnProfile) -> ProfileListItem {
        let has_saved_password = self.has_saved_password(&profile.id);
        let has_saved_totp_secret = self.has_saved_totp_secret(&profile.id);
        ProfileListItem {
            profile,
            has_saved_password,
            has_saved_totp_secret,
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

    /// Nama profil terakhir yang tersimpan untuk aksi cepat tray, bila profil
    /// tersebut masih ada.
    pub fn last_profile_name(&self) -> Option<String> {
        let profile_id = self.lock_settings().settings().last_profile_id.clone()?;
        let store = self.lock_profiles();
        store.get(&profile_id).map(|profile| profile.name.clone())
    }

    /// Simpan profil (baru atau perbarui) beserta opsinya. Allowlist berlaku
    /// global untuk semua profil sehingga tidak lagi disimpan di profil.
    pub fn save_profile(
        &self,
        profile: VpnProfile,
        password: Option<String>,
        save_password: bool,
    ) -> Result<ProfileListItem, String> {
        self.save_profile_with_totp(profile, password, save_password, None)
    }

    /// Simpan profil beserta password dan (opsional) secret TOTP baru.
    ///
    /// Secret TOTP hanya diterima lewat parameter ini dan langsung disimpan ke
    /// Credential Manager dengan kunci terpisah; tidak pernah masuk `profiles.json`.
    /// Bila `profile.totp` kosong, secret TOTP tersimpan dihapus. Bila
    /// `totp_secret` kosong sedangkan `profile.totp` ada, secret lama dipertahankan.
    pub fn save_profile_with_totp(
        &self,
        mut profile: VpnProfile,
        password: Option<String>,
        save_password: bool,
        totp_secret: Option<String>,
    ) -> Result<ProfileListItem, String> {
        profile.id = profile.id.trim().to_string();
        profile.split_routes.clear();
        profile.internal_domains.clear();
        let normalized = normalize_profile(profile)?;

        let new_secret = totp_secret
            .map(|secret| secret.trim().to_string())
            .filter(|secret| !secret.is_empty());
        let existing_secret = !normalized.id.is_empty()
            && self.has_saved_totp_secret(&normalized.id);
        if let Some(secret) = new_secret.as_deref() {
            crate::totp::validate_secret(secret)?;
            if normalized.totp.is_none() {
                return Err(
                    "Konfigurasi TOTP belum diaktifkan; aktifkan TOTP sebelum menyimpan secret"
                        .into(),
                );
            }
        }
        if normalized.totp.is_some() && new_secret.is_none() && !existing_secret {
            return Err("Secret TOTP wajib diisi untuk mengaktifkan TOTP".into());
        }

        let saved = self.lock_profiles().upsert(normalized)?;
        self.apply_password(&saved.id, password, save_password)?;
        let totp_result = if saved.totp.is_none() {
            self.credentials.delete_totp_secret(&saved.id)
        } else if let Some(secret) = new_secret.as_deref() {
            self.credentials.set_totp_secret(&saved.id, secret)
        } else {
            Ok(())
        };
        if let Err(error) = totp_result {
            return Err(format!(
                "Profil tersimpan, tetapi gagal menyimpan secret TOTP: {error}"
            ));
        }
        Ok(self.list_item(saved))
    }

    /// Hapus konfigurasi dan secret TOTP tersimpan untuk sebuah profil.
    pub fn remove_profile_totp(&self, profile_id: &str) -> Result<ProfileListItem, String> {
        let id = profile_id.trim();
        let mut profile = {
            let store = self.lock_profiles();
            store
                .get(id)
                .cloned()
                .ok_or_else(|| format!("Profil tidak ditemukan: {id}"))?
        };
        profile.totp = None;
        let saved = self.lock_profiles().upsert(profile)?;
        self.credentials.delete_totp_secret(&saved.id).map_err(|error| {
            format!("Profil tersimpan, tetapi gagal menghapus secret TOTP: {error}")
        })?;
        self.app_log("app", "TOTP dihapus untuk profil yang dipilih.");
        Ok(self.list_item(saved))
    }

    /// Hasilkan kode TOTP saat ini untuk profil. Secret tidak pernah dikembalikan.
    pub fn current_totp_code(&self, profile_id: &str) -> Result<TotpCode, String> {
        let id = profile_id.trim();
        let config = {
            let store = self.lock_profiles();
            let profile = store
                .get(id)
                .ok_or_else(|| format!("Profil tidak ditemukan: {id}"))?;
            profile
                .totp
                .clone()
                .ok_or_else(|| "Profil ini belum mengaktifkan TOTP".to_string())?
        };
        let secret = self
            .credentials
            .get_totp_secret(id)
            .map_err(|error| format!("Gagal membaca secret TOTP tersimpan: {error}"))?
            .filter(|secret| !secret.trim().is_empty())
            .ok_or_else(|| "Secret TOTP belum tersimpan untuk profil ini".to_string())?;
        let now = now_ms();
        let timestamp_secs = now / 1000;
        let code = crate::totp::generate_code(&secret, timestamp_secs, config.digits, config.period)?;
        let remaining_seconds = crate::totp::remaining_seconds(timestamp_secs, config.period)?;
        Ok(TotpCode {
            code,
            digits: config.digits,
            period: config.period,
            remaining_seconds,
            generated_at_ms: now,
        })
    }

    /// Verifikasi kode TOTP terhadap secret tersimpan dengan toleransi
    /// pergeseran jam kecil (±1 langkah).
    pub fn verify_totp_code(&self, profile_id: &str, code: &str) -> Result<bool, String> {
        let id = profile_id.trim();
        let config = {
            let store = self.lock_profiles();
            let profile = store
                .get(id)
                .ok_or_else(|| format!("Profil tidak ditemukan: {id}"))?;
            profile
                .totp
                .clone()
                .ok_or_else(|| "Profil ini belum mengaktifkan TOTP".to_string())?
        };
        let secret = self
            .credentials
            .get_totp_secret(id)
            .map_err(|error| format!("Gagal membaca secret TOTP tersimpan: {error}"))?
            .filter(|secret| !secret.trim().is_empty())
            .ok_or_else(|| "Secret TOTP belum tersimpan untuk profil ini".to_string())?;
        crate::totp::verify_code(
            &secret,
            code,
            now_ms() / 1000,
            config.digits,
            config.period,
            crate::totp::DEFAULT_SKEW_STEPS,
        )
    }

    /// Allowlist global yang berlaku untuk semua profil.
    pub fn allowlist(&self) -> AllowlistPreview {
        self.lock_profiles().allowlist()
    }

    /// Parse lalu simpan teks allowlist global. Gagal bila ada satu saja entri
    /// salah dan allowlist lama tidak berubah.
    pub fn set_allowlist(&self, text: &str) -> Result<AllowlistPreview, String> {
        let preview = parse_allowlist_text(text);
        if !preview.errors.is_empty() {
            return Err(preview.errors.join("\n"));
        }
        self.lock_profiles()
            .set_allowlist(preview.routes.clone(), preview.domains.clone())?;
        self.app_log(
            "app",
            format!(
                "Allowlist global disimpan: {} rute IPv4, {} domain internal.",
                preview.routes.len(),
                preview.domains.len()
            ),
        );
        Ok(preview)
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
        if let Err(e) = self.credentials.delete_totp_secret(id) {
            self.app_log(
                "app",
                format!("Peringatan: gagal menghapus secret TOTP tersimpan profil: {e}"),
            );
        }
        self.clear_last_profile_if(id);
        Ok(())
    }

    /// Duplikasi profil dengan ID baru. Kredensial (password/secret TOTP) tidak
    /// pernah disalin: profil baru selalu mulai tanpa password/TOTP tersimpan.
    pub fn duplicate_profile(&self, id: &str) -> Result<ProfileListItem, String> {
        let mut store = self.lock_profiles();
        let source = store
            .get(id)
            .cloned()
            .ok_or_else(|| format!("Profil tidak ditemukan: {id}"))?;
        let existing_names: Vec<String> = store
            .profiles()
            .iter()
            .map(|p| p.name.to_lowercase())
            .collect();

        let mut copy = source;
        copy.id.clear();
        copy.name = unique_copy_name(&copy.name, &existing_names);
        copy.order = 0;
        copy.last_used_at = None;
        copy.split_routes.clear();
        copy.internal_domains.clear();
        copy.totp = None;
        let normalized = normalize_profile(copy)?;
        // Simpan tanpa menyentuh Credential Manager agar password dan secret
        // TOTP tidak pernah tersalin ke profil baru.
        let saved = store.upsert(normalized)?;
        Ok(self.list_item(saved))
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
        let normalized = normalize_profile(parsed.preview.profile)?;
        let routes = normalized.split_routes.clone();
        let domains = normalized.internal_domains.clone();
        let mut profile = normalized;
        profile.split_routes.clear();
        profile.internal_domains.clear();
        let saved = self
            .lock_profiles()
            .upsert_many_with_allowlist(vec![profile], &routes, &domains)?
            .pop()
            .ok_or_else(|| "Profil hasil impor tidak tersimpan".to_string())?;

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

    /// Impor semua koneksi sekaligus (mis. seluruh koneksi SSL-VPN pada ekspor
    /// XML FortiClient). Allowlist hasil impor digabung ke allowlist global dan
    /// seluruh profil disimpan dalam satu penulisan atomik.
    pub fn import_all(
        &self,
        content: &str,
        hint: Option<&str>,
        export_password: Option<&str>,
        save_password: bool,
    ) -> Result<ImportAllResult, String> {
        let parsed = parse_import_all_with(
            content,
            &ImportOptions {
                hint,
                export_password,
                connection: None,
            },
        )?;
        let mut profiles = Vec::with_capacity(parsed.entries.len());
        let mut routes: Vec<String> = Vec::new();
        let mut domains: Vec<String> = Vec::new();
        for entry in &parsed.entries {
            let normalized = normalize_profile(entry.profile.clone())?;
            for route in &normalized.split_routes {
                if !routes.contains(route) {
                    routes.push(route.clone());
                }
            }
            for domain in &normalized.internal_domains {
                if !domains.contains(domain) {
                    domains.push(domain.clone());
                }
            }
            let mut profile = normalized;
            profile.split_routes.clear();
            profile.internal_domains.clear();
            profiles.push(profile);
        }
        let saved = self
            .lock_profiles()
            .upsert_many_with_allowlist(profiles, &routes, &domains)?;

        let mut passwords_imported = 0usize;
        if save_password {
            for (entry, profile) in parsed.entries.iter().zip(saved.iter()) {
                if let Some(password) = entry.password.as_deref().filter(|p| !p.is_empty()) {
                    self.credentials
                        .set_password(&profile.id, password)
                        .map_err(|e| {
                            format!(
                                "Profil hasil impor tersimpan, tetapi gagal menyimpan password koneksi '{}': {e}",
                                profile.name
                            )
                        })?;
                    passwords_imported += 1;
                }
            }
        }

        let items: Vec<ProfileListItem> =
            saved.into_iter().map(|profile| self.list_item(profile)).collect();
        self.app_log(
            "app",
            format!(
                "Impor {} koneksi ({}) selesai; {} password tersimpan.",
                items.len(),
                parsed.format,
                passwords_imported
            ),
        );
        Ok(ImportAllResult {
            format: parsed.format,
            items,
            warnings: parsed.warnings,
            passwords_imported,
        })
    }

    /// Ekspor backup berversi ke JSON (tanpa password/secret/token) dan simpan
    /// salinan di folder `backups` bila memungkinkan.
    pub fn export_backup(&self) -> Result<BackupExport, String> {
        let (profiles, allowlist) = {
            let store = self.lock_profiles();
            (store.profiles().to_vec(), store.allowlist())
        };
        let settings = self.settings();
        let now = now_ms();
        let document = backup::build_backup(
            &profiles,
            &allowlist,
            &settings,
            env!("CARGO_PKG_VERSION"),
            now,
        );
        let content = backup::serialize_backup(&document)?;
        let filename = backup::export_filename(now);
        let saved_path = match backup::save_export_copy(&self.paths.backups_dir(), &filename, &content)
        {
            Ok(path) => Some(path.display().to_string()),
            Err(error) => {
                self.app_log(
                    "app",
                    format!(
                        "Peringatan: gagal menyimpan salinan backup ke folder backups: {error}"
                    ),
                );
                None
            }
        };
        self.app_log(
            "app",
            format!(
                "Backup konfigurasi diekspor: {} profil, {} rute IPv4, {} domain internal.",
                profiles.len(),
                allowlist.routes.len(),
                allowlist.domains.len()
            ),
        );
        Ok(BackupExport {
            filename,
            content,
            saved_path,
        })
    }

    /// Validasi isi backup dan hitung dampaknya terhadap data aktif tanpa
    /// mengubah apa pun.
    pub fn preview_backup(
        &self,
        content: &str,
        mode: BackupImportMode,
    ) -> Result<BackupPreview, String> {
        let parsed = backup::parse_backup(content)?;
        let (profiles, allowlist) = {
            let store = self.lock_profiles();
            (store.profiles().to_vec(), store.allowlist())
        };
        let plan = backup::plan_import(&parsed, mode, &profiles, &allowlist)?;
        Ok(backup::preview_from_plan(&parsed, &plan))
    }

    /// Impor backup dengan mode merge atau replace. Mode replace mencadangkan
    /// berkas `profiles.json` dan `settings.json` lama terlebih dahulu. Bila
    /// penerapan pengaturan gagal, perubahan profil/allowlist dikembalikan.
    pub fn import_backup(
        &self,
        content: &str,
        mode: BackupImportMode,
    ) -> Result<BackupImportResult, String> {
        let parsed = backup::parse_backup(content)?;
        let (previous_profiles, previous_allowlist) = {
            let store = self.lock_profiles();
            (store.profiles().to_vec(), store.allowlist())
        };
        let plan = backup::plan_import(&parsed, mode, &previous_profiles, &previous_allowlist)?;
        let previous_settings = self.settings();
        let now = now_ms();

        let final_ids: Vec<String> = plan.final_profiles.iter().map(|p| p.id.clone()).collect();
        let next_last_profile_id = previous_settings
            .last_profile_id
            .clone()
            .filter(|id| final_ids.iter().any(|known| known == id));
        let desired_settings = match &plan.settings {
            Some(backup_settings) => Some(backup::settings_with_last_id(
                backup_settings,
                next_last_profile_id.clone(),
            )),
            None if previous_settings.last_profile_id != next_last_profile_id => {
                let mut adjusted = previous_settings.clone();
                adjusted.last_profile_id = next_last_profile_id;
                Some(adjusted)
            }
            None => None,
        };

        let mut backup_files: Vec<String> = Vec::new();
        if mode == BackupImportMode::Replace {
            let dir = self.paths.backups_dir();
            let tag = format!("pre-replace-{now}");
            if let Some(path) = backup::backup_existing_file(
                &self.paths.profiles_path,
                &dir,
                &tag,
            )? {
                backup_files.push(path.display().to_string());
            }
            if let Some(path) =
                backup::backup_existing_file(&self.paths.settings_path, &dir, &tag)?
            {
                backup_files.push(path.display().to_string());
            }
        }

        let apply_profiles = {
            let mut store = self.lock_profiles();
            match mode {
                BackupImportMode::Replace => store.replace_all(
                    plan.final_profiles.clone(),
                    plan.routes.clone(),
                    plan.domains.clone(),
                ),
                BackupImportMode::Merge => store
                    .upsert_many_with_allowlist(
                        plan.profiles_to_save.clone(),
                        &plan.incoming_routes,
                        &plan.incoming_domains,
                    )
                    .map(|_| ()),
            }
        };
        if let Err(error) = apply_profiles {
            return Err(format!("Gagal menyimpan data backup: {error}"));
        }

        let mut settings_applied = false;
        let mut settings_error: Option<String> = None;
        if let Some(desired) = desired_settings {
            match self.set_settings(desired) {
                Ok(_) => settings_applied = plan.settings.is_some(),
                Err(error) => settings_error = Some(error),
            }
        }
        if let Some(error) = settings_error {
            let rollback = {
                let mut store = self.lock_profiles();
                store.replace_all(
                    previous_profiles.clone(),
                    previous_allowlist.routes.clone(),
                    previous_allowlist.domains.clone(),
                )
            };
            return Err(match rollback {
                Ok(()) => format!(
                    "Gagal menerapkan pengaturan backup: {error}. Perubahan profil dan allowlist dibatalkan."
                ),
                Err(rollback_error) => format!(
                    "Gagal menerapkan pengaturan backup: {error}. Rollback profil juga gagal: {rollback_error}"
                ),
            });
        }

        let result = BackupImportResult {
            mode,
            added_profiles: plan.added,
            updated_profiles: plan.updated,
            skipped_count: plan.skipped.len(),
            skipped: plan.skipped.clone(),
            total_profiles: plan.final_profiles.len(),
            route_count: plan.routes.len(),
            domain_count: plan.domains.len(),
            settings_applied,
            backup_files,
        };
        self.app_log(
            "app",
            format!(
                "Impor backup ({}) selesai: {} profil ditambah, {} diperbarui, {} item dilewati.",
                mode.as_str(),
                result.added_profiles,
                result.updated_profiles,
                result.skipped_count
            ),
        );
        Ok(result)
    }

    /// Hubungkan manual ke sebuah profil. Membatalkan timer reconnect yang
    /// menunggu dan mengaktifkan kembali auto-reconnect untuk sesi baru ini.
    pub fn connect(
        &self,
        profile_id: &str,
        password: Option<String>,
        remember_password: bool,
    ) -> Result<(), String> {
        let _gate = self.lock_connect_gate();
        if self.engine.phase() != ConnectionPhase::Disconnected {
            return Err("Masih ada sesi VPN yang aktif; putuskan terlebih dahulu".into());
        }
        let had_status = self.lock_reconnect().reset_for_connect();
        let result = self.start_connect_inner(profile_id, password, remember_password, ConnectOrigin::Manual);
        if result.is_err() && had_status {
            self.emit_current_status();
        }
        result
    }

    /// Connect otomatis ke profil terakhir saat aplikasi mulai. Hanya berjalan
    /// bila pengaturan `auto_connect` aktif, profil terakhir ada, dan profil
    /// serta allowlist global valid. Kegagalan dilaporkan sebagai peringatan
    /// tanpa memicu loop reconnect.
    pub fn auto_connect_on_startup(&self) -> Result<(), String> {
        let _gate = self.lock_connect_gate();
        if self.shutting_down.load(Ordering::SeqCst) {
            return Ok(());
        }
        let settings = self.settings();
        if !settings.auto_connect {
            return Ok(());
        }
        let Some(profile_id) = settings
            .last_profile_id
            .clone()
            .filter(|id| !id.trim().is_empty())
        else {
            self.app_log("app", "Auto-connect dilewati: belum ada profil terakhir yang tersimpan.");
            return Ok(());
        };
        if self.engine.phase() != ConnectionPhase::Disconnected {
            return Ok(());
        }
        let _ = self.lock_reconnect().reset_for_connect();
        self.app_log(
            "app",
            format!("Auto-connect: mencoba menghubungkan ke profil terakhir '{profile_id}'."),
        );
        match self.start_connect_inner(&profile_id, None, false, ConnectOrigin::Startup) {
            Ok(()) => Ok(()),
            Err(error) => {
                let message = format!("Auto-connect dilewati: {error}");
                self.app_log("app", format!("Peringatan: {message}"));
                self.engine.add_warning(message.clone());
                Err(message)
            }
        }
    }

    fn start_connect_inner(
        &self,
        profile_id: &str,
        password: Option<String>,
        remember_password: bool,
        origin: ConnectOrigin,
    ) -> Result<(), String> {
        let (profile, allowlist) = {
            let store = self.lock_profiles();
            let profile = store
                .get(profile_id)
                .cloned()
                .ok_or_else(|| format!("Profil tidak ditemukan: {profile_id}"))?;
            (profile, store.allowlist())
        };

        if self.engine.phase() != ConnectionPhase::Disconnected {
            return Err("Masih ada sesi VPN yang aktif; putuskan terlebih dahulu".into());
        }

        let effective = validate_for_connect(&profile, &allowlist)?;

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
        let reconnecting = origin == ConnectOrigin::Reconnect;
        self.lock_reconnect().begin_session(&profile.id, reconnecting);
        match self.engine.begin(spec, password) {
            Ok(()) => {
                self.remember_last_profile(&profile.id);
                self.mark_profile_used(&profile.id);
                Ok(())
            }
            Err(error) => {
                self.lock_reconnect().rollback_session(reconnecting);
                Err(error)
            }
        }
    }

    /// Putuskan sesi karena aksi pengguna. Menghentikan auto-reconnect sampai
    /// pengguna menghubungkan lagi dan membatalkan timer yang menunggu.
    pub fn disconnect(&self) -> Result<(), String> {
        let _gate = self.lock_connect_gate();
        let was_disconnected = self.engine.phase() == ConnectionPhase::Disconnected;
        let had_status = self.lock_reconnect().on_manual_disconnect();
        let result = self.engine.request_disconnect();
        if result.is_ok() && was_disconnected && had_status {
            self.emit_current_status();
        }
        result
    }

    /// Dipanggil sebelum aplikasi keluar agar timer reconnect tidak sempat
    /// memulai sesi baru.
    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let _gate = self.lock_connect_gate();
        self.lock_reconnect().cancel_for_shutdown();
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Sistem dilanjutkan dari sleep/resume: bila auto-reconnect aktif dan sesi
    /// sedang berjalan/menunggu, putuskan sesi lama lalu reconnect segera.
    pub fn handle_system_resume(self: &Arc<Self>) {
        self.trigger_reconnect("Sistem dilanjutkan dari sleep/resume");
    }

    /// Perubahan jaringan terdeteksi: bila auto-reconnect aktif dan sesi sedang
    /// berjalan/menunggu, putuskan sesi lama lalu reconnect segera.
    pub fn handle_network_change(self: &Arc<Self>) {
        self.trigger_reconnect("Perubahan jaringan terdeteksi");
    }

    fn trigger_reconnect(self: &Arc<Self>, reason: &str) {
        if self.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let enabled = self.lock_settings().settings().auto_reconnect;
        if !enabled {
            return;
        }
        let engine_active = self.engine.phase() != ConnectionPhase::Disconnected;
        let outcome = self.lock_reconnect().trigger_now(enabled, engine_active);
        match outcome {
            TriggerOutcome::Ignore => {}
            TriggerOutcome::DisconnectThenReconnect => {
                self.app_log("app", format!("{reason}; memicu reconnect otomatis."));
                if let Err(error) = self.engine.request_disconnect() {
                    self.app_log(
                        "app",
                        format!("Peringatan: gagal memutus sesi untuk reconnect: {error}"),
                    );
                }
            }
            TriggerOutcome::ScheduleImmediate { generation, .. } => {
                self.app_log("app", format!("{reason}; mencoba reconnect segera."));
                self.emit_current_status();
                self.spawn_reconnect_timer(generation, Duration::ZERO);
            }
        }
    }

    /// IP gateway literal profil aktif (atau profil terakhir) untuk memantau
    /// perubahan jaringan lokal saat sesi/reconnect berlangsung.
    pub fn active_or_last_gateway_ip(&self) -> Option<String> {
        let active_id = self.engine.status().active_profile_id;
        let profile_id = match active_id {
            Some(id) => id,
            None => self.lock_settings().settings().last_profile_id.clone()?,
        };
        let store = self.lock_profiles();
        let profile = store.get(&profile_id)?;
        gateway_ipv4(&profile.gateway)
    }

    pub fn submit_otp(&self, code: &str) -> Result<(), String> {
        self.engine.submit_otp(code)
    }

    pub fn status(&self) -> VpnStatus {
        let mut status = self.engine.status();
        status.reconnect = self.lock_reconnect().status().cloned();
        status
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

    /// Ekspor log yang sudah difilter dan diredaksi (belum ditulis ke berkas).
    pub fn export_logs(
        &self,
        stream: Option<&str>,
        query: Option<&str>,
    ) -> LogExport {
        let logs = self.get_logs();
        diagnostics::build_log_export(
            &logs,
            stream,
            query,
            diagnostics::now_ms(),
        )
    }

    fn active_or_last_profile(&self) -> Option<VpnProfile> {
        let active_id = self.engine.status().active_profile_id;
        let profile_id = match active_id {
            Some(id) => id,
            None => self.lock_settings().settings().last_profile_id.clone()?,
        };
        let store = self.lock_profiles();
        store.get(&profile_id).cloned()
    }

    fn network_diagnostics_for(
        &self,
        status: &VpnStatus,
        allowlist: &AllowlistPreview,
        target: Option<&str>,
    ) -> NetworkDiagnosticsReport {
        let profile = self.active_or_last_profile();
        let context = NetworkDiagnosticsContext {
            status,
            allowlist,
            gateway: profile.as_ref().map(|item| item.gateway.as_str()),
            profile_name: profile.as_ref().map(|item| item.name.as_str()),
        };
        netdiag::collect_network_diagnostics(&context, target, diagnostics::now_ms())
    }

    /// Jalankan panel diagnostik jaringan read-only untuk target opsional.
    pub fn run_network_diagnostics(&self, target: Option<&str>) -> NetworkDiagnosticsReport {
        let status = self.status();
        let allowlist = self.allowlist();
        self.network_diagnostics_for(&status, &allowlist, target)
    }

    /// Uji target allowlist dengan parser yang sama dengan koneksi.
    pub fn test_allowlist_target(&self, target: &str) -> AllowlistTestResult {
        crate::allowlist::test_allowlist_target(&self.allowlist(), target)
    }

    /// Rakit paket diagnostics dari snapshot state saat ini (tanpa mengubah
    /// state engine atau konfigurasi jaringan).
    pub fn build_diagnostics_bundle(
        &self,
        system: &SystemNetworkSnapshot,
    ) -> DiagnosticsBundle {
        let runtime_info = fs::read_to_string(&self.paths.info_path)
            .ok()
            .and_then(|content| RuntimeInfo::parse(&content).ok());
        let active_routes: Vec<String> = fs::read_to_string(&self.paths.routes_path)
            .map(|content| content.lines().map(str::to_string).collect())
            .unwrap_or_default();
        let app_info = self.app_info();
        let status = self.status();
        let allowlist = self.allowlist();
        let logs = self.get_logs();
        let network = self.network_diagnostics_for(&status, &allowlist, None);
        diagnostics::build_diagnostics_bundle(DiagnosticsInput {
            app_info: &app_info,
            status: &status,
            allowlist: &allowlist,
            logs: &logs,
            runtime_info: runtime_info.as_ref(),
            active_routes: &active_routes,
            system,
            network: Some(&network),
            distribution_mode: diagnostics::current_distribution_mode(),
            generated_at_ms: diagnostics::now_ms(),
        })
    }

    pub fn bootstrap(&self) -> Bootstrap {
        Bootstrap {
            profiles: self.list_profiles(),
            status: self.status(),
            logs: self.get_logs(),
            app_info: self.app_info(),
            allowlist: self.allowlist(),
            settings: self.settings(),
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
    use crate::models::{PromptKind, ReconnectPhase, TotpConfig, VpnProtocol};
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

    #[derive(Default)]
    struct MockAutostart {
        calls: Mutex<Vec<(bool, bool)>>,
        fail: AtomicBool,
    }

    impl MockAutostart {
        fn calls(&self) -> Vec<(bool, bool)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl AutostartManager for MockAutostart {
        fn apply(&self, enabled: bool, start_minimized: bool) -> Result<(), String> {
            if self.fail.load(Ordering::SeqCst) {
                return Err("akses registry ditolak".into());
            }
            self.calls.lock().unwrap().push((enabled, start_minimized));
            Ok(())
        }
    }

    struct Harness {
        _dir: tempfile::TempDir,
        state: Arc<AppState>,
        credentials: Arc<MemoryCredentialStore>,
        network: Arc<TestNetwork>,
        autostart: Arc<MockAutostart>,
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
            let autostart = Arc::new(MockAutostart::default());
            let state = AppState::new(AppStateConfig {
                paths,
                resources_dir,
                credentials: credentials.clone() as Arc<dyn CredentialStore>,
                network: network.clone() as Arc<dyn NetworkConfigurator>,
                observer: observer.clone() as Arc<dyn StatusObserver>,
                logs: logs.clone(),
                elevation,
                credential_backend: "Memori (uji)".into(),
                autostart: autostart.clone() as Arc<dyn AutostartManager>,
            });
            Self {
                _dir: dir,
                state,
                credentials,
                network,
                autostart,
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

        fn use_reconnect_policy(&self, policy: ReconnectPolicy) {
            self.state.lock_reconnect().set_policy(policy);
        }

        async fn wait_status<F>(&self, description: &str, mut predicate: F) -> VpnStatus
        where
            F: FnMut(&VpnStatus) -> bool,
        {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let status = self.state.status();
                if predicate(&status) {
                    return status;
                }
                if tokio::time::Instant::now() >= deadline {
                    panic!(
                        "timeout menunggu {description}; status: {status:?}\nlog:\n{}",
                        self.observer.logs_text()
                    );
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        fn connect_count(&self, profile_name: &str) -> usize {
            let needle = format!("Menghubungkan ke {profile_name}");
            self.logs
                .snapshot()
                .iter()
                .filter(|entry| entry.line.contains(&needle))
                .count()
        }
    }

    #[test]
    fn global_allowlist_and_profile_save_manage_password() {
        let h = Harness::new(true, false);
        let allowlist = "# halaman internal\n10.1.2.3/24\nhttps://GitLab.Example.com/path\n*.example.co.id\n10.*\n10.0.0.0/8\n10.0.0.0/8\n";
        let allow = h.state.set_allowlist(allowlist).unwrap();
        assert!(allow.errors.is_empty(), "{:?}", allow.errors);
        assert_eq!(allow.routes, vec!["10.1.2.0/24", "10.0.0.0/8"]);
        assert_eq!(
            allow.domains,
            vec!["gitlab.example.com", ".example.co.id"]
        );
        assert_eq!(h.state.allowlist(), allow);
        assert_eq!(h.state.bootstrap().allowlist, allow);

        let profile = h.draft(" Kantor ", "https://VPN.Example.com/");
        let item = h
            .state
            .save_profile(profile.clone(), Some("rahasia".into()), true)
            .unwrap();

        assert!(!item.profile.id.is_empty());
        assert_eq!(item.profile.name, "Kantor");
        assert_eq!(item.profile.gateway, "vpn.example.com:443");
        assert_eq!(item.profile.username, "budi");
        assert!(item.profile.split_routes.is_empty());
        assert!(item.profile.internal_domains.is_empty());
        assert!(item.has_saved_password);
        assert_eq!(
            h.credentials.get_password(&item.profile.id).unwrap().as_deref(),
            Some("rahasia")
        );

        // Password tidak boleh masuk profiles.json; allowlist global tersimpan.
        let json = fs::read_to_string(h.state.paths().profiles_path.clone()).unwrap();
        assert!(!json.contains("rahasia"), "{json}");
        assert!(json.contains("\"allowlist\""), "{json}");
        assert!(json.contains("10.1.2.0/24"), "{json}");
        let (reloaded, warnings) = ProfileStore::load(h.state.paths().profiles_path.clone());
        assert!(warnings.is_empty());
        assert_eq!(reloaded.profiles().len(), 1);
        assert_eq!(reloaded.profiles()[0].name, "Kantor");
        assert_eq!(reloaded.allowlist(), allow);

        // Simpan ulang dengan password kosong + checkbox aktif → password lama tetap.
        let mut edited = item.profile.clone();
        edited.name = "Kantor Baru".into();
        let updated = h
            .state
            .save_profile(edited.clone(), None, true)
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
            .save_profile(edited.clone(), Some("baru".into()), true)
            .unwrap();
        assert_eq!(
            h.credentials.get_password(&updated.profile.id).unwrap().as_deref(),
            Some("baru")
        );

        // Checkbox nonaktif → password terhapus.
        let updated = h
            .state
            .save_profile(edited.clone(), None, false)
            .unwrap();
        assert!(!updated.has_saved_password);
        assert_eq!(h.credentials.get_password(&updated.profile.id).unwrap(), None);
        assert_eq!(h.state.list_profiles().len(), 1);

        // Allowlist salah → error bernomor baris dan profil tidak berubah.
        let err = h
            .state
            .set_allowlist("10.0.0.0/8\nbukan entri valid!\n")
            .unwrap_err();
        assert!(err.contains("Baris 2"), "{err}");
        assert_eq!(
            h.state.allowlist().routes,
            vec!["10.1.2.0/24", "10.0.0.0/8"]
        );
        assert_eq!(
            h.state.allowlist().domains,
            vec!["gitlab.example.com", ".example.co.id"]
        );
    }

    #[test]
    fn delete_profile_removes_profile_and_credential() {
        let h = Harness::new(true, false);
        let item = h
            .state
            .save_profile(h.draft("Kantor", "vpn.example.com"), Some("pw".into()), true)
            .unwrap();
        h.state.delete_profile(&item.profile.id).unwrap();
        assert!(h.state.list_profiles().is_empty());
        assert_eq!(h.credentials.get_password(&item.profile.id).unwrap(), None);
        // Idempoten.
        h.state.delete_profile(&item.profile.id).unwrap();
        h.state.delete_profile("tidak-ada").unwrap();
    }

    #[test]
    fn duplicate_profile_creates_new_id_and_never_copies_credentials() {
        let h = Harness::new(true, false);
        let mut source = h.draft("Kantor", "vpn.example.com");
        source.group = Some("  Pusat  ".into());
        source.tags = vec!["Produksi".into(), "produksi".into(), " penting ".into()];
        source.order = 1;
        let item = h
            .state
            .save_profile(source, Some("rahasia-asli".into()), true)
            .unwrap();
        assert_eq!(item.profile.group.as_deref(), Some("Pusat"));
        assert_eq!(item.profile.tags, vec!["Produksi", "penting"]);
        assert!(item.has_saved_password);

        let copy = h.state.duplicate_profile(&item.profile.id).unwrap();
        assert_ne!(copy.profile.id, item.profile.id);
        assert_eq!(copy.profile.name, "Kantor (copy)");
        assert_eq!(copy.profile.gateway, item.profile.gateway);
        assert_eq!(copy.profile.username, item.profile.username);
        assert_eq!(copy.profile.group.as_deref(), Some("Pusat"));
        assert_eq!(copy.profile.tags, vec!["Produksi", "penting"]);
        assert_eq!(copy.profile.order, 2);
        assert_eq!(copy.profile.last_used_at, None);
        assert!(!copy.has_saved_password);
        assert_eq!(h.credentials.get_password(&copy.profile.id).unwrap(), None);
        assert_eq!(
            h.credentials.get_password(&item.profile.id).unwrap().as_deref(),
            Some("rahasia-asli")
        );
        // Password asli tidak boleh bocor ke profiles.json.
        let json = fs::read_to_string(h.state.paths().profiles_path.clone()).unwrap();
        assert!(!json.contains("rahasia-asli"), "{json}");

        // Duplikat berikutnya memakai nama unik berikutnya dan tetap tanpa password.
        let copy2 = h.state.duplicate_profile(&item.profile.id).unwrap();
        assert_ne!(copy2.profile.id, copy.profile.id);
        assert_eq!(copy2.profile.name, "Kantor (copy 2)");
        assert!(!copy2.has_saved_password);
        assert_eq!(h.state.list_profiles().len(), 3);

        // ID tidak ada menghasilkan error jelas.
        let err = h.state.duplicate_profile("tidak-ada").unwrap_err();
        assert!(err.contains("tidak ditemukan"), "{err}");
    }

    #[test]
    fn duplicate_profile_clears_last_used_at() {
        let h = Harness::new(true, false);
        let item = h
            .state
            .save_profile(h.draft("Kantor", "vpn.example.com"), None, false)
            .unwrap();
        h.state
            .lock_profiles()
            .touch_last_used(&item.profile.id, 1_700_000_000_000)
            .unwrap();
        let copy = h.state.duplicate_profile(&item.profile.id).unwrap();
        assert_eq!(copy.profile.last_used_at, None);
        let source = h.state.list_profiles();
        let source = source.iter().find(|i| i.profile.id == item.profile.id).unwrap();
        assert_eq!(source.profile.last_used_at, Some(1_700_000_000_000));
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

        // Rute 0.0.0.0/0 hasil konversi openfortivpn digabung ke allowlist global.
        assert_eq!(h.state.allowlist().routes, vec!["0.0.0.0/0"]);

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
    fn import_all_forticlient_creates_every_valid_connection_with_passwords() {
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
    <connection>
      <name>Rusak</name>
      <server>://</server>
      <username>rusak</username>
    </connection>
  </connections></sslvpn></vpn>
  <user_configuration>
    <value key="Sslvpn\Tunnels\Kantor Pusat" name="DATA2" type="1" data="EncX 08090A0B0C0D0E0F8E6F62EAF549D6FB7DCC175781870E9ED4280C785C4EB4E1" enc="1" />
  </user_configuration>
</forticlient_configuration>"#;

        let result = h
            .state
            .import_all(xml, Some("vpn.conf"), Some("12345678"), true)
            .unwrap();
        assert_eq!(result.format, "forticlient-xml");
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.passwords_imported, 1);
        assert_eq!(result.items[0].profile.name, "Kantor Pusat");
        assert_eq!(result.items[0].profile.username, "alice");
        assert!(result.items[0].has_saved_password);
        assert_eq!(result.items[1].profile.name, "Cabang");
        assert!(!result.items[1].has_saved_password);
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("Rusak") && w.contains("dilewati")));
        assert_eq!(h.state.list_profiles().len(), 2);
        assert_ne!(result.items[0].profile.id, result.items[1].profile.id);
        assert_eq!(
            h.credentials
                .get_password(&result.items[0].profile.id)
                .unwrap()
                .as_deref(),
            Some("s3cr3t")
        );
        let json = fs::read_to_string(&h.state.paths().profiles_path).unwrap();
        assert!(!json.contains("s3cr3t"), "{json}");
        assert!(!json.contains("12345678"), "{json}");

        // Password ekspor salah tidak menambah profil apa pun.
        let err = h
            .state
            .import_all(xml, Some("vpn.conf"), Some("salah"), true)
            .unwrap_err();
        assert!(err.contains("password ekspor"), "{err}");
        assert_eq!(h.state.list_profiles().len(), 2);

        // Impor semua tanpa menyimpan password tetap menambah profil.
        let result = h
            .state
            .import_all(xml, Some("vpn.conf"), Some("12345678"), false)
            .unwrap();
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.passwords_imported, 0);
        assert!(result.items.iter().all(|item| !item.has_saved_password));
        assert_eq!(h.state.list_profiles().len(), 4);

        // Format satu profil tetap didukung: entri allowlist masuk ke global.
        let cfg = "host = vpn.example.com\nusername = budi\nroutes = 10.*\ndomains = *.corp.local\n";
        let result = h.state.import_all(cfg, None, None, false).unwrap();
        assert_eq!(result.format, "openfortivpn-config");
        assert_eq!(result.items.len(), 1);
        assert_eq!(h.state.allowlist().routes, vec!["10.0.0.0/8"]);
        assert_eq!(h.state.allowlist().domains, vec![".corp.local"]);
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

        // 2. Allowlist global kosong.
        let no_allow = ready
            .state
            .save_profile(ready.draft("Kosong", "103.229.164.113:10443"), Some("pw".into()), true)
            .unwrap();
        let err = ready
            .state
            .connect(&no_allow.profile.id, None, false)
            .unwrap_err();
        assert!(err.contains("Allowlist global masih kosong"), "{err}");

        // 3. Bukan Administrator.
        let not_admin = Harness::new(false, true);
        not_admin.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let admin_item = not_admin
            .state
            .save_profile(
                not_admin.draft("Kantor", "103.229.164.113:10443"),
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
        no_res.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let item = no_res
            .state
            .save_profile(no_res.draft("Kantor", "103.229.164.113:10443"), Some("pw".into()), true)
            .unwrap();
        let err = no_res.state.connect(&item.profile.id, None, false).unwrap_err();
        assert!(err.contains("Resource OpenConnect belum lengkap"), "{err}");

        // 5. Password belum tersimpan.
        let no_pw = Harness::new(true, true);
        no_pw.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let item = no_pw
            .state
            .save_profile(no_pw.draft("Kantor", "103.229.164.113:10443"), None, true)
            .unwrap();
        let err = no_pw.state.connect(&item.profile.id, None, false).unwrap_err();
        assert!(err.contains("Password belum tersimpan"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_writes_runtime_files_manages_password_and_reports_spawn_failure() {
        let h = Harness::new(true, true);
        // Allowlist global berlaku untuk semua profil, termasuk wildcard 10.*
        // dan *.example.co.id yang dinormalisasi saat koneksi.
        let allow = h
            .state
            .set_allowlist("10.*\n192.168.15.*\n*.example.co.id\n")
            .unwrap();
        assert_eq!(allow.routes, vec!["10.0.0.0/8", "192.168.15.0/24"]);
        assert_eq!(allow.domains, vec![".example.co.id"]);
        let item = h
            .state
            .save_profile(
                h.draft("Kantor", "103.229.164.113:10443"),
                Some("pw-awal".into()),
                true,
            )
            .unwrap();
        let id = item.profile.id.clone();
        assert_eq!(item.profile.last_used_at, None);

        // Password tersimpan dipakai saat argumen password kosong.
        h.state.connect(&id, None, false).unwrap();
        assert_eq!(h.state.status().phase, ConnectionPhase::Connecting);
        let used = h
            .state
            .list_profiles()
            .into_iter()
            .find(|entry| entry.profile.id == id)
            .unwrap();
        assert!(used.profile.last_used_at.is_some());
        let (reloaded, warnings) = ProfileStore::load(h.state.paths().profiles_path.clone());
        assert!(warnings.is_empty());
        assert!(reloaded.get(&id).unwrap().last_used_at.is_some());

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
        h.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let item = h
            .state
            .save_profile(
                h.draft("Kantor", "103.229.164.113:10443"),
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
            autostart: Arc::new(MockAutostart::default()) as Arc<dyn AutostartManager>,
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
    fn bootstrap_migrates_legacy_per_profile_allowlist_to_global() {
        let dir = tempdir().unwrap();
        let paths = AppPaths::from_dirs(dir.path().join("cfg"), dir.path().join("run"));
        fs::create_dir_all(&paths.config_dir).unwrap();
        fs::write(
            &paths.profiles_path,
            br#"{"version":1,"profiles":[{"name":"Lama","gateway":"vpn.example.com:443","split_routes":["10.0.0.0/8"],"internal_domains":[".corp.local","gitlab.corp.local"]}]}"#,
        )
        .unwrap();
        let logs = Arc::new(LogBuffer::new(MAX_LOG_ENTRIES));
        let observer = Arc::new(TestObserver::new(logs.clone()));
        let state = AppState::new(AppStateConfig {
            paths,
            resources_dir: None,
            credentials: Arc::new(MemoryCredentialStore::new()),
            network: Arc::new(TestNetwork::new()),
            observer: observer as Arc<dyn StatusObserver>,
            logs,
            elevation: false,
            credential_backend: "Memori (uji)".into(),
            autostart: Arc::new(MockAutostart::default()) as Arc<dyn AutostartManager>,
        });

        let boot = state.bootstrap();
        assert_eq!(boot.profiles.len(), 1);
        assert!(boot.profiles[0].profile.split_routes.is_empty());
        assert!(boot.profiles[0].profile.internal_domains.is_empty());
        assert_eq!(boot.allowlist.routes, vec!["10.0.0.0/8"]);
        assert_eq!(
            boot.allowlist.domains,
            vec![".corp.local", "gitlab.corp.local"]
        );

        // Allowlist global dapat diganti dengan pola wildcard.
        let updated = state.set_allowlist("10.*\n*.domain.com\n").unwrap();
        assert_eq!(updated.routes, vec!["10.0.0.0/8"]);
        assert_eq!(updated.domains, vec![".domain.com"]);
        let (reloaded, _) = ProfileStore::load(state.paths().profiles_path.clone());
        assert_eq!(reloaded.allowlist(), updated);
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
    fn settings_persist_and_autostart_only_changes_when_option_toggled() {
        let h = Harness::new(true, false);
        assert_eq!(h.state.bootstrap().settings, AppSettings::default());
        assert!(h.autostart.calls().is_empty());

        let mut next = AppSettings::default();
        next.language = Some("id".into());
        next.start_minimized = true;
        let saved = h.state.set_settings(next.clone()).unwrap();
        assert_eq!(saved, next);
        assert_eq!(h.state.settings(), next);
        // Autostart tetap nonaktif: registry tidak boleh disentuh.
        assert!(h.autostart.calls().is_empty());
        let (reloaded, warnings) = SettingsStore::load(h.state.paths().settings_path.clone());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(reloaded.settings(), &next);

        // Aktifkan autostart: registry menerima flag minimized.
        let mut enabled = next.clone();
        enabled.start_with_windows = true;
        enabled.start_minimized = true;
        h.state.set_settings(enabled.clone()).unwrap();
        assert_eq!(h.autostart.calls(), vec![(true, true)]);

        // Ubah start minimized saat autostart aktif: perbarui entri Run.
        enabled.start_minimized = false;
        h.state.set_settings(enabled.clone()).unwrap();
        assert_eq!(h.autostart.calls(), vec![(true, true), (true, false)]);

        // Nonaktifkan autostart: hapus entri registry.
        enabled.start_with_windows = false;
        h.state.set_settings(enabled.clone()).unwrap();
        assert_eq!(
            h.autostart.calls(),
            vec![(true, true), (true, false), (false, false)]
        );

        // Perubahan lain saat autostart nonaktif tidak menyentuh registry.
        enabled.start_minimized = true;
        h.state.set_settings(enabled).unwrap();
        assert_eq!(
            h.autostart.calls(),
            vec![(true, true), (true, false), (false, false)]
        );
    }

    #[test]
    fn autostart_failure_keeps_settings_and_file_unchanged() {
        let h = Harness::new(true, false);
        h.autostart.fail.store(true, Ordering::SeqCst);
        let mut next = AppSettings::default();
        next.language = Some("id".into());
        next.start_with_windows = true;
        let err = h.state.set_settings(next).unwrap_err();
        assert!(err.contains("akses registry ditolak"), "{err}");
        assert_eq!(h.state.settings(), AppSettings::default());
        assert!(!h.state.paths().settings_path.exists());
        assert!(h.autostart.calls().is_empty());
    }

    #[test]
    fn corrupt_settings_file_falls_back_to_defaults_with_warning() {
        let dir = tempdir().unwrap();
        let paths = AppPaths::from_dirs(dir.path().join("cfg"), dir.path().join("run"));
        fs::create_dir_all(&paths.config_dir).unwrap();
        fs::write(&paths.settings_path, "{ json rusak").unwrap();
        let logs = Arc::new(LogBuffer::new(MAX_LOG_ENTRIES));
        let observer = Arc::new(TestObserver::new(logs.clone()));
        let state = AppState::new(AppStateConfig {
            paths,
            resources_dir: None,
            credentials: Arc::new(MemoryCredentialStore::new()),
            network: Arc::new(TestNetwork::new()),
            observer: observer as Arc<dyn StatusObserver>,
            logs,
            elevation: false,
            credential_backend: "Memori (uji)".into(),
            autostart: Arc::new(MockAutostart::default()) as Arc<dyn AutostartManager>,
        });
        let boot = state.bootstrap();
        assert_eq!(boot.settings, AppSettings::default());
        assert!(boot.status.warnings.iter().any(|w| w.contains("rusak")));
        assert!(state.paths().settings_path.with_extension("json.bak").exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auto_connect_uses_last_profile_and_reports_skip_reasons() {
        let h = Harness::new(true, true);
        let with_pw = h
            .state
            .save_profile(
                h.draft("Kantor", "103.229.164.113:10443"),
                Some("pw".into()),
                true,
            )
            .unwrap();
        let no_pw = h
            .state
            .save_profile(
                h.draft("Tanpa PW", "103.229.164.114:10443"),
                None,
                true,
            )
            .unwrap();

        // Default nonaktif: auto-connect tidak menyentuh apa pun.
        h.state.auto_connect_on_startup().unwrap();
        assert_eq!(h.state.status().phase, ConnectionPhase::Disconnected);
        assert_eq!(h.connect_count("Kantor"), 0);

        let mut settings = AppSettings::default();
        settings.auto_connect = true;
        h.state.set_settings(settings.clone()).unwrap();

        // Belum ada profil terakhir.
        h.state.auto_connect_on_startup().unwrap();
        assert!(h.observer.logs_text().contains("belum ada profil terakhir"));
        assert_eq!(h.connect_count("Kantor"), 0);

        // Profil terakhir sudah tidak ada.
        let mut missing = settings.clone();
        missing.last_profile_id = Some("tidak-ada".into());
        h.state.set_settings(missing).unwrap();
        let err = h.state.auto_connect_on_startup().unwrap_err();
        assert!(err.contains("tidak ditemukan"), "{err}");
        assert!(h
            .state
            .status()
            .warnings
            .iter()
            .any(|w| w.contains("Auto-connect")));
        assert_eq!(h.state.status().phase, ConnectionPhase::Disconnected);

        // Allowlist global kosong.
        let mut valid = settings.clone();
        valid.last_profile_id = Some(with_pw.profile.id.clone());
        h.state.set_settings(valid.clone()).unwrap();
        let err = h.state.auto_connect_on_startup().unwrap_err();
        assert!(err.contains("Allowlist global masih kosong"), "{err}");
        assert_eq!(h.state.status().phase, ConnectionPhase::Disconnected);

        // Password belum tersimpan.
        h.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let mut no_password = valid.clone();
        no_password.last_profile_id = Some(no_pw.profile.id.clone());
        h.state.set_settings(no_password).unwrap();
        let err = h.state.auto_connect_on_startup().unwrap_err();
        assert!(err.contains("Password belum tersimpan"), "{err}");
        assert_eq!(h.state.status().phase, ConnectionPhase::Disconnected);

        // Profil + allowlist + password valid: sesi dimulai.
        h.state.set_settings(valid.clone()).unwrap();
        h.state.auto_connect_on_startup().unwrap();
        assert_eq!(h.state.status().phase, ConnectionPhase::Connecting);
        assert_eq!(
            h.state.settings().last_profile_id.as_deref(),
            Some(with_pw.profile.id.as_str())
        );
        assert!(h.observer.logs_text().contains("Auto-connect: mencoba"));
        let disconnected = h
            .wait_status("auto-connect selesai", |s| {
                s.phase == ConnectionPhase::Disconnected
            })
            .await;
        assert!(disconnected.last_error.is_some());
        assert_eq!(h.connect_count("Kantor"), 1);

        // Preferensi tetap tersimpan untuk restart berikutnya.
        let (reloaded, warnings) = SettingsStore::load(h.state.paths().settings_path.clone());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(reloaded.settings(), &valid);

        // Menonaktifkan auto_connect membuat startup berikutnya melewati profil.
        h.state.set_settings(AppSettings::default()).unwrap();
        h.state.auto_connect_on_startup().unwrap();
        assert_eq!(h.state.status().phase, ConnectionPhase::Disconnected);
        assert_eq!(h.connect_count("Kantor"), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auto_reconnect_retries_with_backoff_and_exhausts_attempts() {
        let h = Harness::new(true, true);
        h.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let item = h
            .state
            .save_profile(
                h.draft("Kantor", "103.229.164.113:10443"),
                Some("pw".into()),
                true,
            )
            .unwrap();
        let mut settings = AppSettings::default();
        settings.auto_reconnect = true;
        h.state.set_settings(settings).unwrap();
        h.use_reconnect_policy(ReconnectPolicy::new(
            3,
            Duration::from_millis(25),
            Duration::from_millis(60),
        ));

        h.state.connect(&item.profile.id, None, false).unwrap();
        let failed = h
            .wait_status("reconnect gagal", |s| {
                s.reconnect
                    .as_ref()
                    .map(|r| r.phase == ReconnectPhase::Failed)
                    .unwrap_or(false)
            })
            .await;
        let rec = failed.reconnect.unwrap();
        assert_eq!(rec.attempt, 3);
        assert_eq!(rec.max_attempts, 3);
        assert_eq!(rec.delay_seconds, None);
        assert!(
            rec.message
                .as_deref()
                .unwrap_or_default()
                .contains("Gagal menjalankan"),
            "{rec:?}"
        );
        assert_eq!(failed.phase, ConnectionPhase::Disconnected);
        // Sesi awal + 3 percobaan reconnect = 4; tidak ada loop setelah habis.
        assert_eq!(h.connect_count("Kantor"), 4);

        let statuses = h.observer.statuses.lock().unwrap().clone();
        let phases: Vec<(ReconnectPhase, u32)> = statuses
            .iter()
            .filter_map(|s| s.reconnect.as_ref())
            .map(|r| (r.phase, r.attempt))
            .collect();
        for expected in [
            (ReconnectPhase::Waiting, 1),
            (ReconnectPhase::Trying, 1),
            (ReconnectPhase::Waiting, 2),
            (ReconnectPhase::Trying, 2),
            (ReconnectPhase::Waiting, 3),
            (ReconnectPhase::Trying, 3),
            (ReconnectPhase::Failed, 3),
        ] {
            assert!(
                phases.contains(&expected),
                "status {expected:?} tidak muncul: {phases:?}"
            );
        }

        let logs = h.observer.logs_text();
        assert!(logs.contains("Reconnect otomatis dijadwalkan"), "{logs}");
        assert!(logs.contains("Mencoba reconnect otomatis"), "{logs}");
        assert!(
            logs.contains("Reconnect otomatis gagal setelah 3 percobaan"),
            "{logs}"
        );

        // Setelah batas habis, tidak ada percobaan tambahan.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(h.connect_count("Kantor"), 4);
        assert_eq!(
            h.state.status().reconnect.unwrap().phase,
            ReconnectPhase::Failed
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn manual_disconnect_stops_auto_reconnect_until_next_connect() {
        let h = Harness::new(true, true);
        h.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let item = h
            .state
            .save_profile(
                h.draft("Kantor", "103.229.164.113:10443"),
                Some("pw".into()),
                true,
            )
            .unwrap();
        let mut settings = AppSettings::default();
        settings.auto_reconnect = true;
        h.state.set_settings(settings).unwrap();
        h.use_reconnect_policy(ReconnectPolicy::new(
            5,
            Duration::from_millis(150),
            Duration::from_millis(300),
        ));

        h.state.connect(&item.profile.id, None, false).unwrap();
        h.wait_status("menunggu reconnect", |s| {
            s.reconnect
                .as_ref()
                .map(|r| r.phase == ReconnectPhase::Waiting)
                .unwrap_or(false)
        })
        .await;
        assert_eq!(h.connect_count("Kantor"), 1);

        // Disconnect manual saat menunggu membatalkan timer dan status.
        h.state.disconnect().unwrap();
        let status = h.state.status();
        assert_eq!(status.phase, ConnectionPhase::Disconnected);
        assert_eq!(status.reconnect, None);

        // Resume/network change setelah disconnect manual tidak menghidupkan loop.
        h.state.handle_system_resume();
        h.state.handle_network_change();
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert_eq!(h.connect_count("Kantor"), 1);
        assert_eq!(h.state.status().reconnect, None);

        // Connect manual berikutnya mengaktifkan auto-reconnect lagi.
        h.state.connect(&item.profile.id, None, false).unwrap();
        h.wait_status("reconnect aktif kembali", |s| {
            s.reconnect
                .as_ref()
                .map(|r| r.phase == ReconnectPhase::Waiting)
                .unwrap_or(false)
        })
        .await;
        assert_eq!(h.connect_count("Kantor"), 2);
        h.state.disconnect().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn manual_connect_cancels_pending_reconnect_timer_and_prevents_duplicates() {
        let h = Harness::new(true, true);
        h.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let first = h
            .state
            .save_profile(
                h.draft("Kantor A", "103.229.164.113:10443"),
                Some("pw".into()),
                true,
            )
            .unwrap();
        let second = h
            .state
            .save_profile(
                h.draft("Kantor B", "103.229.164.114:10443"),
                Some("pw".into()),
                true,
            )
            .unwrap();
        let mut settings = AppSettings::default();
        settings.auto_reconnect = true;
        h.state.set_settings(settings).unwrap();
        h.use_reconnect_policy(ReconnectPolicy::new(
            4,
            Duration::from_millis(300),
            Duration::from_millis(600),
        ));

        h.state.connect(&first.profile.id, None, false).unwrap();
        h.wait_status("menunggu reconnect A", |s| {
            s.reconnect
                .as_ref()
                .map(|r| r.phase == ReconnectPhase::Waiting)
                .unwrap_or(false)
        })
        .await;
        assert_eq!(h.connect_count("Kantor A"), 1);

        // Connect manual B membatalkan timer A dan memulai sesi baru.
        h.state.connect(&second.profile.id, None, false).unwrap();
        let err = h
            .state
            .connect(&first.profile.id, None, false)
            .unwrap_err();
        assert!(err.contains("Masih ada sesi VPN yang aktif"), "{err}");

        // B gagal lalu reconnect otomatis B berjalan; timer lama A tidak pernah jalan.
        h.wait_status("reconnect B dijadwalkan", |s| {
            s.reconnect
                .as_ref()
                .map(|r| r.phase == ReconnectPhase::Waiting && r.attempt == 1)
                .unwrap_or(false)
        })
        .await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if h.connect_count("Kantor B") >= 2 {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "timeout menunggu percobaan reconnect B; log:\n{}",
                    h.observer.logs_text()
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(h.connect_count("Kantor A"), 1);
        h.state.disconnect().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sleep_resume_and_network_change_trigger_immediate_reconnect() {
        let h = Harness::new(true, true);
        h.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let item = h
            .state
            .save_profile(
                h.draft("Kantor", "103.229.164.113:10443"),
                Some("pw".into()),
                true,
            )
            .unwrap();
        let mut settings = AppSettings::default();
        settings.auto_reconnect = true;
        h.state.set_settings(settings).unwrap();
        // Jeda panjang agar jelas bahwa resume/perubahan jaringan memicu segera.
        h.use_reconnect_policy(ReconnectPolicy::new(
            3,
            Duration::from_secs(5),
            Duration::from_secs(10),
        ));

        h.state.connect(&item.profile.id, None, false).unwrap();
        let waiting = h
            .wait_status("menunggu reconnect awal", |s| {
                s.reconnect
                    .as_ref()
                    .map(|r| r.phase == ReconnectPhase::Waiting && r.attempt == 1)
                    .unwrap_or(false)
            })
            .await;
        assert_eq!(waiting.reconnect.unwrap().delay_seconds, Some(5));

        let before_resume = h.logs.snapshot().len();
        h.state.handle_system_resume();
        let after_resume = h
            .wait_status("reconnect segera setelah resume", |s| {
                s.reconnect
                    .as_ref()
                    .map(|r| r.phase == ReconnectPhase::Waiting && r.attempt == 2)
                    .unwrap_or(false)
            })
            .await;
        assert_eq!(after_resume.reconnect.unwrap().delay_seconds, Some(10));
        let resume_logs = h.logs.snapshot();
        assert!(
            resume_logs[before_resume..]
                .iter()
                .any(|entry| entry.line.contains("Mencoba reconnect otomatis (percobaan 1/3)")),
            "{}",
            h.observer.logs_text()
        );
        assert!(h
            .observer
            .logs_text()
            .contains("Sistem dilanjutkan dari sleep/resume"));

        let before_network = h.logs.snapshot().len();
        h.state.handle_network_change();
        let after_network = h
            .wait_status("reconnect segera setelah perubahan jaringan", |s| {
                s.reconnect
                    .as_ref()
                    .map(|r| r.phase == ReconnectPhase::Waiting && r.attempt == 2)
                    .unwrap_or(false)
            })
            .await;
        assert_eq!(after_network.reconnect.unwrap().delay_seconds, Some(10));
        let network_logs = h.logs.snapshot();
        assert!(
            network_logs[before_network..]
                .iter()
                .any(|entry| entry.line.contains("Mencoba reconnect otomatis (percobaan 1/3)")),
            "{}",
            h.observer.logs_text()
        );
        assert!(h
            .observer
            .logs_text()
            .contains("Perubahan jaringan terdeteksi"));

        h.state.disconnect().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disabling_auto_reconnect_and_shutdown_cancel_pending_timer() {
        let h = Harness::new(true, true);
        h.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let item = h
            .state
            .save_profile(
                h.draft("Kantor", "103.229.164.113:10443"),
                Some("pw".into()),
                true,
            )
            .unwrap();
        let mut enabled = AppSettings::default();
        enabled.auto_reconnect = true;
        h.state.set_settings(enabled.clone()).unwrap();
        h.use_reconnect_policy(ReconnectPolicy::new(
            5,
            Duration::from_millis(120),
            Duration::from_millis(240),
        ));

        h.state.connect(&item.profile.id, None, false).unwrap();
        h.wait_status("menunggu reconnect", |s| {
            s.reconnect
                .as_ref()
                .map(|r| r.phase == ReconnectPhase::Waiting)
                .unwrap_or(false)
        })
        .await;
        assert_eq!(h.connect_count("Kantor"), 1);

        // Mematikan preferensi auto_reconnect di Settings membatalkan timer.
        let mut disabled = enabled.clone();
        disabled.auto_reconnect = false;
        h.state.set_settings(disabled).unwrap();
        assert_eq!(h.state.status().reconnect, None);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(h.connect_count("Kantor"), 1);
        assert_eq!(h.state.status().reconnect, None);

        // Aktifkan lagi lalu mulai sesi baru; shutdown membatalkan timer.
        h.state.set_settings(enabled).unwrap();
        h.state.connect(&item.profile.id, None, false).unwrap();
        h.wait_status("menunggu reconnect kedua", |s| {
            s.reconnect
                .as_ref()
                .map(|r| r.phase == ReconnectPhase::Waiting)
                .unwrap_or(false)
        })
        .await;
        assert_eq!(h.connect_count("Kantor"), 2);
        h.state.begin_shutdown();
        assert!(h.state.is_shutting_down());
        assert_eq!(h.state.status().reconnect, None);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(h.connect_count("Kantor"), 2);
        assert_eq!(h.state.status().reconnect, None);
    }

    #[test]
    fn ui_settings_preserve_backend_last_profile_id() {
        let h = Harness::new(true, false);
        let item = h
            .state
            .save_profile(h.draft("Kantor", "103.229.164.113:10443"), Some("pw".into()), true)
            .unwrap();
        let mut stored = AppSettings::default();
        stored.auto_connect = true;
        stored.auto_reconnect = true;
        stored.last_profile_id = Some(item.profile.id.clone());
        h.state.set_settings(stored).unwrap();

        // Form Settings mengirim salinan lama (None) atau ID lain: back-end
        // tetap mempertahankan profil terakhir yang sebenarnya.
        let mut from_ui = AppSettings::default();
        from_ui.auto_connect = true;
        from_ui.auto_reconnect = true;
        let saved = h.state.apply_ui_settings(from_ui).unwrap();
        assert_eq!(saved.last_profile_id.as_deref(), Some(item.profile.id.as_str()));
        assert_eq!(
            h.state.settings().last_profile_id.as_deref(),
            Some(item.profile.id.as_str())
        );

        let mut stale = AppSettings::default();
        stale.last_profile_id = Some("id-lama".into());
        let saved = h.state.apply_ui_settings(stale).unwrap();
        assert_eq!(saved.last_profile_id.as_deref(), Some(item.profile.id.as_str()));

        // Setelah profil dihapus, ID lama dari UI tetap tidak boleh kembali.
        h.state.delete_profile(&item.profile.id).unwrap();
        let mut stale_after_delete = AppSettings::default();
        stale_after_delete.last_profile_id = Some(item.profile.id.clone());
        let saved = h.state.apply_ui_settings(stale_after_delete).unwrap();
        assert_eq!(saved.last_profile_id, None);
    }

    #[test]
    fn deleting_last_profile_clears_saved_last_profile_id() {
        let h = Harness::new(true, false);
        let item = h
            .state
            .save_profile(h.draft("Kantor", "103.229.164.113:10443"), Some("pw".into()), true)
            .unwrap();
        let mut settings = AppSettings::default();
        settings.auto_connect = true;
        settings.last_profile_id = Some(item.profile.id.clone());
        h.state.set_settings(settings).unwrap();
        h.state.delete_profile(&item.profile.id).unwrap();
        assert_eq!(h.state.settings().last_profile_id, None);
        assert!(h.state.settings().auto_connect);
        let (reloaded, _) = SettingsStore::load(h.state.paths().settings_path.clone());
        assert_eq!(reloaded.settings().last_profile_id, None);
    }

    fn seed_backup_source(h: &Harness) -> (Vec<VpnProfile>, String) {
        let first = h
            .state
            .save_profile(
                h.draft("Kantor", "vpn.example.com:443"),
                Some("rahasia-sekali".into()),
                true,
            )
            .unwrap();
        let mut second_draft = h.draft("Cabang", "vpn2.example.com:443");
        second_draft.username = "siti".into();
        second_draft.group = Some("Cabang".into());
        second_draft.tags = vec!["produksi".into()];
        let second = h
            .state
            .save_profile(second_draft, None, false)
            .unwrap();
        h.state
            .set_allowlist("10.0.0.0/8\n*.corp.local\nhttps://gitlab.corp.local/app\n")
            .unwrap();
        let mut settings = AppSettings::default();
        settings.language = Some("id".into());
        settings.auto_reconnect = true;
        settings.auto_connect = true;
        settings.close_to_tray = false;
        settings.start_minimized = true;
        h.state.set_settings(settings).unwrap();
        (
            vec![first.profile, second.profile],
            "rahasia-sekali".to_string(),
        )
    }

    #[test]
    fn backup_export_import_round_trip_without_credentials() {
        let source = Harness::new(true, false);
        let (source_profiles, password) = seed_backup_source(&source);
        let exported = source.state.export_backup().unwrap();
        assert!(exported.filename.starts_with("splitforti-backup-"), "{}", exported.filename);
        assert!(exported.filename.ends_with(".json"), "{}", exported.filename);
        let lower = exported.content.to_lowercase();
        assert!(!exported.content.contains(&password), "{}", exported.content);
        assert!(!lower.contains("password"), "{}", exported.content);
        assert!(!lower.contains("totp"), "{}", exported.content);
        assert!(!lower.contains("token"), "{}", exported.content);
        assert!(!lower.contains("last_profile_id"), "{}", exported.content);
        let saved_path = exported.saved_path.as_deref().expect("salinan backup tersimpan");
        assert!(saved_path.ends_with(&exported.filename), "{saved_path}");
        assert_eq!(fs::read_to_string(saved_path).unwrap(), exported.content);

        let target = Harness::new(true, false);
        let preview = target
            .state
            .preview_backup(&exported.content, BackupImportMode::Replace)
            .unwrap();
        assert_eq!(preview.version, 1);
        assert_eq!(preview.app_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(preview.added_profiles, 2);
        assert_eq!(preview.updated_profiles, 0);
        assert_eq!(preview.route_count, 1);
        assert_eq!(preview.domain_count, 2);
        assert!(preview.has_settings);
        assert_eq!(preview.settings_language.as_deref(), Some("id"));
        assert!(preview.skipped.is_empty(), "{:?}", preview.skipped);
        assert_eq!(preview.total_profiles_after, 2);
        assert_eq!(preview.profile_names, vec!["Kantor", "Cabang"]);

        let result = target
            .state
            .import_backup(&exported.content, BackupImportMode::Replace)
            .unwrap();
        assert_eq!(result.added_profiles, 2);
        assert_eq!(result.updated_profiles, 0);
        assert_eq!(result.skipped_count, 0);
        assert_eq!(result.total_profiles, 2);
        assert_eq!(result.route_count, 1);
        assert_eq!(result.domain_count, 2);
        assert!(result.settings_applied);
        assert!(result.backup_files.is_empty(), "{:?}", result.backup_files);

        let imported = target.state.list_profiles();
        let imported_profiles: Vec<VpnProfile> = imported.iter().map(|i| i.profile.clone()).collect();
        assert_eq!(imported_profiles, source_profiles);
        assert!(imported.iter().all(|item| !item.has_saved_password));
        for profile in &source_profiles {
            assert_eq!(target.credentials.get_password(&profile.id).unwrap(), None);
        }
        assert_eq!(target.state.allowlist(), source.state.allowlist());
        assert_eq!(target.state.settings(), source.state.settings());

        // Berkas hasil impor dapat dimuat ulang dari disk.
        let (reloaded_profiles, warnings) =
            ProfileStore::load(target.state.paths().profiles_path.clone());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(reloaded_profiles.profiles(), source_profiles.as_slice());
        assert_eq!(reloaded_profiles.allowlist(), source.state.allowlist());
        let (reloaded_settings, warnings) =
            SettingsStore::load(target.state.paths().settings_path.clone());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(reloaded_settings.settings(), &source.state.settings());
    }

    #[test]
    fn backup_merge_skips_duplicates_and_reports_them() {
        let h = Harness::new(true, false);
        let existing = h
            .state
            .save_profile(
                h.draft("Kantor", "vpn.example.com:443"),
                Some("pw-lokal".into()),
                true,
            )
            .unwrap();
        h.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let before_profiles = h.state.list_profiles();
        let before_allowlist = h.state.allowlist();

        let mut duplicate = h.draft("Kantor", "vpn.example.com:443");
        duplicate.id = "id-lain".into();
        duplicate.order = 1;
        let mut fresh = h.draft("Baru", "vpn3.example.com:443");
        fresh.id = "id-baru".into();
        fresh.order = 2;
        fresh.username = "siti".into();
        let allowlist = AllowlistPreview::from_lists(
            vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()],
            vec![".bar.local".into()],
        );
        let settings = AppSettings::default();
        let doc = backup::build_backup(
            &[duplicate, fresh],
            &allowlist,
            &settings,
            "0.2.0",
            123,
        );
        let content = backup::serialize_backup(&doc).unwrap();

        let preview = h
            .state
            .preview_backup(&content, BackupImportMode::Merge)
            .unwrap();
        assert_eq!(preview.added_profiles, 1);
        assert_eq!(preview.updated_profiles, 0);
        assert_eq!(preview.skipped.len(), 1, "{:?}", preview.skipped);
        assert!(
            preview.skipped[0].contains("duplikat dengan profil yang sudah ada"),
            "{:?}",
            preview.skipped
        );
        assert_eq!(preview.total_profiles_after, 2);

        let result = h
            .state
            .import_backup(&content, BackupImportMode::Merge)
            .unwrap();
        assert_eq!(result.added_profiles, 1);
        assert_eq!(result.updated_profiles, 0);
        assert_eq!(result.skipped_count, 1);
        assert!(result.skipped[0].contains("Kantor"));
        assert_eq!(result.total_profiles, 2);
        assert_eq!(result.route_count, 2);
        assert_eq!(result.domain_count, 1);
        // Profil lama (beserta password lokal) tidak berubah; profil baru tanpa password.
        let profiles = h.state.list_profiles();
        assert_eq!(profiles.len(), 2);
        let kept = profiles
            .iter()
            .find(|item| item.profile.id == existing.profile.id)
            .unwrap();
        assert_eq!(kept.profile.name, "Kantor");
        assert!(kept.has_saved_password);
        assert_eq!(
            h.credentials.get_password(&existing.profile.id).unwrap().as_deref(),
            Some("pw-lokal")
        );
        let added = profiles
            .iter()
            .find(|item| item.profile.id == "id-baru")
            .unwrap();
        assert!(!added.has_saved_password);
        assert_eq!(h.credentials.get_password("id-baru").unwrap(), None);
        assert_eq!(
            h.state.allowlist().routes,
            vec!["10.0.0.0/8", "192.168.0.0/16"]
        );
        assert_eq!(h.state.allowlist().domains, vec![".bar.local"]);
        assert_ne!(before_profiles.len(), profiles.len());
        assert_ne!(before_allowlist, h.state.allowlist());

        // Impor ulang backup yang sama: profil dengan ID sama diperbarui,
        // sedangkan profil duplikat berdasarkan nama/gateway/username dilewati.
        let again = h
            .state
            .import_backup(&content, BackupImportMode::Merge)
            .unwrap();
        assert_eq!(again.added_profiles, 0);
        assert_eq!(again.updated_profiles, 1);
        assert_eq!(again.skipped_count, 1, "{:?}", again.skipped);
        assert!(again.skipped[0].contains("Kantor"), "{:?}", again.skipped);
        assert_eq!(h.state.list_profiles().len(), 2);
    }

    #[test]
    fn backup_replace_creates_automatic_file_backups() {
        let h = Harness::new(true, false);
        h.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let old = h
            .state
            .save_profile(h.draft("Lama", "old.example.com:443"), None, false)
            .unwrap();
        h.state.set_settings(AppSettings::default()).unwrap();
        let old_profiles_file = fs::read(h.state.paths().profiles_path.clone()).unwrap();
        let old_settings_file = fs::read(h.state.paths().settings_path.clone()).unwrap();

        let mut replacement = h.draft("Pengganti", "new.example.com:443");
        replacement.id = "id-pengganti".into();
        replacement.order = 1;
        replacement.group = Some("Baru".into());
        let allowlist = AllowlistPreview::from_lists(vec!["172.16.0.0/12".into()], vec![".new.local".into()]);
        let mut settings = AppSettings::default();
        settings.language = Some("en".into());
        settings.notifications_enabled = false;
        let content = backup::serialize_backup(&backup::build_backup(
            &[replacement],
            &allowlist,
            &settings,
            "0.2.0",
            456,
        ))
        .unwrap();

        let result = h
            .state
            .import_backup(&content, BackupImportMode::Replace)
            .unwrap();
        assert_eq!(result.total_profiles, 1);
        assert!(result.settings_applied);
        assert_eq!(result.backup_files.len(), 2, "{:?}", result.backup_files);
        let backed_up_profiles = result
            .backup_files
            .iter()
            .find(|p| p.contains("profiles.json"))
            .expect("backup profiles.json");
        let backed_up_settings = result
            .backup_files
            .iter()
            .find(|p| p.contains("settings.json"))
            .expect("backup settings.json");
        assert_eq!(fs::read(backed_up_profiles).unwrap(), old_profiles_file);
        assert_eq!(fs::read(backed_up_settings).unwrap(), old_settings_file);
        assert!(backed_up_profiles.contains("backups"), "{backed_up_profiles}");

        let profiles = h.state.list_profiles();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].profile.id, "id-pengganti");
        assert_eq!(profiles[0].profile.name, "Pengganti");
        assert_eq!(profiles[0].profile.group.as_deref(), Some("Baru"));
        assert!(profiles.iter().all(|item| item.profile.id != old.profile.id));
        assert_eq!(
            h.state.allowlist(),
            AllowlistPreview::from_lists(vec!["172.16.0.0/12".into()], vec![".new.local".into()])
        );
        assert_eq!(h.state.settings().language.as_deref(), Some("en"));
        assert!(!h.state.settings().notifications_enabled);
        assert_eq!(h.state.settings().last_profile_id, None);

        // File lama di disk sudah terganti oleh data baru.
        let (reloaded, warnings) = ProfileStore::load(h.state.paths().profiles_path.clone());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(reloaded.profiles().len(), 1);
        assert_eq!(reloaded.profiles()[0].id, "id-pengganti");
    }

    #[test]
    fn backup_invalid_files_do_not_change_existing_data() {
        let h = Harness::new(true, false);
        h.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let item = h
            .state
            .save_profile(
                h.draft("Kantor", "vpn.example.com:443"),
                Some("pw".into()),
                true,
            )
            .unwrap();
        let mut initial_settings = AppSettings::default();
        initial_settings.language = Some("id".into());
        h.state.set_settings(initial_settings).unwrap();
        let before_profiles = fs::read(h.state.paths().profiles_path.clone()).unwrap();
        let before_settings = fs::read(h.state.paths().settings_path.clone()).unwrap();
        let before_list = h.state.list_profiles();
        let before_allow = h.state.allowlist();
        let backups_before = fs::read_dir(h.state.paths().backups_dir())
            .map(|entries| entries.flatten().count())
            .unwrap_or(0);

        let corrupt_cases = [
            ("{ bukan json", "rusak"),
            (
                r#"{"format":"splitforti-backup","version":99,"profiles":[]}"#,
                "Versi backup",
            ),
            (
                r#"{"format":"lain","version":1,"profiles":[]}"#,
                "bukan backup SplitForti",
            ),
            (
                r#"{"format":"splitforti-backup","version":1,"profiles":[{"id":"x","name":"","gateway":"vpn.example.com:443"}]}"#,
                "Tidak ada profil valid",
            ),
        ];
        for (content, needle) in corrupt_cases {
            let err = h
                .state
                .preview_backup(content, BackupImportMode::Replace)
                .unwrap_err();
            assert!(err.contains(needle), "preview '{needle}': {err}");
            let err = h
                .state
                .import_backup(content, BackupImportMode::Replace)
                .unwrap_err();
            assert!(err.contains(needle), "import '{needle}': {err}");
            assert_eq!(h.state.list_profiles(), before_list);
            assert_eq!(h.state.allowlist(), before_allow);
            assert_eq!(h.state.settings().language.as_deref(), Some("id"));
            assert_eq!(fs::read(h.state.paths().profiles_path.clone()).unwrap(), before_profiles);
            assert_eq!(fs::read(h.state.paths().settings_path.clone()).unwrap(), before_settings);
            assert_eq!(
                h.credentials.get_password(&item.profile.id).unwrap().as_deref(),
                Some("pw")
            );
        }
        let backups_after = fs::read_dir(h.state.paths().backups_dir())
            .map(|entries| entries.flatten().count())
            .unwrap_or(0);
        assert_eq!(backups_after, backups_before);
    }

    #[test]
    fn backup_import_rolls_back_profiles_when_settings_fail() {
        let h = Harness::new(true, false);
        h.state.set_allowlist("10.0.0.0/8\n").unwrap();
        let old = h
            .state
            .save_profile(h.draft("Lama", "old.example.com:443"), None, false)
            .unwrap();
        let before_allow = h.state.allowlist();
        let before_settings = h.state.settings();

        let mut replacement = h.draft("Baru", "new.example.com:443");
        replacement.id = "id-baru".into();
        replacement.order = 1;
        let allowlist = AllowlistPreview::from_lists(vec!["192.168.0.0/16".into()], vec![".bar.local".into()]);
        let mut settings = AppSettings::default();
        settings.start_with_windows = true;
        settings.start_minimized = true;
        let content = backup::serialize_backup(&backup::build_backup(
            &[replacement],
            &allowlist,
            &settings,
            "0.2.0",
            789,
        ))
        .unwrap();

        h.autostart.fail.store(true, Ordering::SeqCst);
        let err = h
            .state
            .import_backup(&content, BackupImportMode::Replace)
            .unwrap_err();
        assert!(err.contains("Gagal menerapkan pengaturan backup"), "{err}");
        assert!(err.contains("dibatalkan"), "{err}");

        let profiles = h.state.list_profiles();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].profile.id, old.profile.id);
        assert_eq!(profiles[0].profile.name, "Lama");
        assert_eq!(h.state.allowlist(), before_allow);
        assert_eq!(h.state.settings(), before_settings);
        let (reloaded, warnings) = ProfileStore::load(h.state.paths().profiles_path.clone());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(reloaded.profiles().len(), 1);
        assert_eq!(reloaded.profiles()[0].id, old.profile.id);
        assert_eq!(reloaded.allowlist(), before_allow);
    }

    #[test]
    fn log_export_and_diagnostics_bundle_do_not_leak_secrets() {
        let h = Harness::new(true, false);
        h.state
            .save_profile(
                h.draft("Kantor", "vpn.example.com:443"),
                Some("profile-password-secret".into()),
                true,
            )
            .unwrap();
        h.state.set_allowlist("10.0.0.0/8\n.corp.local\n").unwrap();
        let baseline_logs = h.logs.snapshot().len();
        h.logs.push(LogEntry {
            timestamp_ms: 1_700_000_000_000,
            stream: "app".into(),
            line: "password=app-secret-123".into(),
        });
        h.logs.push(LogEntry {
            timestamp_ms: 1_700_000_001_000,
            stream: "stdout".into(),
            line: "Connected to gateway".into(),
        });
        h.logs.push(LogEntry {
            timestamp_ms: 1_700_000_002_000,
            stream: "stderr".into(),
            line: "Cookie: SVPNCOOKIE=stderr-cookie-secret".into(),
        });

        let before_status = h.state.status();
        let before_allowlist = h.state.allowlist();
        let before_profiles = h.state.list_profiles();

        let filtered = h
            .state
            .export_logs(Some("stderr"), Some("cookie"));
        assert_eq!(filtered.entry_count, 1);
        assert!(filtered.content.contains("Stream filter: stderr"));
        assert!(!filtered.content.contains("stderr-cookie-secret"));
        assert!(!filtered.content.contains("app-secret-123"));

        let all = h.state.export_logs(None, None);
        assert_eq!(all.entry_count, baseline_logs + 3);
        assert!(all.content.contains("Connected to gateway"));
        assert!(!all.content.contains("app-secret-123"));
        assert!(!all.content.contains("stderr-cookie-secret"));
        assert!(all.redaction_count >= 2);
        assert!(all.saved_path.is_none());

        fs::write(
            h.state.paths().info_path.clone(),
            "reason=connect\ntundev=SplitFortiVPN\ntunidx=27\n\
             vpngateway=198.51.100.10\ninternal_ip4_address=10.250.10.25\n\
             internal_ip4_dns=10.1.8.28\ninternal_ip4_mtu=1354\n\
             route_count=2\ndummy_route=0\n",
        )
        .unwrap();
        fs::write(
            h.state.paths().routes_path.clone(),
            "10.0.0.0/8\n192.168.50.0/24\n",
        )
        .unwrap();
        let system = SystemNetworkSnapshot {
            adapter: "SplitFortiVPN Up".into(),
            routes: "10.0.0.0/8 via SplitFortiVPN".into(),
            nrpt: ".corp.local -> 10.1.8.28".into(),
        };
        let bundle = h.state.build_diagnostics_bundle(&system);

        assert_eq!(bundle.summary.app_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(bundle.summary.connection_phase, "disconnected");
        assert_eq!(bundle.summary.allowlist_route_count, 1);
        assert_eq!(bundle.summary.allowlist_domain_count, 1);
        assert_eq!(bundle.summary.log_entries, baseline_logs + 3);
        assert!(bundle.summary.system_probe_available);
        assert!(bundle.summary.redaction_count >= 2);
        assert!(!bundle.summary.distribution_mode.is_empty());
        assert!(bundle.saved_path.is_none());
        for needle in [
            "SplitFortiVPN",
            "10.250.10.25",
            "10.0.0.0/8",
            "192.168.50.0/24",
            ".corp.local",
            "Connected to gateway",
            "Distribution mode:",
        ] {
            assert!(bundle.content.contains(needle), "tidak menemukan {needle}");
        }
        for secret in [
            "profile-password-secret",
            "app-secret-123",
            "stderr-cookie-secret",
        ] {
            assert!(
                !bundle.content.contains(secret),
                "secret bocor: {secret}\n{}",
                bundle.content
            );
        }

        // Operasi baca-only tidak mengubah state koneksi, profil, atau allowlist.
        assert_eq!(h.state.status(), before_status);
        assert_eq!(h.state.allowlist(), before_allowlist);
        assert_eq!(h.state.list_profiles(), before_profiles);
    }

    #[test]
    fn network_diagnostics_and_allowlist_tester_are_read_only_and_in_bundle() {
        let h = Harness::new(true, false);
        h.state
            .save_profile(h.draft("Kantor", "vpn.example.com:443"), None, true)
            .unwrap();
        h.state
            .set_allowlist("10.0.0.0/8\n.corp.local\n")
            .unwrap();

        let before_status = h.state.status();
        let before_allowlist = h.state.allowlist();
        let before_profiles = h.state.list_profiles();
        let before_settings = h.state.settings();

        let report = h
            .state
            .run_network_diagnostics(Some("https://gitlab.corp.local/path"));
        let ids: Vec<&str> = report.checks.iter().map(|check| check.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "gateway_tcp",
                "vpn_adapter",
                "route_to_host",
                "nrpt_dns",
                "domain_resolution"
            ]
        );
        for check in &report.checks {
            assert!(
                check.timeout_ms > 0,
                "check {} memiliki timeout eksplisit",
                check.id
            );
        }
        assert_eq!(
            report.target_input.as_deref(),
            Some("https://gitlab.corp.local/path")
        );
        assert_eq!(report.target.as_deref(), Some("gitlab.corp.local"));
        let embedded = report
            .allowlist_test
            .as_ref()
            .expect("laporan memuat hasil tes allowlist");
        assert!(embedded.valid && embedded.matched && embedded.via_vpn);
        assert_eq!(embedded.decision, "nrpt_dns");
        assert!(embedded
            .matched_rules
            .iter()
            .any(|rule| rule == ".corp.local"));
        assert!(report.report_text.contains("Allowlist test:"));
        assert!(report.report_text.contains("timeout="));
        assert!(report.report_text.contains("Proxy:"));

        let ip_result = h.state.test_allowlist_target("10.2.3.4");
        assert!(ip_result.valid && ip_result.matched && ip_result.via_vpn);
        assert_eq!(ip_result.decision, "tunnel");
        assert_eq!(ip_result.match_type, "route");
        assert_eq!(ip_result.matched_rule.as_deref(), Some("10.0.0.0/8"));
        assert!(ip_result.matched_rules.iter().any(|rule| rule == "10.0.0.0/8"));

        let invalid = h.state.test_allowlist_target("bukan target!");
        assert!(!invalid.valid);
        assert!(invalid.error.is_some());

        let system = SystemNetworkSnapshot {
            adapter: "SplitFortiVPN Up".into(),
            routes: "10.0.0.0/8 via SplitFortiVPN".into(),
            nrpt: ".corp.local -> 10.1.8.28".into(),
        };
        let bundle = h.state.build_diagnostics_bundle(&system);
        assert_eq!(bundle.summary.sections.len(), 8);
        assert!(
            bundle
                .summary
                .sections
                .iter()
                .any(|section| section.id == "network"),
            "bundle harus memuat bagian network"
        );
        assert!(bundle.content.contains("[Network Diagnostics]"));
        assert!(bundle.content.contains("gateway_tcp"));
        assert!(bundle.content.contains("Proxy:"));

        // Diagnostik jaringan dan tes allowlist tidak mengubah state apa pun.
        assert_eq!(h.state.status(), before_status);
        assert_eq!(h.state.allowlist(), before_allowlist);
        assert_eq!(h.state.list_profiles(), before_profiles);
        assert_eq!(h.state.settings(), before_settings);
    }

    #[test]
    fn totp_secret_is_stored_separately_and_never_leaks() {
        let h = Harness::new(true, false);
        h.state
            .set_allowlist("10.0.0.0/8\n.corp.local\n")
            .unwrap();
        let secret = "JBSWY3DPEHPK3PXP";
        let mut draft = h.draft("Kantor", "vpn.example.com:443");
        draft.totp = Some(TotpConfig {
            issuer: Some("  Kantor Pusat  ".into()),
            account: Some("  budi@example.com ".into()),
            digits: 6,
            period: 30,
        });
        let before_logs = h.logs.snapshot().len();
        let item = h
            .state
            .save_profile_with_totp(
                draft,
                Some("password-terpisah".into()),
                true,
                Some(secret.into()),
            )
            .unwrap();
        assert!(item.has_saved_password);
        assert!(item.has_saved_totp_secret);
        let config = item.profile.totp.as_ref().unwrap();
        assert_eq!(config.issuer.as_deref(), Some("Kantor Pusat"));
        assert_eq!(config.account.as_deref(), Some("budi@example.com"));
        assert_eq!(config.digits, 6);
        assert_eq!(config.period, 30);

        // Password dan secret TOTP memakai entri Credential Manager terpisah.
        assert_eq!(
            h.credentials
                .get_password(&item.profile.id)
                .unwrap()
                .as_deref(),
            Some("password-terpisah")
        );
        assert_eq!(
            h.credentials
                .get_totp_secret(&item.profile.id)
                .unwrap()
                .as_deref(),
            Some(secret)
        );

        // Secret tidak pernah muncul di profiles.json, item UI, log, atau ekspor.
        let json = fs::read_to_string(h.state.paths().profiles_path.clone()).unwrap();
        assert!(json.contains("\"totp\""), "{json}");
        assert!(!json.contains(secret), "{json}");
        assert!(!json.contains("password-terpisah"), "{json}");
        let item_json = serde_json::to_string(&h.state.list_profiles()).unwrap();
        assert!(!item_json.contains(secret), "{item_json}");
        let logs_text = h
            .logs
            .snapshot()
            .into_iter()
            .map(|entry| entry.line)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!logs_text.contains(secret), "{logs_text}");
        for entry in h.logs.snapshot().iter().skip(before_logs) {
            assert!(!entry.line.contains(secret));
        }

        // Kode TOTP bisa dihasilkan/diverifikasi tanpa mengembalikan secret.
        let code = h.state.current_totp_code(&item.profile.id).unwrap();
        assert_eq!(code.code.len(), 6);
        assert_eq!(code.digits, 6);
        assert_eq!(code.period, 30);
        assert!((1..=30).contains(&code.remaining_seconds));
        assert!(h.state.verify_totp_code(&item.profile.id, &code.code).unwrap());
        assert!(!h.state.verify_totp_code(&item.profile.id, "000000").unwrap());
        let code_json = serde_json::to_string(&code).unwrap();
        assert!(!code_json.contains(secret));

        // Mengedit profil dengan secret kosong mempertahankan secret lama.
        let mut edited = item.profile.clone();
        edited.name = "Kantor Baru".into();
        let updated = h
            .state
            .save_profile_with_totp(edited, None, true, None)
            .unwrap();
        assert_eq!(updated.profile.name, "Kantor Baru");
        assert!(updated.has_saved_totp_secret);
        assert_eq!(
            h.credentials
                .get_totp_secret(&item.profile.id)
                .unwrap()
                .as_deref(),
            Some(secret)
        );

        // Duplikasi tidak menyalin konfigurasi maupun secret TOTP.
        let copy = h.state.duplicate_profile(&item.profile.id).unwrap();
        assert!(!copy.has_saved_totp_secret);
        assert!(copy.profile.totp.is_none());
        assert_eq!(h.credentials.get_totp_secret(&copy.profile.id).unwrap(), None);
        h.state.delete_profile(&copy.profile.id).unwrap();

        // Log yang (seandainya) memuat label secret tetap diredaksi pada ekspor
        // dan diagnostics bundle sehingga secret tidak bocor.
        h.logs.push(LogEntry {
            timestamp_ms: 1_700_000_000_000,
            stream: "app".into(),
            line: format!("totp_secret={secret}"),
        });
        h.logs.push(LogEntry {
            timestamp_ms: 1_700_000_001_000,
            stream: "stdout".into(),
            line: format!("{{\"totp_secret\":\"{secret}\",\"password\":\"password-terpisah\"}}"),
        });
        let exported = h.state.export_logs(None, None);
        assert!(!exported.content.contains(secret), "{}", exported.content);
        assert!(!exported.content.contains("password-terpisah"));
        let bundle = h.state.build_diagnostics_bundle(&SystemNetworkSnapshot {
            adapter: String::new(),
            routes: String::new(),
            nrpt: String::new(),
        });
        assert!(!bundle.content.contains(secret), "{}", bundle.content);
        assert!(!bundle.content.contains("password-terpisah"));
        assert!(bundle.summary.redaction_count >= 2);

        // Menghapus TOTP menghapus metadata dan secret tersimpan.
        let removed = h.state.remove_profile_totp(&item.profile.id).unwrap();
        assert!(!removed.has_saved_totp_secret);
        assert!(removed.profile.totp.is_none());
        assert_eq!(h.credentials.get_totp_secret(&item.profile.id).unwrap(), None);
        assert!(h
            .state
            .current_totp_code(&item.profile.id)
            .unwrap_err()
            .contains("belum mengaktifkan TOTP"));
    }

    #[test]
    fn totp_validation_and_cleanup_are_safe() {
        let h = Harness::new(true, false);
        let secret = "JBSWY3DPEHPK3PXP";

        // Secret tidak valid ditolak sebelum profil tersimpan dan tidak digemakan.
        let invalid_secret = "JBSWY3DPEHPK3PXP!rahasia-bocor";
        let mut draft = h.draft("Kantor", "vpn.example.com:443");
        draft.totp = Some(TotpConfig::default());
        let err = h
            .state
            .save_profile_with_totp(draft, None, true, Some(invalid_secret.into()))
            .unwrap_err();
        assert!(err.contains("Base32"), "{err}");
        assert!(!err.contains("rahasia-bocor"), "{err}");
        assert!(h.state.list_profiles().is_empty());

        // TOTP aktif tanpa secret ditolak.
        let mut draft = h.draft("Kantor", "vpn.example.com:443");
        draft.totp = Some(TotpConfig::default());
        let err = h
            .state
            .save_profile_with_totp(draft, None, true, None)
            .unwrap_err();
        assert!(err.contains("Secret TOTP wajib diisi"), "{err}");
        assert!(h.state.list_profiles().is_empty());

        // Secret tanpa konfigurasi TOTP ditolak.
        let draft = h.draft("Kantor", "vpn.example.com:443");
        let err = h
            .state
            .save_profile_with_totp(draft, None, true, Some(secret.into()))
            .unwrap_err();
        assert!(err.contains("belum diaktifkan"), "{err}");
        assert!(h.state.list_profiles().is_empty());

        // Batas digit/periode divalidasi dan tidak ada profil tersimpan.
        let mut draft = h.draft("Kantor", "vpn.example.com:443");
        draft.totp = Some(TotpConfig {
            digits: 9,
            ..TotpConfig::default()
        });
        assert!(h
            .state
            .save_profile_with_totp(draft, None, true, Some(secret.into()))
            .is_err());
        assert!(h.state.list_profiles().is_empty());

        // Menyimpan ulang tanpa TOTP menghapus secret; menghapus profil juga
        // membersihkan secret TOTP.
        let mut draft = h.draft("Kantor", "vpn.example.com:443");
        draft.totp = Some(TotpConfig::default());
        let item = h
            .state
            .save_profile_with_totp(draft, None, true, Some(secret.into()))
            .unwrap();
        assert!(item.has_saved_totp_secret);
        assert_eq!(
            h.credentials
                .get_totp_secret(&item.profile.id)
                .unwrap()
                .as_deref(),
            Some(secret)
        );
        let mut disabled = item.profile.clone();
        disabled.totp = None;
        let saved = h
            .state
            .save_profile_with_totp(disabled, None, true, None)
            .unwrap();
        assert!(!saved.has_saved_totp_secret);
        assert_eq!(h.credentials.get_totp_secret(&item.profile.id).unwrap(), None);

        let mut with_totp = saved.profile.clone();
        with_totp.totp = Some(TotpConfig::default());
        let item = h
            .state
            .save_profile_with_totp(with_totp, None, true, Some(secret.into()))
            .unwrap();
        h.state.delete_profile(&item.profile.id).unwrap();
        assert_eq!(h.credentials.get_totp_secret(&item.profile.id).unwrap(), None);
        assert!(h.state.list_profiles().is_empty());
    }

    #[test]
    fn prompt_kind_untouched_sanity() {
        // Memastikan model prompt tetap tersedia untuk UI.
        let _ = PromptKind::Otp;
        let _ = PromptKind::Prompt;
    }
}
