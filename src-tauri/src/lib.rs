//! SplitForti library — backend inti aplikasi split-tunnel OpenConnect.
//!
//! Modul `app` berisi state dan logika perintah yang tidak bergantung pada
//! Tauri, sedangkan modul ini merangkai aplikasi Tauri: observer event, tray,
//! single-instance, pembersihan NRPT saat startup, dan seluruh perintah IPC.

pub mod allowlist;
pub mod app;
pub mod backup;
pub mod credentials;
pub mod diagnostics;
pub mod elevation;
pub mod engine;
pub mod file_dialog;
pub mod importers;
pub mod log_parser;
pub mod models;
pub mod netdiag;
pub mod network;
pub mod notifications;
pub mod paths;
pub mod reconnect;
pub mod runtime_info;
pub mod settings;
pub mod store;
pub mod totp;
pub mod update;

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_notification::NotificationExt;

use crate::allowlist::{parse_allowlist_text, AllowlistTestResult};
use crate::app::{AppState, AppStateConfig, LogBuffer, MAX_LOG_ENTRIES};
use crate::backup::{
    BackupExport, BackupImportMode, BackupImportResult, BackupPreview,
};
use crate::credentials::{CredentialStore, KeyringCredentialStore};
use crate::diagnostics::{
    DiagnosticsBundle, DiagnosticsSummary, LogExport,
};
use crate::engine::StatusObserver;
use crate::netdiag::NetworkDiagnosticsReport;
use crate::models::{
    AllowlistPreview, AppInfo, AppSettings, Bootstrap, ConnectionPhase, ImportAllResult,
    ImportCommitResult, ImportPreview, LogEntry, ProfileListItem, ReconnectPhase, TotpCode,
    UpdateInfo, VpnProfile, VpnStatus,
};
use crate::network::{is_elevated, NetworkConfigurator, WindowsNrpt};
use crate::notifications::{
    AppNotification, NotificationAction, NotificationTracker, UiLanguage,
    NOTIFICATION_EXTRA_ACTION,
};
use crate::paths::{ensure_embedded_resources, resolve_resources_dir, AppPaths};
use crate::settings::{has_minimized_flag, should_start_minimized, WindowsAutostart};

const TRAY_ID: &str = "splitforti-tray";
const TRAY_MENU_STATUS: &str = "tray-status";
const TRAY_MENU_ACTION: &str = "tray-action";
const TRAY_MENU_SHOW: &str = "tray-show";
const TRAY_MENU_QUIT: &str = "tray-quit";

/// Observer yang meneruskan status dan log engine ke UI lewat event Tauri
/// sekaligus menyimpan log ke buffer di memori.
struct TauriObserver {
    app: AppHandle,
    logs: Arc<LogBuffer>,
}

impl StatusObserver for TauriObserver {
    fn on_status(&self, status: &VpnStatus) {
        let _ = self.app.emit("vpn-status", status);
        refresh_tray(&self.app, Some(status));
        notify_for_status(&self.app, status);
    }

    fn on_log(&self, entry: &LogEntry) {
        self.logs.push(entry.clone());
        let _ = self.app.emit("vpn-log", entry);
    }
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Baris status koneksi/reconnect untuk menu tray dan tooltip.
fn tray_status_line(status: &VpnStatus, lang: UiLanguage) -> String {
    if let Some(reconnect) = &status.reconnect {
        return match (reconnect.phase, lang) {
            (ReconnectPhase::Waiting, UiLanguage::En) => format!(
                "Reconnect in {}s (attempt {}/{})",
                reconnect.delay_seconds.unwrap_or(0),
                reconnect.attempt,
                reconnect.max_attempts
            ),
            (ReconnectPhase::Waiting, UiLanguage::Id) => format!(
                "Menunggu reconnect (percobaan {}/{}, {} dtk)",
                reconnect.attempt,
                reconnect.max_attempts,
                reconnect.delay_seconds.unwrap_or(0)
            ),
            (ReconnectPhase::Trying, UiLanguage::En) => format!(
                "Reconnecting (attempt {}/{})",
                reconnect.attempt, reconnect.max_attempts
            ),
            (ReconnectPhase::Trying, UiLanguage::Id) => format!(
                "Mencoba reconnect (percobaan {}/{})",
                reconnect.attempt, reconnect.max_attempts
            ),
            (ReconnectPhase::Failed, UiLanguage::En) => format!(
                "Reconnect failed after {} attempts",
                reconnect.attempt
            ),
            (ReconnectPhase::Failed, UiLanguage::Id) => format!(
                "Reconnect gagal setelah {} percobaan",
                reconnect.attempt
            ),
        };
    }
    match (status.phase, lang) {
        (ConnectionPhase::Connected, UiLanguage::En) => match status.active_profile_name.as_deref()
        {
            Some(name) if !name.is_empty() => format!("Connected: {name}"),
            _ => "Connected".into(),
        },
        (ConnectionPhase::Connected, UiLanguage::Id) => match status.active_profile_name.as_deref()
        {
            Some(name) if !name.is_empty() => format!("Terhubung: {name}"),
            _ => "Terhubung".into(),
        },
        (ConnectionPhase::Connecting, UiLanguage::En) => "Connecting...".into(),
        (ConnectionPhase::Connecting, UiLanguage::Id) => "Menghubungkan...".into(),
        (ConnectionPhase::Disconnecting, UiLanguage::En) => "Disconnecting...".into(),
        (ConnectionPhase::Disconnecting, UiLanguage::Id) => "Memutuskan...".into(),
        (ConnectionPhase::Disconnected, UiLanguage::En) => "Disconnected".into(),
        (ConnectionPhase::Disconnected, UiLanguage::Id) => "Terputus".into(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrayAction {
    None,
    ConnectLast,
    Disconnect,
    CancelReconnect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrayMenuModel {
    status_line: String,
    tooltip: String,
    action: TrayAction,
    action_text: String,
    action_enabled: bool,
    show_text: String,
    quit_text: String,
}

fn tray_signature(model: &TrayMenuModel) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}",
        model.status_line,
        model.action_text,
        model.action_enabled,
        model.show_text,
        model.quit_text,
        model.tooltip
    )
}

/// Model menu tray dinamis: baris status, aksi Connect/Disconnect/Cancel sesuai
/// fase, serta item buka jendela dan keluar. Aksi dikunci saat status sibuk.
fn tray_menu_model(
    status: &VpnStatus,
    settings: &AppSettings,
    last_profile_name: Option<&str>,
) -> TrayMenuModel {
    let lang = UiLanguage::from_settings(settings);
    let reconnect_phase = status.reconnect.as_ref().map(|reconnect| reconnect.phase);
    let busy = matches!(
        status.phase,
        ConnectionPhase::Connecting | ConnectionPhase::Disconnecting
    ) || matches!(reconnect_phase, Some(ReconnectPhase::Trying));
    let profile_name = last_profile_name
        .map(str::trim)
        .filter(|name| !name.is_empty());

    let (action, action_text, action_enabled) =
        if matches!(reconnect_phase, Some(ReconnectPhase::Waiting)) {
            let text = match lang {
                UiLanguage::En => "Cancel Reconnect",
                UiLanguage::Id => "Batalkan Reconnect",
            };
            (TrayAction::CancelReconnect, text.to_string(), true)
        } else if busy {
            let text = match lang {
                UiLanguage::En => "Disconnect VPN",
                UiLanguage::Id => "Putuskan VPN",
            };
            (TrayAction::None, text.to_string(), false)
        } else if status.phase == ConnectionPhase::Connected {
            let text = match lang {
                UiLanguage::En => "Disconnect VPN",
                UiLanguage::Id => "Putuskan VPN",
            };
            (TrayAction::Disconnect, text.to_string(), true)
        } else {
            let enabled = profile_name.is_some();
            let text = match (lang, profile_name) {
                (UiLanguage::En, Some(name)) => format!("Connect {name}"),
                (UiLanguage::En, None) => "Connect last profile".into(),
                (UiLanguage::Id, Some(name)) => format!("Hubungkan {name}"),
                (UiLanguage::Id, None) => "Hubungkan profil terakhir".into(),
            };
            (
                if enabled {
                    TrayAction::ConnectLast
                } else {
                    TrayAction::None
                },
                text,
                enabled,
            )
        };

    let status_line = tray_status_line(status, lang);
    TrayMenuModel {
        tooltip: format!("SplitForti - {status_line}"),
        status_line,
        action,
        action_text,
        action_enabled,
        show_text: match lang {
            UiLanguage::En => "Show SplitForti".into(),
            UiLanguage::Id => "Tampilkan SplitForti".into(),
        },
        quit_text: match lang {
            UiLanguage::En => "Exit".into(),
            UiLanguage::Id => "Keluar".into(),
        },
    }
}

/// Gerbang latch agar semua perintah `connect` menunggu pembersihan NRPT sisa
/// saat startup selesai, lalu panggilan berikutnya langsung lolos. Memakai
/// `watch` (bukan `Semaphore::forget`) supaya izin tidak habis setelah waiter
/// pertama: koneksi kedua setelah disconnect tidak boleh menunggu selamanya.
struct CleanupGate {
    done_tx: tokio::sync::watch::Sender<bool>,
    done_rx: tokio::sync::watch::Receiver<bool>,
}

impl CleanupGate {
    fn new() -> Self {
        let (done_tx, done_rx) = tokio::sync::watch::channel(false);
        Self { done_tx, done_rx }
    }

    fn signal(&self) {
        self.done_tx.send_replace(true);
    }

    async fn wait(&self) {
        let mut rx = self.done_rx.clone();
        if *rx.borrow() {
            return;
        }
        let _ = rx.wait_for(|done| *done).await;
    }
}

/// Sinyal otomatis saat thread pembersihan startup berakhir (termasuk panic).
struct CleanupSignal(Arc<CleanupGate>);

impl Drop for CleanupSignal {
    fn drop(&mut self) {
        self.0.signal();
    }
}

/// State terkelola Tauri.
struct TauriApp {
    inner: Arc<AppState>,
    cleanup_gate: Arc<CleanupGate>,
    exiting: AtomicBool,
    notifications: Mutex<NotificationTracker>,
    tray_signature: Mutex<Option<String>>,
}

impl TauriApp {
    fn new(inner: Arc<AppState>, cleanup_gate: Arc<CleanupGate>) -> Self {
        Self {
            inner,
            cleanup_gate,
            exiting: AtomicBool::new(false),
            notifications: Mutex::new(NotificationTracker::new()),
            tray_signature: Mutex::new(None),
        }
    }
}

fn resource_candidates(app: &AppHandle) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(resource_dir) = app.path().resource_dir() {
        // Resource eksternal opsional (mis. `SPLITFORTI_RESOURCES` atau folder
        // `resources/` di direktori instalasi) dicek sebelum arsip bawaan.
        candidates.push(resource_dir.join("resources"));
        candidates.push(resource_dir);
    }
    candidates
}

fn setup_app(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let handle = app.handle().clone();
    let logs = Arc::new(LogBuffer::new(MAX_LOG_ENTRIES));
    let observer: Arc<dyn StatusObserver> = Arc::new(TauriObserver {
        app: handle.clone(),
        logs: logs.clone(),
    });
    let network: Arc<dyn NetworkConfigurator> = Arc::new(WindowsNrpt::new());
    let credentials: Arc<dyn CredentialStore> = Arc::new(KeyringCredentialStore::new());
    let mut extraction_error: Option<String> = None;
    let resources_dir = match resolve_resources_dir(&resource_candidates(&handle)) {
        Some(dir) => Some(dir),
        // Tidak ada resource eksternal: ekstrak arsip bawaan executable ke cache.
        None => match ensure_embedded_resources() {
            Ok(dir) => Some(dir),
            Err(error) => {
                extraction_error = Some(format!("Gagal mengekstrak resource bawaan: {error}"));
                None
            }
        },
    };
    let elevation = is_elevated();

    let state = AppState::new(AppStateConfig {
        paths: AppPaths::discover(),
        resources_dir,
        credentials,
        network,
        observer,
        logs,
        elevation,
        credential_backend: "Windows Credential Manager".into(),
        autostart: Arc::new(WindowsAutostart::new()),
    });
    if let Some(error) = extraction_error {
        state.app_log("app", error);
    }

    let cleanup_gate = Arc::new(CleanupGate::new());
    app.manage(TauriApp::new(state.clone(), cleanup_gate.clone()));

    register_notification_actions(&handle);
    build_tray(&handle)?;
    refresh_tray(&handle, None);

    // `--minimized` atau preferensi start minimized: tetap di tray tanpa
    // menampilkan jendela utama; tray, event status, dan pembersihan startup
    // tetap berjalan.
    let start_minimized =
        should_start_minimized(has_minimized_flag(std::env::args_os()), &state.settings());
    if start_minimized {
        if let Some(window) = handle.get_webview_window("main") {
            let _ = window.hide();
        }
    } else {
        show_main_window(&handle);
    }

    // Bersihkan berkas runtime dan aturan NRPT sisa sesi sebelumnya di latar
    // belakang; perintah `connect` menunggu gerbang ini selesai.
    let cleanup_state = state.clone();
    let auto_connect_state = state.clone();
    let auto_connect_gate = cleanup_gate.clone();
    let signal = CleanupSignal(cleanup_gate);
    std::thread::spawn(move || {
        let _signal = signal;
        app::cleanup_runtime_files(cleanup_state.paths());
        cleanup_state.startup_cleanup_nrpt();
    });

    // Auto-connect ke profil terakhir setelah pembersihan startup selesai.
    tauri::async_runtime::spawn(async move {
        auto_connect_gate.wait().await;
        if auto_connect_state.is_shutting_down() {
            return;
        }
        let _ = auto_connect_state.auto_connect_on_startup();
    });

    spawn_network_monitor(state.clone());

    Ok(())
}

fn local_route_fingerprint(target: &str) -> Option<String> {
    let ip: Ipv4Addr = target.parse().ok()?;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect(SocketAddrV4::new(ip, 443)).ok()?;
    let local = socket.local_addr().ok()?;
    let local_ip = match local.ip() {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(_) => return None,
    };
    if local_ip.is_unspecified() {
        None
    } else {
        Some(local_ip.to_string())
    }
}

/// Pantau sleep/resume (lompatan jam dinding) dan perubahan jaringan lokal
/// saat sesi/reconnect aktif. Hanya memicu aksi bila auto-reconnect aktif.
fn spawn_network_monitor(state: Arc<AppState>) {
    tauri::async_runtime::spawn(async move {
        let mut last_wall = SystemTime::now();
        let mut fingerprint: Option<Option<String>> = None;
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if state.is_shutting_down() {
                return;
            }
            let now = SystemTime::now();
            let sleep_gap = now
                .duration_since(last_wall)
                .map(|elapsed| elapsed > Duration::from_secs(10))
                .unwrap_or(false);
            last_wall = now;
            if sleep_gap && state.settings().auto_reconnect {
                state.handle_system_resume();
            }
            let status = state.status();
            let interesting =
                status.phase != ConnectionPhase::Disconnected || status.reconnect.is_some();
            if !interesting {
                fingerprint = None;
                continue;
            }
            let target = state
                .active_or_last_gateway_ip()
                .unwrap_or_else(|| "1.1.1.1".into());
            let current = local_route_fingerprint(&target);
            if let Some(previous) = &fingerprint {
                if let Some(current_ip) = &current {
                    if previous.as_deref() != Some(current_ip.as_str()) {
                        state.handle_network_change();
                    }
                }
            }
            fingerprint = Some(current);
        }
    });
}

fn current_tray_model(app: &AppHandle) -> TrayMenuModel {
    if let Some(managed) = app.try_state::<TauriApp>() {
        let status = managed.inner.status();
        let settings = managed.inner.settings();
        let last_profile_name = managed.inner.last_profile_name();
        tray_menu_model(&status, &settings, last_profile_name.as_deref())
    } else {
        tray_menu_model(&VpnStatus::default(), &AppSettings::default(), None)
    }
}

fn build_tray_menu(app: &AppHandle, model: &TrayMenuModel) -> tauri::Result<Menu<tauri::Wry>> {
    let status_item = MenuItem::with_id(
        app,
        TRAY_MENU_STATUS,
        &model.status_line,
        false,
        None::<&str>,
    )?;
    let action_item = MenuItem::with_id(
        app,
        TRAY_MENU_ACTION,
        &model.action_text,
        model.action_enabled,
        None::<&str>,
    )?;
    let separator = PredefinedMenuItem::separator(app)?;
    let show_item = MenuItem::with_id(app, TRAY_MENU_SHOW, &model.show_text, true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, TRAY_MENU_QUIT, &model.quit_text, true, None::<&str>)?;
    Menu::with_items(
        app,
        &[&status_item, &action_item, &separator, &show_item, &quit_item],
    )
}

fn refresh_tray(app: &AppHandle, status_override: Option<&VpnStatus>) {
    let Some(managed) = app.try_state::<TauriApp>() else {
        return;
    };
    let status = status_override
        .cloned()
        .unwrap_or_else(|| managed.inner.status());
    let settings = managed.inner.settings();
    let last_profile_name = managed.inner.last_profile_name();
    let model = tray_menu_model(&status, &settings, last_profile_name.as_deref());
    let signature = tray_signature(&model);
    {
        let mut saved = lock_mutex(&managed.tray_signature);
        if saved.as_deref() == Some(signature.as_str()) {
            return;
        }
        *saved = Some(signature);
    }
    let Ok(menu) = build_tray_menu(app, &model) else {
        return;
    };
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_menu(Some(menu));
        let _ = tray.set_tooltip(Some(model.tooltip));
    }
}

fn build_tray(handle: &AppHandle) -> tauri::Result<()> {
    let model = current_tray_model(handle);
    let menu = build_tray_menu(handle, &model)?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip(model.tooltip)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            TRAY_MENU_SHOW => show_main_window(app),
            TRAY_MENU_ACTION => handle_tray_action(app),
            TRAY_MENU_QUIT => request_quit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = handle.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(handle)?;
    Ok(())
}

/// Aksi cepat tray. Saat sibuk item aksi dinonaktifkan; pemeriksaan ulang di
/// sini mencegah dua sesi dimulai bila menu basi.
fn handle_tray_action(app: &AppHandle) {
    let Some(managed) = app.try_state::<TauriApp>() else {
        return;
    };
    let model = current_tray_model(app);
    if !model.action_enabled {
        return;
    }
    match model.action {
        TrayAction::None => {}
        TrayAction::Disconnect | TrayAction::CancelReconnect => {
            if let Err(error) = managed.inner.disconnect() {
                managed
                    .inner
                    .app_log("app", format!("Gagal memutuskan VPN dari tray: {error}"));
            }
        }
        TrayAction::ConnectLast => {
            let state = managed.inner.clone();
            let gate = managed.cleanup_gate.clone();
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                gate.wait().await;
                if state.is_shutting_down() {
                    return;
                }
                let Some(profile_id) = state.settings().last_profile_id else {
                    return;
                };
                if let Err(error) = state.connect(&profile_id, None, false) {
                    state
                        .app_log("app", format!("Gagal menghubungkan dari tray: {error}"));
                    state.engine().add_warning(error);
                    show_main_window(&handle);
                }
            });
        }
    }
}

/// Teruskan status ke pelacak notifikasi dan tampilkan toast native untuk
/// kejadian baru (connect/disconnect/gagal/prompt OTP/reconnect).
fn notify_for_status(app: &AppHandle, status: &VpnStatus) {
    let Some(managed) = app.try_state::<TauriApp>() else {
        return;
    };
    let settings = managed.inner.settings();
    let notifications = {
        let mut tracker = lock_mutex(&managed.notifications);
        tracker.on_status(status, &settings)
    };
    for notification in &notifications {
        deliver_notification(app, &managed.inner, notification);
    }
}

/// Tampilkan notifikasi pembaruan tersedia sekali per versi.
fn notify_update_available(app: &AppHandle, version: &str) {
    let Some(managed) = app.try_state::<TauriApp>() else {
        return;
    };
    let settings = managed.inner.settings();
    let notification = {
        let mut tracker = lock_mutex(&managed.notifications);
        tracker.on_update_available(version, &settings)
    };
    if let Some(notification) = notification {
        deliver_notification(app, &managed.inner, &notification);
    }
}

fn deliver_notification(app: &AppHandle, state: &AppState, notification: &AppNotification) {
    if !state.settings().notifications_enabled {
        return;
    }
    let result = app
        .notification()
        .builder()
        .title(&notification.title)
        .body(&notification.body)
        .extra(NOTIFICATION_EXTRA_ACTION, notification.action.event_kind())
        .show();
    if let Err(error) = result {
        state.app_log(
            "app",
            format!("Peringatan: gagal menampilkan notifikasi desktop: {error}"),
        );
    }
}

/// Klik toast native membuka jendela utama lalu mengirim aksi ke UI agar
/// modal yang relevan (prompt OTP/verifikasi atau pembaruan) dibuka.
fn register_notification_actions(handle: &AppHandle) {
    let action_handle = handle.clone();
    let _ = handle.notification().on_action(move |performed| {
        if performed.action_id() != "tap" {
            return;
        }
        let action = performed
            .notification()
            .and_then(|notification| notification.extra().get(NOTIFICATION_EXTRA_ACTION))
            .and_then(|value| value.as_str())
            .and_then(NotificationAction::from_event_kind)
            .unwrap_or(NotificationAction::OpenDashboard);
        show_main_window(&action_handle);
        let _ = action_handle.emit(
            "notification-action",
            serde_json::json!({ "action": action.event_kind() }),
        );
    });
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Putuskan sesi (maks. 6 detik) lalu keluar dari aplikasi.
fn request_quit(app: &AppHandle) {
    let Some(managed) = app.try_state::<TauriApp>() else {
        app.exit(0);
        return;
    };
    if managed.exiting.swap(true, Ordering::SeqCst) {
        return;
    }
    let state = managed.inner.clone();
    state.begin_shutdown();
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = state.engine().disconnect_and_wait(Duration::from_secs(6)).await;
        app::cleanup_runtime_files(state.paths());
        handle.exit(0);
    });
}

// ---------------------------------------------------------------------------
// Perintah Tauri (kontrak: ARSITEKTUR.md §7)
// ---------------------------------------------------------------------------

#[tauri::command]
fn bootstrap(app: State<'_, TauriApp>) -> Bootstrap {
    app.inner.bootstrap()
}

#[tauri::command]
fn list_profiles(app: State<'_, TauriApp>) -> Vec<ProfileListItem> {
    app.inner.list_profiles()
}

#[tauri::command(rename_all = "snake_case")]
fn save_profile(
    handle: AppHandle,
    app: State<'_, TauriApp>,
    profile: VpnProfile,
    password: Option<String>,
    save_password: bool,
    totp_secret: Option<String>,
) -> Result<ProfileListItem, String> {
    let saved = app
        .inner
        .save_profile_with_totp(profile, password, save_password, totp_secret)?;
    refresh_tray(&handle, None);
    Ok(saved)
}

#[tauri::command(rename_all = "snake_case")]
fn remove_profile_totp(
    handle: AppHandle,
    app: State<'_, TauriApp>,
    profile_id: String,
) -> Result<ProfileListItem, String> {
    let saved = app.inner.remove_profile_totp(&profile_id)?;
    refresh_tray(&handle, None);
    Ok(saved)
}

#[tauri::command(rename_all = "snake_case")]
fn generate_totp_code(
    app: State<'_, TauriApp>,
    profile_id: String,
) -> Result<TotpCode, String> {
    app.inner.current_totp_code(&profile_id)
}

#[tauri::command(rename_all = "snake_case")]
fn delete_profile(
    handle: AppHandle,
    app: State<'_, TauriApp>,
    id: String,
) -> Result<(), String> {
    app.inner.delete_profile(&id)?;
    refresh_tray(&handle, None);
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
fn duplicate_profile(
    handle: AppHandle,
    app: State<'_, TauriApp>,
    id: String,
) -> Result<ProfileListItem, String> {
    let saved = app.inner.duplicate_profile(&id)?;
    refresh_tray(&handle, None);
    Ok(saved)
}

#[tauri::command]
fn get_allowlist(app: State<'_, TauriApp>) -> AllowlistPreview {
    app.inner.allowlist()
}

#[tauri::command(rename_all = "snake_case")]
fn set_allowlist(app: State<'_, TauriApp>, text: String) -> Result<AllowlistPreview, String> {
    app.inner.set_allowlist(&text)
}

#[tauri::command]
fn preview_allowlist(text: String) -> AllowlistPreview {
    parse_allowlist_text(&text)
}

#[tauri::command(rename_all = "snake_case")]
fn preview_import(
    app: State<'_, TauriApp>,
    content: String,
    hint: Option<String>,
    export_password: Option<String>,
    connection: Option<usize>,
) -> Result<ImportPreview, String> {
    app.inner.preview_import(
        &content,
        hint.as_deref(),
        export_password.as_deref(),
        connection,
    )
}

#[tauri::command(rename_all = "snake_case")]
fn import_profile(
    app: State<'_, TauriApp>,
    content: String,
    hint: Option<String>,
    export_password: Option<String>,
    connection: Option<usize>,
    save_password: bool,
) -> Result<ImportCommitResult, String> {
    app.inner.import_profile(
        &content,
        hint.as_deref(),
        export_password.as_deref(),
        connection,
        save_password,
    )
}

#[tauri::command(rename_all = "snake_case")]
fn import_all(
    app: State<'_, TauriApp>,
    content: String,
    hint: Option<String>,
    export_password: Option<String>,
    save_password: bool,
) -> Result<ImportAllResult, String> {
    app.inner.import_all(
        &content,
        hint.as_deref(),
        export_password.as_deref(),
        save_password,
    )
}

#[tauri::command]
fn export_backup(app: State<'_, TauriApp>) -> Result<BackupExport, String> {
    app.inner.export_backup()
}

#[tauri::command(rename_all = "snake_case")]
fn preview_backup(
    app: State<'_, TauriApp>,
    content: String,
    mode: BackupImportMode,
) -> Result<BackupPreview, String> {
    app.inner.preview_backup(&content, mode)
}

#[tauri::command(rename_all = "snake_case")]
fn import_backup(
    handle: AppHandle,
    app: State<'_, TauriApp>,
    content: String,
    mode: BackupImportMode,
) -> Result<BackupImportResult, String> {
    let result = app.inner.import_backup(&content, mode)?;
    refresh_tray(&handle, None);
    Ok(result)
}

#[tauri::command(rename_all = "snake_case")]
async fn connect(
    app: State<'_, TauriApp>,
    profile_id: String,
    password: Option<String>,
    remember_password: bool,
) -> Result<(), String> {
    // Pastikan pembersihan NRPT sisa saat startup selesai lebih dulu.
    app.cleanup_gate.wait().await;
    let state = app.inner.clone();
    state.connect(&profile_id, password, remember_password)
}

#[tauri::command]
fn disconnect(app: State<'_, TauriApp>) -> Result<(), String> {
    app.inner.disconnect()
}

#[tauri::command]
fn submit_otp(app: State<'_, TauriApp>, code: String) -> Result<(), String> {
    app.inner.submit_otp(&code)
}

#[tauri::command]
fn get_status(app: State<'_, TauriApp>) -> VpnStatus {
    app.inner.status()
}

#[tauri::command]
fn get_logs(app: State<'_, TauriApp>) -> Vec<LogEntry> {
    app.inner.get_logs()
}

#[tauri::command]
fn clear_logs(app: State<'_, TauriApp>) {
    app.inner.clear_logs();
}

/// Ekspor log yang sudah difilter/diredaksi ke lokasi pilihan pengguna.
/// `Ok(None)` berarti dialog simpan dibatalkan.
#[tauri::command(rename_all = "snake_case")]
async fn export_logs(
    app: State<'_, TauriApp>,
    stream: Option<String>,
    query: Option<String>,
) -> Result<Option<LogExport>, String> {
    let state = app.inner.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut export = state.export_logs(stream.as_deref(), query.as_deref());
        let Some(path) = file_dialog::save_text_with_dialog(
            &export.filename,
            &export.content,
            "Simpan log SplitForti",
        )?
        else {
            return Ok::<_, String>(None);
        };
        export.saved_path = Some(path.display().to_string());
        Ok(Some(export))
    })
    .await
    .map_err(|e| format!("Gagal mengekspor log: {e}"))?
}

/// Ringkasan paket diagnostics untuk ditampilkan sebelum pengguna menyimpan.
#[tauri::command]
async fn preview_diagnostics(
    app: State<'_, TauriApp>,
) -> Result<DiagnosticsSummary, String> {
    let state = app.inner.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let system = diagnostics::collect_system_network_snapshot();
        Ok::<_, String>(state.build_diagnostics_bundle(&system).summary)
    })
    .await
    .map_err(|e| format!("Gagal menyiapkan ringkasan diagnostics: {e}"))?
}

/// Rakit paket diagnostics teredaksi dan simpan ke lokasi pilihan pengguna.
/// `Ok(None)` berarti dialog simpan dibatalkan.
#[tauri::command]
async fn export_diagnostics(
    app: State<'_, TauriApp>,
) -> Result<Option<DiagnosticsBundle>, String> {
    let state = app.inner.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let system = diagnostics::collect_system_network_snapshot();
        let mut bundle = state.build_diagnostics_bundle(&system);
        let Some(path) = file_dialog::save_text_with_dialog(
            &bundle.filename,
            &bundle.content,
            "Simpan diagnostics SplitForti",
        )?
        else {
            return Ok::<_, String>(None);
        };
        bundle.saved_path = Some(path.display().to_string());
        Ok(Some(bundle))
    })
    .await
    .map_err(|e| format!("Gagal mengekspor diagnostics: {e}"))?
}

#[tauri::command(rename_all = "snake_case")]
async fn run_network_diagnostics(
    app: State<'_, TauriApp>,
    target: Option<String>,
) -> Result<NetworkDiagnosticsReport, String> {
    let state = app.inner.clone();
    tauri::async_runtime::spawn_blocking(move || {
        Ok::<_, String>(state.run_network_diagnostics(target.as_deref()))
    })
    .await
    .map_err(|e| format!("Gagal menjalankan diagnostik jaringan: {e}"))?
}

#[tauri::command(rename_all = "snake_case")]
async fn test_allowlist_target(
    app: State<'_, TauriApp>,
    target: String,
) -> Result<AllowlistTestResult, String> {
    let state = app.inner.clone();
    tauri::async_runtime::spawn_blocking(move || {
        Ok::<_, String>(state.test_allowlist_target(&target))
    })
    .await
    .map_err(|e| format!("Gagal menguji target allowlist: {e}"))?
}

#[tauri::command]
fn get_app_info(app: State<'_, TauriApp>) -> AppInfo {
    app.inner.app_info()
}

#[tauri::command]
fn get_settings(app: State<'_, TauriApp>) -> AppSettings {
    app.inner.settings()
}

#[tauri::command]
fn set_settings(
    handle: AppHandle,
    app: State<'_, TauriApp>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    let saved = app.inner.apply_ui_settings(settings)?;
    refresh_tray(&handle, None);
    Ok(saved)
}

/// Jalankan ulang aplikasi sebagai Administrator (memicu UAC). Proses saat ini
/// akan keluar setelah proses baru berhasil dibuat; proses baru menunggu PID
/// lama berhenti sebelum inisialisasi Tauri/single-instance.
#[tauri::command]
async fn relaunch_as_admin(app: AppHandle) -> Result<(), String> {
    if is_elevated() {
        return Ok(());
    }
    tauri::async_runtime::spawn_blocking(elevation::relaunch_elevated)
        .await
        .map_err(|e| format!("Gagal menjalankan ulang sebagai Administrator: {e}"))??;
    if let Some(managed) = app.try_state::<TauriApp>() {
        managed.exiting.store(true, Ordering::SeqCst);
    }
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(180)).await;
        handle.exit(0);
    });
    Ok(())
}

/// Periksa pembaruan aplikasi lewat manifest `latest.json` bertanda tangan.
#[tauri::command]
async fn check_update(app: AppHandle) -> Result<UpdateInfo, String> {
    let result = update::check_for_update(&app).await;
    if let Ok(info) = &result {
        if info.has_update {
            if let Some(version) = info.latest_version.as_deref() {
                notify_update_available(&app, version);
            }
        }
    }
    result
}

/// Unduh, verifikasi, dan pasang pembaruan.
///
/// Mode installer menjalankan installer NSIS lalu proses berhenti (plugin
/// memulai ulang aplikasi). Mode portabel menyiapkan pembantu pengganti
/// executable; UI memanggil `exit_app` agar berkas dapat diganti.
#[tauri::command]
async fn install_update(
    app: AppHandle,
    state: State<'_, TauriApp>,
) -> Result<update::InstallOutcome, String> {
    let inner = state.inner.clone();
    update::install_update(&app, &inner).await
}

/// Keluar dari aplikasi dengan pembersihan sesi singkat (dipakai dialog awal).
#[tauri::command]
fn exit_app(app: AppHandle) {
    request_quit(&app);
}

/// Jalankan aplikasi Tauri SplitForti.
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            setup_app(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() != "main" {
                    return;
                }
                if let Some(managed) = window.app_handle().try_state::<TauriApp>() {
                    if !managed.exiting.load(Ordering::SeqCst) {
                        api.prevent_close();
                        if managed.inner.settings().close_to_tray {
                            let _ = window.hide();
                        } else {
                            // Pengguna memilih tombol tutup untuk keluar aplikasi.
                            let _ = window.hide();
                            request_quit(window.app_handle());
                        }
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap,
            list_profiles,
            save_profile,
            remove_profile_totp,
            generate_totp_code,
            delete_profile,
            duplicate_profile,
            get_allowlist,
            set_allowlist,
            preview_allowlist,
            preview_import,
            import_profile,
            import_all,
            export_backup,
            preview_backup,
            import_backup,
            connect,
            disconnect,
            submit_otp,
            get_status,
            get_logs,
            clear_logs,
            export_logs,
            preview_diagnostics,
            export_diagnostics,
            run_network_diagnostics,
            test_allowlist_target,
            get_app_info,
            get_settings,
            set_settings,
            relaunch_as_admin,
            check_update,
            install_update,
            exit_app,
        ])
        .run(tauri::generate_context!())
        .expect("gagal menjalankan aplikasi SplitForti");
}

#[cfg(test)]
mod tests {
    use super::{
        tray_menu_model, tray_status_line, CleanupGate, TrayAction, TrayMenuModel,
    };
    use crate::models::{
        AppSettings, ConnectionPhase, ReconnectPhase, ReconnectStatus, VpnStatus,
    };
    use crate::notifications::UiLanguage;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn cleanup_gate_wakes_waiters_and_allows_repeated_connects() {
        let gate = Arc::new(CleanupGate::new());

        // Sebelum pembersihan startup selesai, wait harus menunggu.
        assert!(
            tokio::time::timeout(Duration::from_millis(30), gate.wait())
                .await
                .is_err()
        );

        let waiter_a = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.wait().await })
        };
        let waiter_b = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.wait().await })
        };
        tokio::task::yield_now().await;
        gate.signal();

        tokio::time::timeout(Duration::from_secs(1), async {
            waiter_a.await.unwrap();
            waiter_b.await.unwrap();
        })
        .await
        .expect("semua waiter harus bangun setelah signal");

        // Regresi: koneksi kedua setelah disconnect tidak boleh menggantung.
        for _ in 0..3 {
            tokio::time::timeout(Duration::from_millis(200), gate.wait())
                .await
                .expect("wait berikutnya harus langsung lolos");
        }
    }

    #[test]
    fn tray_tooltip_shows_reconnect_status_in_all_phases() {
        let mut status = VpnStatus {
            phase: ConnectionPhase::Disconnected,
            ..VpnStatus::default()
        };

        status.reconnect = Some(ReconnectStatus {
            phase: ReconnectPhase::Waiting,
            attempt: 1,
            max_attempts: 5,
            delay_seconds: Some(3),
            message: Some("putus".into()),
        });
        let text = tray_status_line(&status, UiLanguage::Id);
        assert!(text.contains("Menunggu reconnect"), "{text}");
        assert!(text.contains("1/5"), "{text}");
        assert!(text.contains("3 dtk"), "{text}");
        let en = tray_status_line(&status, UiLanguage::En);
        assert!(en.contains("Reconnect in 3s"), "{en}");

        status.reconnect = Some(ReconnectStatus {
            phase: ReconnectPhase::Trying,
            attempt: 2,
            max_attempts: 5,
            delay_seconds: None,
            message: None,
        });
        let text = tray_status_line(&status, UiLanguage::Id);
        assert!(text.contains("Mencoba reconnect"), "{text}");
        assert!(text.contains("2/5"), "{text}");

        status.reconnect = Some(ReconnectStatus {
            phase: ReconnectPhase::Failed,
            attempt: 5,
            max_attempts: 5,
            delay_seconds: None,
            message: Some("gagal".into()),
        });
        let text = tray_status_line(&status, UiLanguage::Id);
        assert!(text.contains("Reconnect gagal"), "{text}");
        assert!(text.contains("5 percobaan"), "{text}");

        status.reconnect = None;
        status.phase = ConnectionPhase::Connected;
        status.active_profile_name = Some("Kantor".into());
        assert_eq!(tray_status_line(&status, UiLanguage::Id), "Terhubung: Kantor");
        assert_eq!(
            tray_status_line(&status, UiLanguage::En),
            "Connected: Kantor"
        );
    }

    fn settings(language: &str) -> AppSettings {
        AppSettings {
            language: Some(language.to_string()),
            ..AppSettings::default()
        }
    }

    #[test]
    fn tray_menu_offers_connect_and_disconnect_for_last_profile() {
        let mut status = VpnStatus {
            phase: ConnectionPhase::Disconnected,
            ..VpnStatus::default()
        };
        let id = settings("id");
        let model = tray_menu_model(&status, &id, Some("Kantor"));
        assert_eq!(model.status_line, "Terputus");
        assert_eq!(model.action, TrayAction::ConnectLast);
        assert!(model.action_enabled);
        assert_eq!(model.action_text, "Hubungkan Kantor");
        assert_eq!(model.show_text, "Tampilkan SplitForti");
        assert_eq!(model.quit_text, "Keluar");

        // Tanpa profil terakhir, aksi connect dinonaktifkan.
        let model = tray_menu_model(&status, &id, None);
        assert_eq!(model.action, TrayAction::None);
        assert!(!model.action_enabled);
        assert_eq!(model.action_text, "Hubungkan profil terakhir");

        // Bahasa Inggris.
        let en = settings("en");
        let model = tray_menu_model(&status, &en, Some("Office"));
        assert_eq!(model.status_line, "Disconnected");
        assert_eq!(model.action_text, "Connect Office");
        assert_eq!(model.show_text, "Show SplitForti");
        assert_eq!(model.quit_text, "Exit");

        status.phase = ConnectionPhase::Connected;
        status.active_profile_name = Some("Kantor".into());
        let model: TrayMenuModel = tray_menu_model(&status, &id, Some("Kantor"));
        assert_eq!(model.action, TrayAction::Disconnect);
        assert!(model.action_enabled);
        assert_eq!(model.action_text, "Putuskan VPN");
        assert_eq!(model.status_line, "Terhubung: Kantor");
    }

    #[test]
    fn tray_menu_locks_actions_while_busy_and_cancels_reconnect_when_waiting() {
        let id = settings("id");
        for phase in [ConnectionPhase::Connecting, ConnectionPhase::Disconnecting] {
            let status = VpnStatus {
                phase,
                ..VpnStatus::default()
            };
            let model = tray_menu_model(&status, &id, Some("Kantor"));
            assert_eq!(model.action, TrayAction::None);
            assert!(!model.action_enabled, "aksi harus terkunci saat sibuk");
        }

        let mut status = VpnStatus {
            phase: ConnectionPhase::Disconnected,
            reconnect: Some(ReconnectStatus {
                phase: ReconnectPhase::Trying,
                attempt: 2,
                max_attempts: 5,
                delay_seconds: None,
                message: None,
            }),
            ..VpnStatus::default()
        };
        let model = tray_menu_model(&status, &id, Some("Kantor"));
        assert_eq!(model.action, TrayAction::None);
        assert!(!model.action_enabled);

        status.reconnect = Some(ReconnectStatus {
            phase: ReconnectPhase::Waiting,
            attempt: 1,
            max_attempts: 5,
            delay_seconds: Some(3),
            message: None,
        });
        let model = tray_menu_model(&status, &id, Some("Kantor"));
        assert_eq!(model.action, TrayAction::CancelReconnect);
        assert!(model.action_enabled);
        assert_eq!(model.action_text, "Batalkan Reconnect");

        status.reconnect = Some(ReconnectStatus {
            phase: ReconnectPhase::Failed,
            attempt: 5,
            max_attempts: 5,
            delay_seconds: None,
            message: None,
        });
        let model = tray_menu_model(&status, &id, Some("Kantor"));
        assert_eq!(model.action, TrayAction::ConnectLast);
        assert!(model.action_enabled);
        assert_eq!(model.action_text, "Hubungkan Kantor");
        assert!(model.status_line.contains("Reconnect gagal"));
    }
}
