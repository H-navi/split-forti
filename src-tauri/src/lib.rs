//! SplitForti library — backend inti aplikasi split-tunnel OpenConnect.
//!
//! Modul `app` berisi state dan logika perintah yang tidak bergantung pada
//! Tauri, sedangkan modul ini merangkai aplikasi Tauri: observer event, tray,
//! single-instance, pembersihan NRPT saat startup, dan seluruh perintah IPC.

pub mod allowlist;
pub mod app;
pub mod credentials;
pub mod elevation;
pub mod engine;
pub mod importers;
pub mod log_parser;
pub mod models;
pub mod network;
pub mod paths;
pub mod reconnect;
pub mod runtime_info;
pub mod settings;
pub mod store;
pub mod update;

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

use crate::allowlist::parse_allowlist_text;
use crate::app::{AppState, AppStateConfig, LogBuffer, MAX_LOG_ENTRIES};
use crate::credentials::{CredentialStore, KeyringCredentialStore};
use crate::engine::StatusObserver;
use crate::models::{
    AllowlistPreview, AppInfo, AppSettings, Bootstrap, ConnectionPhase, ImportAllResult,
    ImportCommitResult, ImportPreview, LogEntry, ProfileListItem, ReconnectPhase, UpdateInfo,
    VpnProfile, VpnStatus,
};
use crate::network::{is_elevated, NetworkConfigurator, WindowsNrpt};
use crate::paths::{ensure_embedded_resources, resolve_resources_dir, AppPaths};
use crate::settings::{has_minimized_flag, should_start_minimized, WindowsAutostart};

const TRAY_ID: &str = "splitforti-tray";
const TRAY_MENU_SHOW: &str = "tray-show";
const TRAY_MENU_DISCONNECT: &str = "tray-disconnect";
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
        if let Some(tray) = self.app.tray_by_id(TRAY_ID) {
            let _ = tray.set_tooltip(Some(tray_status_text(status)));
        }
    }

    fn on_log(&self, entry: &LogEntry) {
        self.logs.push(entry.clone());
        let _ = self.app.emit("vpn-log", entry);
    }
}

/// Ringkasan status koneksi/reconnect untuk tooltip tray.
fn tray_status_text(status: &VpnStatus) -> String {
    if let Some(reconnect) = &status.reconnect {
        match reconnect.phase {
            ReconnectPhase::Waiting => {
                return format!(
                    "SplitForti - Menunggu reconnect (percobaan {}/{}, {} dtk)",
                    reconnect.attempt,
                    reconnect.max_attempts,
                    reconnect.delay_seconds.unwrap_or(0)
                );
            }
            ReconnectPhase::Trying => {
                return format!(
                    "SplitForti - Mencoba reconnect (percobaan {}/{})",
                    reconnect.attempt, reconnect.max_attempts
                );
            }
            ReconnectPhase::Failed => {
                return format!(
                    "SplitForti - Reconnect gagal setelah {} percobaan",
                    reconnect.attempt
                );
            }
        }
    }
    match status.phase {
        ConnectionPhase::Connected => match status.active_profile_name.as_deref() {
            Some(name) if !name.is_empty() => format!("SplitForti - Terhubung: {name}"),
            _ => "SplitForti - Terhubung".into(),
        },
        ConnectionPhase::Connecting => "SplitForti - Menghubungkan...".into(),
        ConnectionPhase::Disconnecting => "SplitForti - Memutuskan...".into(),
        ConnectionPhase::Disconnected => "SplitForti - Terputus".into(),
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
}

impl TauriApp {
    fn new(inner: Arc<AppState>, cleanup_gate: Arc<CleanupGate>) -> Self {
        Self {
            inner,
            cleanup_gate,
            exiting: AtomicBool::new(false),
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

    build_tray(&handle)?;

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

fn build_tray(handle: &AppHandle) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(
        handle,
        TRAY_MENU_SHOW,
        "Tampilkan SplitForti",
        true,
        None::<&str>,
    )?;
    let disconnect_item = MenuItem::with_id(
        handle,
        TRAY_MENU_DISCONNECT,
        "Putuskan VPN",
        true,
        None::<&str>,
    )?;
    let separator = PredefinedMenuItem::separator(handle)?;
    let quit_item = MenuItem::with_id(handle, TRAY_MENU_QUIT, "Keluar", true, None::<&str>)?;
    let menu = Menu::with_items(
        handle,
        &[&show_item, &disconnect_item, &separator, &quit_item],
    )?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("SplitForti - Split-tunnel VPN")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            TRAY_MENU_SHOW => show_main_window(app),
            TRAY_MENU_DISCONNECT => {
                if let Some(managed) = app.try_state::<TauriApp>() {
                    if let Err(e) = managed.inner.disconnect() {
                        managed.inner.app_log("app", format!("Gagal memutuskan VPN: {e}"));
                    }
                }
            }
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
    app: State<'_, TauriApp>,
    profile: VpnProfile,
    password: Option<String>,
    save_password: bool,
) -> Result<ProfileListItem, String> {
    app.inner.save_profile(profile, password, save_password)
}

#[tauri::command(rename_all = "snake_case")]
fn delete_profile(app: State<'_, TauriApp>, id: String) -> Result<(), String> {
    app.inner.delete_profile(&id)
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

#[tauri::command]
fn get_app_info(app: State<'_, TauriApp>) -> AppInfo {
    app.inner.app_info()
}

#[tauri::command]
fn get_settings(app: State<'_, TauriApp>) -> AppSettings {
    app.inner.settings()
}

#[tauri::command]
fn set_settings(app: State<'_, TauriApp>, settings: AppSettings) -> Result<AppSettings, String> {
    app.inner.apply_ui_settings(settings)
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
    update::check_for_update(&app).await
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
            delete_profile,
            get_allowlist,
            set_allowlist,
            preview_allowlist,
            preview_import,
            import_profile,
            import_all,
            connect,
            disconnect,
            submit_otp,
            get_status,
            get_logs,
            clear_logs,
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
    use super::{tray_status_text, CleanupGate};
    use crate::models::{ConnectionPhase, ReconnectPhase, ReconnectStatus, VpnStatus};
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
        let text = tray_status_text(&status);
        assert!(text.contains("Menunggu reconnect"), "{text}");
        assert!(text.contains("1/5"), "{text}");
        assert!(text.contains("3 dtk"), "{text}");

        status.reconnect = Some(ReconnectStatus {
            phase: ReconnectPhase::Trying,
            attempt: 2,
            max_attempts: 5,
            delay_seconds: None,
            message: None,
        });
        let text = tray_status_text(&status);
        assert!(text.contains("Mencoba reconnect"), "{text}");
        assert!(text.contains("2/5"), "{text}");

        status.reconnect = Some(ReconnectStatus {
            phase: ReconnectPhase::Failed,
            attempt: 5,
            max_attempts: 5,
            delay_seconds: None,
            message: Some("gagal".into()),
        });
        let text = tray_status_text(&status);
        assert!(text.contains("Reconnect gagal"), "{text}");
        assert!(text.contains("5 percobaan"), "{text}");

        status.reconnect = None;
        status.phase = ConnectionPhase::Connected;
        status.active_profile_name = Some("Kantor".into());
        assert_eq!(tray_status_text(&status), "SplitForti - Terhubung: Kantor");
    }
}
