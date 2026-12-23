//! Pemeriksaan dan pemasangan pembaruan SplitForti.
//!
//! Pembaruan memakai plugin resmi `tauri-plugin-updater` dengan manifest
//! `latest.json` bertanda tangan (minisign) di setiap rilis GitHub:
//!
//! - **Mode installer (NSIS)**: paket yang diunduh adalah installer
//!   `SplitForti_<versi>_x64-setup.exe`. Plugin memverifikasi tanda tangan,
//!   menjalankan installer mode pasif, lalu menutup aplikasi dan NSIS
//!   menjalankan ulang aplikasi versi baru.
//! - **Mode portabel (satu berkas)**: manifest menyediakan entri target khusus
//!   `windows-x86_64-portable` berisi executable portabel bertanda tangan.
//!   Setelah diverifikasi, executable baru ditulis di samping executable lama
//!   (folder yang sama, sehingga tetap terlindungi bila aplikasi berjalan
//!   elevated), lalu skrip PowerShell pembantu menunggu proses lama berhenti,
//!   mengganti executable, dan menjalankan ulang aplikasi.
//!
//! Bila aplikasi dipasang lewat installer, `uninstall.exe` tersedia di folder
//! instalasi. Itu menjadi penanda mode installer; executable yang berdiri
//! sendiri dianggap mode portabel.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tauri_plugin_updater::{Error as UpdaterError, Updater, UpdaterExt};

use crate::app::AppState;
use crate::models::{ConnectionPhase, UpdateInfo, UpdateProgress};
use crate::paths::apply_no_window;

/// Target khusus pada `latest.json` untuk executable portabel.
pub const PORTABLE_TARGET: &str = "windows-x86_64-portable";

const UPDATE_CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const UPDATE_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const UNINSTALLER_NAME: &str = "uninstall.exe";

/// Cara SplitForti saat ini dipasang/dijalankan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateMode {
    /// Dipasang lewat installer NSIS (ada `uninstall.exe` di folder aplikasi).
    Installer,
    /// Dijalankan dari satu executable portabel tanpa installer.
    Portable,
}

impl UpdateMode {
    pub fn as_str(self) -> &'static str {
        match self {
            UpdateMode::Installer => "installer",
            UpdateMode::Portable => "portable",
        }
    }

    /// Target kustom untuk `latest.json`; `None` memakai target bawaan plugin
    /// (`windows-x86_64`).
    pub fn target(self) -> Option<&'static str> {
        match self {
            UpdateMode::Installer => None,
            UpdateMode::Portable => Some(PORTABLE_TARGET),
        }
    }

    fn label(self) -> &'static str {
        match self {
            UpdateMode::Installer => "installer (NSIS)",
            UpdateMode::Portable => "portabel (satu berkas)",
        }
    }
}

/// Hasil perintah `install_update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallOutcome {
    /// Installer NSIS sudah dijalankan (proses biasanya langsung berhenti).
    InstallerStarted,
    /// Pembantu pengganti executable portabel sudah dijadwalkan; aplikasi
    /// perlu ditutup agar executable dapat diganti.
    PortableScheduled,
}

/// Deteksi mode dari isi folder executable. Installer NSIS Tauri menyalin
/// `uninstall.exe` ke folder instalasi, sedangkan executable portabel berdiri
/// sendiri.
pub fn detect_update_mode(exe: &Path) -> UpdateMode {
    let has_uninstaller = exe
        .parent()
        .map(|dir| dir.join(UNINSTALLER_NAME).is_file())
        .unwrap_or(false);
    if has_uninstaller {
        UpdateMode::Installer
    } else {
        UpdateMode::Portable
    }
}

/// Mode distribusi executable yang sedang berjalan.
pub fn current_mode() -> UpdateMode {
    std::env::current_exe()
        .map(|exe| detect_update_mode(&exe))
        .unwrap_or(UpdateMode::Portable)
}

fn current_exe_and_mode() -> Result<(PathBuf, UpdateMode), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Gagal menentukan lokasi executable SplitForti: {e}"))?;
    let mode = detect_update_mode(&exe);
    Ok((exe, mode))
}

fn validate_version_tag(version: &str) -> Result<(), String> {
    if version.is_empty()
        || version.len() > 64
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        || version.starts_with('.')
    {
        return Err(format!("Versi pembaruan tidak valid: '{version}'"));
    }
    Ok(())
}

/// Lokasi sementara executable portabel baru, di folder yang sama dengan
/// executable lama. Penulisan di folder tujuan (bukan folder pengguna) membuat
/// berkas tetap terlindungi ketika aplikasi dijalankan sebagai Administrator.
pub fn portable_staging_path(target_exe: &Path, version: &str) -> Result<PathBuf, String> {
    validate_version_tag(version)?;
    let parent = target_exe.parent().ok_or_else(|| {
        format!(
            "Folder executable tidak ditemukan untuk '{}'",
            target_exe.display()
        )
    })?;
    Ok(parent.join(format!(".SplitForti-{version}-update.exe")))
}

/// Pastikan folder executable dapat ditulis sebelum menjanjikan pembaruan
/// portabel (mis. executable di folder read-only / Program Files).
pub fn ensure_target_writable(target_exe: &Path) -> Result<(), String> {
    let parent = target_exe.parent().ok_or_else(|| {
        format!(
            "Folder executable tidak ditemukan untuk '{}'",
            target_exe.display()
        )
    })?;
    let probe = parent.join(format!(
        ".splitforti-update-probe-{}.tmp",
        std::process::id()
    ));
    match fs::write(&probe, b"") {
        Ok(()) => {
            let _ = fs::remove_file(&probe);
            Ok(())
        }
        Err(error) => Err(format!(
            "Folder executable '{}' tidak dapat ditulis ({error}). Pindahkan SplitForti ke folder yang dapat ditulis atau gunakan installer NSIS.",
            parent.display()
        )),
    }
}

fn write_verified_executable(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if !bytes.starts_with(b"MZ") {
        return Err("Paket pembaruan portabel bukan executable Windows yang valid.".into());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Gagal membuat folder pembaruan '{}': {e}",
                parent.display()
            )
        })?;
    }
    let temp = path.with_extension("exe.tmp");
    let _ = fs::remove_file(&temp);
    fs::write(&temp, bytes)
        .map_err(|e| format!("Gagal menulis pembaruan ke '{}': {e}", temp.display()))?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&temp, path).map_err(|e| {
        let _ = fs::remove_file(&temp);
        format!(
            "Gagal menyiapkan berkas pembaruan '{}': {e}",
            path.display()
        )
    })
}

fn ps_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn portable_helper_script(wait_pid: u32, source_exe: &Path, target_exe: &Path) -> String {
    let source = ps_single_quote(&source_exe.to_string_lossy());
    let target = ps_single_quote(&target_exe.to_string_lossy());
    format!(
        r#"$ErrorActionPreference = 'Stop'
$waitPid = {wait_pid}
$source = {source}
$target = {target}
$logDir = $env:TEMP
if (-not $logDir) {{ $logDir = Split-Path -Parent $target }}
$log = Join-Path $logDir 'SplitForti-update-error.log'
# Tunggu proses SplitForti lama berhenti (maksimal 60 detik).
for ($i = 0; $i -lt 240; $i++) {{
    if (-not (Get-Process -Id $waitPid -ErrorAction SilentlyContinue)) {{ break }}
    Start-Sleep -Milliseconds 250
}}
$moved = $false
# Coba ganti executable; antivirus/indeks dapat menahan berkas sesaat.
for ($i = 0; $i -lt 60; $i++) {{
    try {{
        Move-Item -LiteralPath $source -Destination $target -Force -ErrorAction Stop
        $moved = $true
        break
    }} catch {{
        Start-Sleep -Milliseconds 250
    }}
}}
if ($moved) {{
    try {{ Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue }} catch {{}}
    Start-Process -FilePath $target -WorkingDirectory (Split-Path -Parent $target)
}} else {{
    ("Gagal mengganti '{{0}}' dengan '{{1}}' pada {{2}}" -f $target, $source, (Get-Date -Format o)) |
        Set-Content -LiteralPath $log -Encoding UTF8
}}
"#
    )
}

fn encode_powershell_command(script: &str) -> String {
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    base64::engine::general_purpose::STANDARD.encode(utf16)
}

fn spawn_portable_helper(source_exe: &Path, target_exe: &Path, wait_pid: u32) -> Result<(), String> {
    // Skrip dikirim lewat -EncodedCommand, bukan berkas di folder pengguna,
    // agar tidak dapat dimodifikasi sebelum dieksekusi saat aplikasi elevated.
    let script = portable_helper_script(wait_pid, source_exe, target_exe);
    let encoded = encode_powershell_command(&script);
    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-WindowStyle",
        "Hidden",
        "-EncodedCommand",
        &encoded,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    apply_no_window(&mut cmd);
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("Gagal menjalankan pembantu pembaruan portabel: {e}"))
}

fn map_updater_error(error: UpdaterError, mode: UpdateMode) -> String {
    match error {
        UpdaterError::ReleaseNotFound => {
            "Manifest pembaruan (latest.json) belum tersedia pada rilis GitHub terbaru.".into()
        }
        UpdaterError::TargetNotFound(target) => format!(
            "Rilis terbaru tidak memiliki paket pembaruan untuk '{}' (mode {}).",
            target,
            mode.label()
        ),
        UpdaterError::TargetsNotFound(targets) => format!(
            "Rilis terbaru tidak memiliki paket pembaruan untuk mode {} (target: {}).",
            mode.label(),
            targets.join(", ")
        ),
        UpdaterError::InsecureTransportProtocol => {
            "Endpoint pembaruan harus menggunakan HTTPS.".into()
        }
        UpdaterError::Minisign(error) => {
            format!("Tanda tangan pembaruan tidak valid: {error}")
        }
        UpdaterError::SignedVersionMismatch { signed, announced } => format!(
            "Tanda tangan pembaruan untuk versi {signed} tidak cocok dengan versi yang diumumkan ({announced})."
        ),
        UpdaterError::MissingSignedVersion => {
            "Tanda tangan pembaruan tidak mencantumkan versi; rilis harus ditandatangani ulang dengan versi aplikasi.".into()
        }
        other => format!("Gagal memproses pembaruan: {other}"),
    }
}

fn build_updater(
    app: &AppHandle,
    mode: UpdateMode,
    timeout: Duration,
) -> Result<Updater, String> {
    let mut builder = app.updater_builder().timeout(timeout);
    if let Some(target) = mode.target() {
        builder = builder.target(target);
    }
    builder
        .build()
        .map_err(|error| map_updater_error(error, mode))
}

fn emit_progress(
    app: &AppHandle,
    phase: &str,
    downloaded_bytes: u64,
    total_bytes: Option<u64>,
) {
    let percent = total_bytes
        .filter(|total| *total > 0)
        .map(|total| (downloaded_bytes as f64 / total as f64 * 100.0).min(100.0));
    let _ = app.emit(
        "update-progress",
        UpdateProgress {
            phase: phase.to_string(),
            downloaded_bytes,
            total_bytes,
            percent,
        },
    );
}

/// Periksa pembaruan tanpa mengunduh. `Ok(UpdateInfo)` dengan
/// `has_update = false` berarti sudah memakai versi terbaru.
pub async fn check_for_update(app: &AppHandle) -> Result<UpdateInfo, String> {
    let (_exe, mode) = current_exe_and_mode()?;
    let updater = build_updater(app, mode, UPDATE_CHECK_TIMEOUT)?;
    let update = updater
        .check()
        .await
        .map_err(|error| map_updater_error(error, mode))?;
    let current_version = env!("CARGO_PKG_VERSION").to_string();

    Ok(match update {
        Some(update) => UpdateInfo {
            current_version,
            latest_version: Some(update.version.clone()),
            has_update: true,
            date: update
                .raw_json
                .get("pub_date")
                .and_then(|value| value.as_str())
                .map(str::to_string),
            notes: update.body.clone().filter(|body| !body.trim().is_empty()),
            mode: mode.as_str().to_string(),
        },
        None => UpdateInfo {
            current_version,
            latest_version: None,
            has_update: false,
            date: None,
            notes: None,
            mode: mode.as_str().to_string(),
        },
    })
}

/// Unduh, verifikasi, dan pasang pembaruan.
///
/// Untuk installer NSIS, fungsi ini menjalankan installer dan proses berhenti
/// di dalam plugin. Untuk mode portabel, executable baru diverifikasi lalu
/// diganti oleh pembantu setelah pemanggil menutup aplikasi.
pub async fn install_update(app: &AppHandle, state: &AppState) -> Result<InstallOutcome, String> {
    if cfg!(debug_assertions) {
        return Err(
            "Pembaruan tidak dapat dipasang dari build pengembangan; gunakan build release."
                .into(),
        );
    }
    if state.engine().phase() != ConnectionPhase::Disconnected {
        return Err("Putuskan VPN terlebih dahulu sebelum memasang pembaruan.".into());
    }

    let (target_exe, mode) = current_exe_and_mode()?;
    if mode == UpdateMode::Portable {
        ensure_target_writable(&target_exe)?;
    }

    let updater = build_updater(app, mode, UPDATE_CHECK_TIMEOUT)?;
    let mut update = updater
        .check()
        .await
        .map_err(|error| map_updater_error(error, mode))?
        .ok_or_else(|| {
            "Tidak ada pembaruan yang tersedia; Anda sudah memakai versi terbaru.".to_string()
        })?;
    update.timeout = Some(UPDATE_DOWNLOAD_TIMEOUT);

    let version = update.version.clone();
    state.app_log(
        "app",
        format!(
            "Mengunduh pembaruan SplitForti v{version} (mode {}).",
            mode.label()
        ),
    );
    let downloaded = AtomicU64::new(0);
    emit_progress(app, "downloading", 0, None);

    let bytes = update
        .download(
            |chunk_length, content_length| {
                let total = downloaded
                    .fetch_add(chunk_length as u64, Ordering::Relaxed)
                    .saturating_add(chunk_length as u64);
                emit_progress(app, "downloading", total, content_length);
            },
            || {
                emit_progress(
                    app,
                    "verifying",
                    downloaded.load(Ordering::Relaxed),
                    None,
                );
            },
        )
        .await
        .map_err(|error| map_updater_error(error, mode))?;
    let downloaded = downloaded.load(Ordering::Relaxed);

    match mode {
        UpdateMode::Installer => {
            emit_progress(app, "installing", downloaded, Some(bytes.len() as u64));
            // Sesi sudah terputus; bersihkan berkas runtime sebelum proses
            // keluar dan NSIS menjalankan ulang aplikasi versi baru.
            crate::app::cleanup_runtime_files(state.paths());
            update
                .install(&bytes)
                .map_err(|error| map_updater_error(error, mode))?;
            Ok(InstallOutcome::InstallerStarted)
        }
        UpdateMode::Portable => {
            emit_progress(app, "installing", downloaded, Some(bytes.len() as u64));
            let new_exe = portable_staging_path(&target_exe, &version)?;
            write_verified_executable(&new_exe, &bytes)?;
            spawn_portable_helper(&new_exe, &target_exe, std::process::id())?;
            state.app_log(
                "app",
                format!("Pembaruan portabel v{version} siap dipasang setelah aplikasi ditutup."),
            );
            emit_progress(app, "restarting", downloaded, Some(bytes.len() as u64));
            Ok(InstallOutcome::PortableScheduled)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn detects_installer_from_uninstaller_sibling() {
        let dir = tempdir().unwrap();
        let exe = dir.path().join("splitforti.exe");
        fs::write(&exe, b"MZ").unwrap();
        assert_eq!(detect_update_mode(&exe), UpdateMode::Portable);

        fs::write(dir.path().join(UNINSTALLER_NAME), b"MZ").unwrap();
        assert_eq!(detect_update_mode(&exe), UpdateMode::Installer);
    }

    #[test]
    fn target_mapping_only_for_portable() {
        assert_eq!(UpdateMode::Installer.target(), None);
        assert_eq!(UpdateMode::Portable.target(), Some(PORTABLE_TARGET));
        assert_eq!(UpdateMode::Installer.as_str(), "installer");
        assert_eq!(UpdateMode::Portable.as_str(), "portable");
    }

    #[test]
    fn staging_path_is_sibling_and_validates_version() {
        let dir = tempdir().unwrap();
        let exe = dir.path().join("splitforti.exe");
        let staging = portable_staging_path(&exe, "0.2.0").unwrap();
        assert_eq!(staging.parent(), Some(dir.path()));
        assert_eq!(
            staging.file_name().unwrap().to_string_lossy(),
            ".SplitForti-0.2.0-update.exe"
        );

        for bad in ["", ".", "..", "1/2", r"1\2", "a b", &"x".repeat(65)] {
            assert!(
                portable_staging_path(&exe, bad).is_err(),
                "versi seharusnya ditolak: {bad:?}"
            );
        }
    }

    #[test]
    fn write_verified_executable_requires_pe_header_and_replaces() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(".SplitForti-0.2.0-update.exe");

        assert!(write_verified_executable(&path, b"bukan exe").is_err());
        assert!(!path.exists());

        write_verified_executable(&path, b"MZ versi satu").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"MZ versi satu");

        write_verified_executable(&path, b"MZ versi dua").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"MZ versi dua");
        assert!(!path.with_extension("exe.tmp").exists());
    }

    #[test]
    fn ensure_target_writable_reports_missing_folder() {
        let dir = tempdir().unwrap();
        let exe = dir.path().join("splitforti.exe");
        assert!(ensure_target_writable(&exe).is_ok());

        let missing = dir.path().join("tidak-ada").join("splitforti.exe");
        let error = ensure_target_writable(&missing).unwrap_err();
        assert!(error.contains("tidak dapat ditulis"), "error: {error}");
    }

    #[test]
    fn portable_helper_script_waits_and_replaces_before_restart() {
        let source = Path::new(r"C:\Program Files\SplitForti\.SplitForti-0.2.0-update.exe");
        let target = Path::new(r"C:\Program Files\SplitForti\splitforti.exe");
        let script = portable_helper_script(4242, source, target);
        assert!(script.contains("$waitPid = 4242"));
        assert!(script.contains(r"$source = 'C:\Program Files\SplitForti\.SplitForti-0.2.0-update.exe'"));
        assert!(script.contains(r"$target = 'C:\Program Files\SplitForti\splitforti.exe'"));
        assert!(script.contains("Get-Process -Id $waitPid"));
        assert!(script.contains("Move-Item -LiteralPath $source -Destination $target -Force"));
        assert!(script.contains("Start-Process -FilePath $target"));
        assert!(script.contains("SplitForti-update-error.log"));
    }

    #[test]
    fn powershell_quoting_escapes_single_quotes() {
        assert_eq!(ps_single_quote(r"C:\it's\app.exe"), r"'C:\it''s\app.exe'");
        let script = portable_helper_script(
            1,
            Path::new(r"C:\it's\new.exe"),
            Path::new(r"C:\it's\old.exe"),
        );
        assert!(script.contains(r"$source = 'C:\it''s\new.exe'"));
        assert!(script.contains(r"$target = 'C:\it''s\old.exe'"));
    }

    #[test]
    fn encoded_command_is_utf16le_base64_and_round_trips() {
        let script = "Write-Output 'halo'";
        let encoded = encode_powershell_command(script);
        assert!(!encoded.contains("Write-Output"));
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        assert_eq!(bytes.len() % 2, 0);
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        assert_eq!(String::from_utf16(&units).unwrap(), script);
    }
}
