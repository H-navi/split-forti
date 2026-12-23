//! Preferensi aplikasi (`%APPDATA%\SplitForti\settings.json`) dan autostart
//! Windows.
//!
//! - Penulisan atomik memakai [`crate::store::atomic_write`].
//! - Berkas yang belum ada memakai nilai default tanpa peringatan.
//! - Berkas JSON rusak atau berversi tidak dikenal dicadangkan ke
//!   `settings.json.bak` lalu aplikasi memakai nilai default tanpa crash.
//! - Entri autostart didaftarkan/dihapus di
//!   `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` melalui abstraksi
//!   [`AutostartManager`] agar dapat diuji tanpa menyentuh registry asli.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::models::AppSettings;
use crate::store::atomic_write;

pub const SETTINGS_FILE_VERSION: u32 = 1;
pub const MINIMIZED_FLAG: &str = "--minimized";
pub const AUTOSTART_RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const AUTOSTART_VALUE_NAME: &str = "SplitForti";

fn default_version() -> u32 {
    SETTINGS_FILE_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SettingsFile {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(flatten)]
    settings: AppSettings,
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

pub fn settings_backup_path(path: &Path) -> PathBuf {
    with_suffix(path, ".bak")
}

pub fn settings_temp_path(path: &Path) -> PathBuf {
    with_suffix(path, ".tmp")
}

/// Normalisasi kode bahasa yang didukung (`en` atau `id`). Nilai kosong
/// dianggap belum dipilih (`None`).
pub fn normalize_language(value: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = value.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    let normalized = raw.to_ascii_lowercase();
    match normalized.as_str() {
        "en" | "id" => Ok(Some(normalized)),
        other => Err(format!(
            "Bahasa '{other}' tidak didukung (pilih: en, id)"
        )),
    }
}

/// Validasi dan normalisasi preferensi sebelum disimpan.
pub fn validate_settings(mut settings: AppSettings) -> Result<AppSettings, String> {
    settings.language = normalize_language(settings.language.as_deref())?;
    settings.last_profile_id = settings
        .last_profile_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string);
    Ok(settings)
}

/// Store preferensi yang tersinkron dengan `settings.json`.
#[derive(Debug, Clone)]
pub struct SettingsStore {
    path: PathBuf,
    settings: AppSettings,
}

impl SettingsStore {
    /// Muat preferensi dari `path`. Berkas yang belum ada bukan error.
    pub fn load(path: impl Into<PathBuf>) -> (Self, Vec<String>) {
        let path = path.into();
        let mut warnings = Vec::new();
        let mut store = Self {
            path: path.clone(),
            settings: AppSettings::default(),
        };

        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return (store, warnings),
            Err(e) => {
                warnings.push(format!(
                    "Gagal membaca berkas pengaturan '{}': {e}",
                    path.display()
                ));
                return (store, warnings);
            }
        };

        let parse_result: Result<AppSettings, String> = serde_json::from_slice::<SettingsFile>(&bytes)
            .map_err(|e| format!("JSON tidak valid: {e}"))
            .and_then(|file| {
                if file.version != SETTINGS_FILE_VERSION {
                    Err(format!(
                        "versi berkas {} tidak didukung (didukung: {SETTINGS_FILE_VERSION})",
                        file.version
                    ))
                } else {
                    Ok(file.settings)
                }
            });

        match parse_result {
            Ok(mut settings) => {
                match normalize_language(settings.language.as_deref()) {
                    Ok(language) => settings.language = language,
                    Err(reason) => {
                        warnings.push(format!(
                            "Pengaturan bahasa pada '{}' tidak valid ({reason}); memakai bahasa bawaan.",
                            path.display()
                        ));
                        settings.language = None;
                    }
                }
                store.settings = settings;
            }
            Err(reason) => {
                let backup = settings_backup_path(&path);
                let backup_note = match fs::copy(&path, &backup) {
                    Ok(_) => format!("dicadangkan ke '{}'", backup.display()),
                    Err(e) => format!(
                        "gagal mencadangkan ke '{}': {e}",
                        backup.display()
                    ),
                };
                warnings.push(format!(
                    "Berkas pengaturan '{}' rusak ({reason}); {backup_note}. Memakai pengaturan bawaan.",
                    path.display()
                ));
            }
        }
        (store, warnings)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn settings(&self) -> &AppSettings {
        &self.settings
    }

    /// Validasi lalu simpan preferensi secara atomik. Bila penyimpanan gagal,
    /// state memori tidak berubah.
    pub fn set(&mut self, settings: AppSettings) -> Result<AppSettings, String> {
        let next = validate_settings(settings)?;
        let file = SettingsFile {
            version: SETTINGS_FILE_VERSION,
            settings: next.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| format!("Gagal menserialisasi pengaturan: {e}"))?;
        bytes.push(b'\n');
        atomic_write(&self.path, &bytes)?;
        self.settings = next.clone();
        Ok(next)
    }
}

/// Baris perintah yang ditulis ke entri `Run` Windows.
pub fn autostart_command(exe: &Path, start_minimized: bool) -> String {
    let mut command = format!("\"{}\"", exe.display());
    if start_minimized {
        command.push(' ');
        command.push_str(MINIMIZED_FLAG);
    }
    command
}

/// Abstraksi pengelolaan autostart agar logika preferensi dapat diuji tanpa
/// mengubah registry pengguna.
pub trait AutostartManager: Send + Sync {
    /// Aktifkan/nonaktifkan autostart. Saat aktif, `start_minimized` menentukan
    /// apakah argumen [`MINIMIZED_FLAG`] ditambahkan ke entri `Run`.
    fn apply(&self, enabled: bool, start_minimized: bool) -> Result<(), String>;
}

/// Implementasi autostart Windows di `HKCU\...\Run`.
#[derive(Debug, Default)]
pub struct WindowsAutostart;

impl WindowsAutostart {
    pub fn new() -> Self {
        Self
    }
}

impl AutostartManager for WindowsAutostart {
    fn apply(&self, enabled: bool, start_minimized: bool) -> Result<(), String> {
        #[cfg(windows)]
        {
            apply_windows_registry(enabled, start_minimized)
        }
        #[cfg(not(windows))]
        {
            let _ = (enabled, start_minimized);
            Err("Autostart Windows hanya tersedia di Windows.".into())
        }
    }
}

#[cfg(windows)]
fn apply_windows_registry(enabled: bool, start_minimized: bool) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ,
    };

    fn wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    let subkey = wide(OsStr::new(AUTOSTART_RUN_KEY));
    let value_name = wide(OsStr::new(AUTOSTART_VALUE_NAME));

    if enabled {
        let exe = std::env::current_exe().map_err(|e| {
            format!("Gagal menentukan lokasi aplikasi untuk autostart: {e}")
        })?;
        let command = autostart_command(&exe, start_minimized);
        let command: Vec<u16> = command
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: pointer subkey valid dan berakhir NUL; key ditutup setelah dipakai.
        let status = unsafe { RegCreateKeyW(HKEY_CURRENT_USER, subkey.as_ptr(), &mut key) };
        if status != ERROR_SUCCESS {
            return Err(format!(
                "Gagal membuka kunci autostart Windows (kode {status})"
            ));
        }
        let data = unsafe {
            std::slice::from_raw_parts(
                command.as_ptr() as *const u8,
                command.len() * std::mem::size_of::<u16>(),
            )
        };
        // SAFETY: data menunjuk ke buffer UTF-16 yang hidup selama panggilan.
        let set = unsafe {
            RegSetValueExW(
                key,
                value_name.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        // SAFETY: key berasal dari RegCreateKeyW yang berhasil.
        let close = unsafe { RegCloseKey(key) };
        if set != ERROR_SUCCESS {
            return Err(format!(
                "Gagal menulis entri autostart SplitForti (kode {set})"
            ));
        }
        if close != ERROR_SUCCESS {
            return Err(format!(
                "Gagal menutup kunci autostart Windows (kode {close})"
            ));
        }
        Ok(())
    } else {
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: pointer subkey valid dan berakhir NUL; key ditutup setelah dipakai.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut key,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if status != ERROR_SUCCESS {
            return Err(format!(
                "Gagal membuka kunci autostart Windows (kode {status})"
            ));
        }
        // SAFETY: key valid; nama value berakhir NUL.
        let deleted = unsafe { RegDeleteValueW(key, value_name.as_ptr()) };
        // SAFETY: key berasal dari RegOpenKeyExW yang berhasil.
        let close = unsafe { RegCloseKey(key) };
        if deleted != ERROR_SUCCESS && deleted != ERROR_FILE_NOT_FOUND {
            return Err(format!(
                "Gagal menghapus entri autostart SplitForti (kode {deleted})"
            ));
        }
        if close != ERROR_SUCCESS {
            return Err(format!(
                "Gagal menutup kunci autostart Windows (kode {close})"
            ));
        }
        Ok(())
    }
}

/// Apakah baris perintah proses memuat [`MINIMIZED_FLAG`].
pub fn has_minimized_flag<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    args.into_iter()
        .any(|arg| arg.as_ref() == OsStr::new(MINIMIZED_FLAG))
}

/// Tentukan apakah jendela utama harus disembunyikan saat startup.
pub fn should_start_minimized(flag_present: bool, settings: &AppSettings) -> bool {
    flag_present || settings.start_minimized
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn missing_file_uses_defaults_without_warning() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("SplitForti").join("settings.json");
        let (store, warnings) = SettingsStore::load(&path);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(store.settings(), &AppSettings::default());
        assert_eq!(store.path(), path);
        assert!(!path.exists());
    }

    #[test]
    fn save_and_reload_round_trips_flat_json_atomically() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nested").join("settings.json");
        let (mut store, _) = SettingsStore::load(&path);
        let next = AppSettings {
            language: Some("id".into()),
            start_with_windows: true,
            start_minimized: true,
            auto_check_updates: false,
            close_to_tray: false,
            notifications_enabled: false,
            auto_reconnect: true,
            auto_connect: true,
            last_profile_id: Some("profil-1".into()),
        };
        let saved = store.set(next.clone()).unwrap();
        assert_eq!(saved, next);
        assert_eq!(store.settings(), &next);
        assert!(!settings_temp_path(&path).exists());

        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"version\": 1"), "{text}");
        assert!(text.contains("\"language\": \"id\""), "{text}");
        assert!(!text.contains("\"settings\""), "{text}");

        let (reloaded, warnings) = SettingsStore::load(&path);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(reloaded.settings(), &next);
    }

    #[test]
    fn missing_fields_and_version_fall_back_to_defaults() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, br#"{"close_to_tray":false,"language":"ID"}"#).unwrap();
        let (store, warnings) = SettingsStore::load(&path);
        assert!(warnings.is_empty(), "{warnings:?}");
        let settings = store.settings();
        assert_eq!(settings.language.as_deref(), Some("id"));
        assert!(!settings.close_to_tray);
        assert!(settings.auto_check_updates);
        assert!(settings.notifications_enabled);
        assert!(!settings.start_with_windows);
        assert!(!settings.start_minimized);
        assert!(!settings.auto_reconnect);
        assert!(!settings.auto_connect);
        assert_eq!(settings.last_profile_id, None);
    }

    #[test]
    fn last_profile_id_is_trimmed_and_empty_becomes_none() {
        let mut settings = AppSettings::default();
        settings.last_profile_id = Some("  abc  ".into());
        assert_eq!(
            validate_settings(settings.clone()).unwrap().last_profile_id.as_deref(),
            Some("abc")
        );
        settings.last_profile_id = Some("   ".into());
        assert_eq!(validate_settings(settings).unwrap().last_profile_id, None);
    }

    #[test]
    fn corrupt_json_is_backed_up_and_defaults_are_used() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, b"{ ini bukan json").unwrap();
        let (store, warnings) = SettingsStore::load(&path);
        assert_eq!(store.settings(), &AppSettings::default());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("rusak"), "{warnings:?}");
        let backup = settings_backup_path(&path);
        assert!(backup.exists());
        assert_eq!(fs::read(&backup).unwrap(), b"{ ini bukan json");
    }

    #[test]
    fn unsupported_version_is_backed_up_as_corrupt() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, br#"{"version": 99, "language": "en"}"#).unwrap();
        let (store, warnings) = SettingsStore::load(&path);
        assert_eq!(store.settings(), &AppSettings::default());
        assert!(warnings[0].contains("versi"), "{warnings:?}");
        assert!(settings_backup_path(&path).exists());
    }

    #[test]
    fn invalid_language_on_load_warns_and_keeps_other_preferences() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, br#"{"language":"fr","start_minimized":true}"#).unwrap();
        let (store, warnings) = SettingsStore::load(&path);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("bahasa"), "{warnings:?}");
        assert_eq!(store.settings().language, None);
        assert!(store.settings().start_minimized);
    }

    #[test]
    fn invalid_language_on_save_is_rejected_without_changing_state() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let (mut store, _) = SettingsStore::load(&path);
        let mut bad = AppSettings::default();
        bad.language = Some("fr".into());
        let err = store.set(bad).unwrap_err();
        assert!(err.contains("tidak didukung"), "{err}");
        assert_eq!(store.settings(), &AppSettings::default());
        assert!(!path.exists());
    }

    #[test]
    fn failed_persist_does_not_change_memory_state() {
        let dir = tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"x").unwrap();
        let path = blocker.join("settings.json");
        let (mut store, _) = SettingsStore::load(&path);
        let mut next = AppSettings::default();
        next.language = Some("en".into());
        let err = store.set(next).unwrap_err();
        assert!(err.contains("Gagal"), "{err}");
        assert_eq!(store.settings(), &AppSettings::default());
    }

    #[test]
    fn autostart_command_quotes_executable_and_adds_flag() {
        let exe = Path::new(r"C:\Program Files\SplitForti\splitforti.exe");
        assert_eq!(
            autostart_command(exe, false),
            r#""C:\Program Files\SplitForti\splitforti.exe""#
        );
        assert_eq!(
            autostart_command(exe, true),
            r#""C:\Program Files\SplitForti\splitforti.exe" --minimized"#
        );
    }

    #[test]
    fn minimized_flag_and_setting_are_detected() {
        let args = ["splitforti.exe", "--minimized", "--other"];
        assert!(has_minimized_flag(args));
        assert!(!has_minimized_flag(["splitforti.exe", "--other"]));

        let mut settings = AppSettings::default();
        assert!(!should_start_minimized(false, &settings));
        assert!(should_start_minimized(true, &settings));
        settings.start_minimized = true;
        assert!(should_start_minimized(false, &settings));
    }
}
