//! Lokasi berkas aplikasi dan resolusi resource sidecar OpenConnect.

use std::env;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

pub const OPENCONNECT_DIR: &str = "openconnect";
pub const SCRIPTS_DIR: &str = "scripts";
pub const OPENCONNECT_EXE: &str = "openconnect.exe";
pub const WINTUN_DLL: &str = "wintun.dll";
pub const BASE_SCRIPT_NAME: &str = "vpnc-script-win.js";
pub const WRAPPER_SCRIPT_NAME: &str = "splitforti-script.js";

/// Arsip zip resource sidecar yang dikemas `build.rs` dan disematkan ke
/// executable, sehingga distribusi cukup satu berkas `splitforti.exe`.
const EMBEDDED_RESOURCES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/resources.zip"));

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// Terapkan flag `CREATE_NO_WINDOW` agar proses latar tidak memunculkan jendela
/// konsol.
pub fn apply_no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

/// Seperti [`apply_no_window`] untuk `tokio::process::Command`.
pub fn apply_no_window_tokio(cmd: &mut tokio::process::Command) {
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

/// Direktori konfigurasi dan runtime aplikasi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub profiles_path: PathBuf,
    pub profiles_backup_path: PathBuf,
    pub settings_path: PathBuf,
    pub routes_path: PathBuf,
    pub info_path: PathBuf,
    pub gateway_path: PathBuf,
}

impl AppPaths {
    /// `%APPDATA%\SplitForti` dan `%LOCALAPPDATA%\SplitForti\runtime`.
    /// Bila variabel lingkungan tidak tersedia, pakai direktori temp sistem.
    pub fn discover() -> Self {
        let appdata = env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir);
        let local = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir);
        Self::from_dirs(
            appdata.join("SplitForti"),
            local.join("SplitForti").join("runtime"),
        )
    }

    pub fn from_dirs(config_dir: impl Into<PathBuf>, runtime_dir: impl Into<PathBuf>) -> Self {
        let config_dir = config_dir.into();
        let runtime_dir = runtime_dir.into();
        Self {
            profiles_path: config_dir.join("profiles.json"),
            profiles_backup_path: config_dir.join("profiles.json.bak"),
            settings_path: config_dir.join("settings.json"),
            runtime_dir: runtime_dir.clone(),
            routes_path: runtime_dir.join("active-routes.txt"),
            info_path: runtime_dir.join("active.info"),
            gateway_path: runtime_dir.join("active-gateway.txt"),
            config_dir,
        }
    }

    /// Direktori cadangan otomatis dan salinan ekspor backup.
    pub fn backups_dir(&self) -> PathBuf {
        self.config_dir.join("backups")
    }

    pub fn ensure_dirs(&self) -> Result<(), String> {
        for dir in [&self.config_dir, &self.runtime_dir] {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("Gagal membuat direktori '{}': {e}", dir.display()))?;
        }
        Ok(())
    }
}

/// Path lengkap resource sidecar dan skrip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePaths {
    pub root: PathBuf,
    pub openconnect_dir: PathBuf,
    pub openconnect_exe: PathBuf,
    pub wintun_dll: PathBuf,
    pub base_script: PathBuf,
    pub wrapper_script: PathBuf,
}

impl ResourcePaths {
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let openconnect_dir = root.join(OPENCONNECT_DIR);
        Self {
            openconnect_exe: openconnect_dir.join(OPENCONNECT_EXE),
            wintun_dll: openconnect_dir.join(WINTUN_DLL),
            base_script: openconnect_dir.join(BASE_SCRIPT_NAME),
            wrapper_script: root.join(SCRIPTS_DIR).join(WRAPPER_SCRIPT_NAME),
            openconnect_dir,
            root,
        }
    }

    /// Sidecar dianggap siap bila executable, Wintun, skrip dasar, dan wrapper
    /// tersedia.
    pub fn is_ready(&self) -> bool {
        self.openconnect_exe.is_file()
            && self.wintun_dll.is_file()
            && self.base_script.is_file()
            && self.wrapper_script.is_file()
    }
}

/// Cari direktori resource eksternal pertama yang siap.
///
/// Urutan: `SPLITFORTI_RESOURCES`, kandidat tambahan dari pemanggil (mis.
/// direktori resource Tauri), `resources/` di sebelah executable, lalu saat
/// build debug: direktori resource saat kompilasi dan `resources/` relatif
/// terhadap direktori kerja. Bila tidak ada yang siap, executable release
/// mengekstrak resource bawaan lewat [`ensure_embedded_resources`].
pub fn resolve_resources_dir(extra_candidates: &[PathBuf]) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(env_dir) = env::var_os("SPLITFORTI_RESOURCES") {
        if !env_dir.is_empty() {
            candidates.push(PathBuf::from(env_dir));
        }
    }
    candidates.extend(extra_candidates.iter().cloned());
    if let Ok(exe) = env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.join("resources"));
        }
    }
    if cfg!(debug_assertions) {
        candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources"));
        if let Ok(cwd) = env::current_dir() {
            candidates.push(cwd.join("resources"));
            candidates.push(cwd.join("src-tauri").join("resources"));
        }
    }
    candidates
        .into_iter()
        .find(|dir| ResourcePaths::from_root(dir).is_ready())
}

/// Direktori cache resource hasil ekstraksi:
/// `%LOCALAPPDATA%\SplitForti\resources`.
pub fn resources_cache_dir() -> PathBuf {
    env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir)
        .join("SplitForti")
        .join("resources")
}

/// Pastikan resource bawaan tersedia di cache untuk versi aplikasi saat ini.
/// Ekstraksi hanya dilakukan sekali per versi; pemanggilan berikutnya memakai
/// hasil yang sudah ada.
pub fn ensure_embedded_resources() -> Result<PathBuf, String> {
    ensure_embedded_resources_in(&resources_cache_dir(), env!("CARGO_PKG_VERSION"))
}

fn ensure_embedded_resources_in(cache_dir: &Path, version: &str) -> Result<PathBuf, String> {
    extract_resources_from_archive(EMBEDDED_RESOURCES, cache_dir, version)
}

fn extract_resources_from_archive(
    archive_bytes: &[u8],
    cache_dir: &Path,
    version: &str,
) -> Result<PathBuf, String> {
    if version.is_empty() || version == "." || version == ".." || version.contains(['/', '\\']) {
        return Err(format!("Versi resource tidak valid: '{version}'"));
    }

    let target = cache_dir.join(version);
    if ResourcePaths::from_root(&target).is_ready() {
        return Ok(target);
    }

    fs::create_dir_all(cache_dir).map_err(|e| {
        format!(
            "Gagal membuat direktori cache resource '{}': {e}",
            cache_dir.display()
        )
    })?;

    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging = cache_dir.join(format!(".{version}-{}-{seq}.tmp", std::process::id()));
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
    }

    let extract = || -> Result<(), String> {
        fs::create_dir_all(&staging).map_err(|e| {
            format!(
                "Gagal membuat direktori sementara resource '{}': {e}",
                staging.display()
            )
        })?;
        let mut archive = zip::ZipArchive::new(Cursor::new(archive_bytes))
            .map_err(|e| format!("Arsip resource bawaan rusak: {e}"))?;
        for index in 0..archive.len() {
            let mut entry = archive
                .by_index(index)
                .map_err(|e| format!("Gagal membaca entri resource bawaan: {e}"))?;
            let Some(relative) = entry.enclosed_name() else {
                return Err(format!(
                    "Entri resource bawaan tidak aman: '{}'",
                    entry.name().map(|n| n.to_string()).unwrap_or_default()
                ));
            };
            if entry.is_dir() {
                continue;
            }
            let destination = staging.join(&relative);
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "Gagal membuat direktori resource '{}': {e}",
                        parent.display()
                    )
                })?;
            }
            let mut file = fs::File::create(&destination).map_err(|e| {
                format!(
                    "Gagal menulis berkas resource '{}': {e}",
                    destination.display()
                )
            })?;
            std::io::copy(&mut entry, &mut file).map_err(|e| {
                format!(
                    "Gagal mengekstrak berkas resource '{}': {e}",
                    destination.display()
                )
            })?;
        }
        let staged = ResourcePaths::from_root(&staging);
        if !staged.is_ready() {
            return Err(format!(
                "Arsip resource bawaan tidak lengkap di '{}' (perlu openconnect.exe, wintun.dll, vpnc-script-win.js, dan splitforti-script.js)",
                staging.display()
            ));
        }
        Ok(())
    };

    if let Err(error) = extract() {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }

    if let Err(rename_error) = fs::rename(&staging, &target) {
        // Proses lain mungkin sudah mengekstrak versi yang sama lebih dulu.
        if ResourcePaths::from_root(&target).is_ready() {
            let _ = fs::remove_dir_all(&staging);
        } else {
            if target.exists() {
                let _ = fs::remove_dir_all(&target);
            }
            if let Err(retry_error) = fs::rename(&staging, &target) {
                let _ = fs::remove_dir_all(&staging);
                return Err(format!(
                    "Gagal memindahkan resource bawaan ke '{}': {rename_error}; {retry_error}",
                    target.display()
                ));
            }
        }
    }

    cleanup_old_resource_versions(cache_dir, version);
    Ok(target)
}

/// Hapus folder versi resource lama di cache (best-effort; folder yang sedang
/// dipakai proses lain akan dilewati).
fn cleanup_old_resource_versions(cache_dir: &Path, keep_version: &str) {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == keep_version {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            // Folder sementara proses lain; jangan diganggu.
            continue;
        }
        let _ = fs::remove_dir_all(path);
    }
}

/// Ambil baris versi dari `openconnect --version` (best-effort).
pub fn openconnect_version(exe: &Path) -> Option<String> {
    let mut cmd = Command::new(exe);
    cmd.arg("--version");
    apply_no_window(&mut cmd);
    let output = cmd.output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    first_version_line(&stdout, &stderr)
}

fn first_version_line(stdout: &str, stderr: &str) -> Option<String> {
    let text = if stdout.trim().is_empty() {
        stderr
    } else {
        stdout
    };
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| line.chars().take(200).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn app_paths_layout() {
        let paths = AppPaths::from_dirs(
            Path::new(r"C:\Users\u\AppData\Roaming\SplitForti"),
            Path::new(r"C:\Users\u\AppData\Local\SplitForti\runtime"),
        );
        assert_eq!(paths.profiles_path, Path::new(r"C:\Users\u\AppData\Roaming\SplitForti\profiles.json"));
        assert_eq!(paths.profiles_backup_path, Path::new(r"C:\Users\u\AppData\Roaming\SplitForti\profiles.json.bak"));
        assert_eq!(paths.settings_path, Path::new(r"C:\Users\u\AppData\Roaming\SplitForti\settings.json"));
        assert_eq!(paths.routes_path, Path::new(r"C:\Users\u\AppData\Local\SplitForti\runtime\active-routes.txt"));
        assert_eq!(paths.info_path, Path::new(r"C:\Users\u\AppData\Local\SplitForti\runtime\active.info"));
        assert_eq!(paths.gateway_path, Path::new(r"C:\Users\u\AppData\Local\SplitForti\runtime\active-gateway.txt"));
    }

    #[test]
    fn ensure_dirs_creates_both_directories() {
        let dir = tempdir().unwrap();
        let paths = AppPaths::from_dirs(dir.path().join("cfg"), dir.path().join("run"));
        assert!(!paths.config_dir.exists());
        paths.ensure_dirs().unwrap();
        assert!(paths.config_dir.is_dir());
        assert!(paths.runtime_dir.is_dir());
    }

    fn make_resource_fixture(root: &Path) {
        let oc = root.join(OPENCONNECT_DIR);
        let scripts = root.join(SCRIPTS_DIR);
        std::fs::create_dir_all(&oc).unwrap();
        std::fs::create_dir_all(&scripts).unwrap();
        std::fs::write(oc.join(OPENCONNECT_EXE), b"exe").unwrap();
        std::fs::write(oc.join(WINTUN_DLL), b"dll").unwrap();
        std::fs::write(oc.join(BASE_SCRIPT_NAME), b"base").unwrap();
        std::fs::write(scripts.join(WRAPPER_SCRIPT_NAME), b"wrapper").unwrap();
    }

    #[test]
    fn resource_paths_ready_only_with_all_files() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("resources");
        let rp = ResourcePaths::from_root(&root);
        assert!(!rp.is_ready());

        make_resource_fixture(&root);
        let rp = ResourcePaths::from_root(&root);
        assert!(rp.is_ready());
        assert_eq!(rp.openconnect_exe, root.join("openconnect").join("openconnect.exe"));
        assert_eq!(rp.wrapper_script, root.join("scripts").join("splitforti-script.js"));

        std::fs::remove_file(&rp.wintun_dll).unwrap();
        assert!(!rp.is_ready());
    }

    #[test]
    fn resolve_prefers_ready_candidate() {
        let dir = tempdir().unwrap();
        let empty = dir.path().join("empty");
        let ready = dir.path().join("ready");
        std::fs::create_dir_all(&empty).unwrap();
        make_resource_fixture(&ready);

        let found = resolve_resources_dir(&[empty.clone(), ready.clone()]);
        assert_eq!(found, Some(ready));
    }

    #[test]
    fn missing_openconnect_version_returns_none() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("tidak-ada.exe");
        assert_eq!(openconnect_version(&missing), None);
    }

    #[test]
    fn version_parser_prefers_stdout_then_stderr() {
        assert_eq!(
            first_version_line("OpenConnect version v9.21\nfeatures...\n", "").as_deref(),
            Some("OpenConnect version v9.21")
        );
        assert_eq!(
            first_version_line("  \n", "\n OpenConnect version v9.21 \n").as_deref(),
            Some("OpenConnect version v9.21")
        );
        assert_eq!(first_version_line("", "   "), None);
    }

    #[test]
    fn bundled_resources_are_complete() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources");
        let rp = ResourcePaths::from_root(&root);
        assert!(rp.is_ready(), "resource sidecar tidak lengkap di {}", root.display());
        assert!(rp.openconnect_exe.is_file());
        assert!(rp.base_script.is_file());
        assert!(rp.wintun_dll.is_file());
        assert!(rp.wrapper_script.is_file());
    }

    use std::io::Write as _;

    const MINIMAL_RESOURCE_ENTRIES: &[(&str, &[u8])] = &[
        ("openconnect/openconnect.exe", b"exe"),
        ("openconnect/wintun.dll", b"dll"),
        ("openconnect/vpnc-script-win.js", b"base"),
        ("scripts/splitforti-script.js", b"wrapper"),
    ];

    fn archive_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(&mut cursor);
        for (name, data) in entries {
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
        cursor.into_inner()
    }

    fn collect_all_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect_all_files(root, &path, out);
            } else {
                out.push(path.strip_prefix(root).unwrap().to_path_buf());
            }
        }
    }

    #[test]
    fn embedded_extract_is_ready_and_idempotent() {
        let dir = tempdir().unwrap();
        let cache = dir.path().join("resources");
        let archive = archive_with(MINIMAL_RESOURCE_ENTRIES);

        let extracted = extract_resources_from_archive(&archive, &cache, "1.2.3").unwrap();
        assert_eq!(extracted, cache.join("1.2.3"));
        assert!(ResourcePaths::from_root(&extracted).is_ready());
        assert_eq!(
            fs::read(extracted.join("openconnect").join(OPENCONNECT_EXE)).unwrap(),
            b"exe"
        );
        assert_eq!(
            fs::read(extracted.join("scripts").join(WRAPPER_SCRIPT_NAME)).unwrap(),
            b"wrapper"
        );

        // Panggilan berikutnya memakai hasil yang sudah ada.
        fs::write(extracted.join("openconnect").join(OPENCONNECT_EXE), b"diubah").unwrap();
        let again = extract_resources_from_archive(&archive, &cache, "1.2.3").unwrap();
        assert_eq!(again, extracted);
        assert_eq!(
            fs::read(extracted.join("openconnect").join(OPENCONNECT_EXE)).unwrap(),
            b"diubah"
        );
    }

    #[test]
    fn extract_cleans_old_versions_but_keeps_staging() {
        let dir = tempdir().unwrap();
        let cache = dir.path().join("resources");
        let old = cache.join("0.0.1");
        fs::create_dir_all(old.join("openconnect")).unwrap();
        fs::write(old.join("openconnect").join(OPENCONNECT_EXE), b"old").unwrap();
        let staging = cache.join(".lama.tmp");
        fs::create_dir_all(&staging).unwrap();

        let archive = archive_with(MINIMAL_RESOURCE_ENTRIES);
        let extracted = extract_resources_from_archive(&archive, &cache, "1.2.3").unwrap();

        assert!(ResourcePaths::from_root(&extracted).is_ready());
        assert!(!old.exists());
        assert!(staging.exists());
        fs::remove_dir_all(&staging).unwrap();
    }

    #[test]
    fn archive_with_unsafe_entry_is_rejected_without_artifacts() {
        let dir = tempdir().unwrap();
        let cache = dir.path().join("resources");
        let mut entries = MINIMAL_RESOURCE_ENTRIES.to_vec();
        entries.push(("../../evil.txt", b"evil"));
        let archive = archive_with(&entries);

        let error = extract_resources_from_archive(&archive, &cache, "1.2.3").unwrap_err();
        assert!(error.contains("tidak aman"), "error: {error}");
        assert!(!cache.join("1.2.3").exists());
        let leftovers: Vec<_> = fs::read_dir(&cache)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name())
            .collect();
        assert!(leftovers.is_empty(), "sisa: {leftovers:?}");
        assert!(!dir.path().join("evil.txt").exists());
    }

    #[test]
    fn incomplete_archive_is_rejected_and_cleaned() {
        let dir = tempdir().unwrap();
        let cache = dir.path().join("resources");
        let archive = archive_with(&MINIMAL_RESOURCE_ENTRIES[..2]);

        let error = extract_resources_from_archive(&archive, &cache, "1.2.3").unwrap_err();
        assert!(error.contains("tidak lengkap"), "error: {error}");
        assert!(!cache.join("1.2.3").exists());
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 0);
    }

    #[test]
    fn invalid_version_is_rejected() {
        let dir = tempdir().unwrap();
        let archive = archive_with(MINIMAL_RESOURCE_ENTRIES);
        for bad in ["", ".", "..", "1/2", r"1\2"] {
            assert!(
                extract_resources_from_archive(&archive, dir.path(), bad).is_err(),
                "versi seharusnya ditolak: {bad:?}"
            );
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn embedded_archive_matches_bundled_resources() {
        let dir = tempdir().unwrap();
        let extracted = ensure_embedded_resources_in(dir.path(), "embedded-test").unwrap();
        let rp = ResourcePaths::from_root(&extracted);
        assert!(
            rp.is_ready(),
            "resource hasil ekstraksi tidak lengkap di {}",
            extracted.display()
        );

        let bundled_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources");
        let mut expected = Vec::new();
        collect_all_files(&bundled_root, &bundled_root, &mut expected);
        assert!(!expected.is_empty());
        for relative in &expected {
            let from_source = fs::read(bundled_root.join(relative)).unwrap();
            let from_archive = fs::read(extracted.join(relative)).unwrap();
            assert_eq!(
                from_source, from_archive,
                "isi berbeda untuk {}",
                relative.display()
            );
        }
        let mut actual = Vec::new();
        collect_all_files(&extracted, &extracted, &mut actual);
        assert_eq!(actual.len(), expected.len());
    }
}
