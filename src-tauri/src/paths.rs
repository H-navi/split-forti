//! Lokasi berkas aplikasi dan resolusi resource sidecar OpenConnect.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const OPENCONNECT_DIR: &str = "openconnect";
pub const SCRIPTS_DIR: &str = "scripts";
pub const OPENCONNECT_EXE: &str = "openconnect.exe";
pub const WINTUN_DLL: &str = "wintun.dll";
pub const BASE_SCRIPT_NAME: &str = "vpnc-script-win.js";
pub const WRAPPER_SCRIPT_NAME: &str = "splitforti-script.js";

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
            runtime_dir: runtime_dir.clone(),
            routes_path: runtime_dir.join("active-routes.txt"),
            info_path: runtime_dir.join("active.info"),
            gateway_path: runtime_dir.join("active-gateway.txt"),
            config_dir,
        }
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

/// Cari direktori resource pertama yang siap.
///
/// Urutan: `SPLITFORTI_RESOURCES`, kandidat tambahan dari pemanggil (mis.
/// direktori resource Tauri), `resources/` di sebelah executable, direktori
/// resource saat kompilasi (mode pengembangan), lalu `resources/` dan
/// `src-tauri/resources/` relatif terhadap direktori kerja.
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
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources"));
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("resources"));
        candidates.push(cwd.join("src-tauri").join("resources"));
    }
    candidates
        .into_iter()
        .find(|dir| ResourcePaths::from_root(dir).is_ready())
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
}
