//! Bantuan elevasi Administrator saat aplikasi dibuka.
//!
//! Binary memakai manifest `asInvoker` agar dapat dibuka tanpa UAC terlebih
//! dahulu. UI lalu menampilkan konfirmasi; bila pengguna memilih
//! **Jalankan sebagai Administrator**, proses saat ini menjalankan ulang
//! executable lewat verb `runas` (memicu UAC) dengan argumen internal berisi
//! PID proses lama. Proses baru menunggu PID lama selesai sebelum inisialisasi
//! Tauri/single-instance sehingga tidak dianggap sebagai instance kedua.

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::time::Duration;

/// Argumen internal yang diteruskan ke proses hasil elevasi.
pub const WAIT_PID_FLAG: &str = "--elevate-wait-pid";

/// Lama maksimal proses hasil elevasi menunggu proses lama berhenti.
pub const WAIT_PARENT_TIMEOUT: Duration = Duration::from_secs(15);

/// Pisahkan `--elevate-wait-pid <pid>` dari argumen proses. Mengembalikan PID
/// yang ditunggu (bila ada) dan argumen lain tanpa flag internal tersebut.
pub fn split_wait_pid_arg<I>(args: I) -> (Option<u32>, Vec<OsString>)
where
    I: IntoIterator<Item = OsString>,
{
    let mut wait_pid = None;
    let mut rest = Vec::new();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if wait_pid.is_none() && arg == OsStr::new(WAIT_PID_FLAG) {
            if let Some(value) = iter.next() {
                if let Some(pid) = value
                    .to_str()
                    .and_then(|text| text.trim().parse::<u32>().ok())
                    .filter(|pid| *pid != 0)
                {
                    wait_pid = Some(pid);
                    continue;
                }
                rest.push(value);
            }
            continue;
        }
        rest.push(arg);
    }
    (wait_pid, rest)
}

/// Tunggu proses `pid` berhenti, maksimal `timeout`. Best-effort: bila proses
/// sudah tidak ada atau tidak dapat dibuka, fungsi langsung kembali.
pub fn wait_for_process_exit(pid: u32, timeout: Duration) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
        };

        // SAFETY: `OpenProcess` tidak memiliki prasyarat pointer; handle yang
        // valid ditutup setelah menunggu.
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if handle.is_null() {
                return;
            }
            let millis = timeout.as_millis().min(u32::MAX as u128) as u32;
            let _ = WaitForSingleObject(handle, millis);
            CloseHandle(handle);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, timeout);
    }
}

/// Pesan ramah untuk kode kegagalan `ShellExecuteW` (nilai kembalian <= 32).
pub fn shell_execute_error_message(code: isize) -> String {
    match code {
        5 | 1223 => {
            "Konfirmasi UAC dibatalkan atau akses ditolak. Klik \"Jalankan sebagai Administrator\" untuk mencoba lagi."
                .into()
        }
        2 => "Berkas aplikasi tidak ditemukan saat mencoba menjalankan ulang sebagai Administrator.".into(),
        0 => "Gagal menjalankan ulang sebagai Administrator (kode error tidak diketahui).".into(),
        other => format!("Gagal menjalankan ulang sebagai Administrator (kode {other})."),
    }
}

/// Jalankan ulang executable saat ini dengan hak Administrator lewat UAC.
///
/// Proses baru menerima `--elevate-wait-pid <pid-now>` agar menunggu proses
/// ini selesai sebelum memulai Tauri/single-instance.
pub fn relaunch_elevated() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Gagal menentukan lokasi aplikasi SplitForti: {e}"))?;
    let params = format!("{WAIT_PID_FLAG} {}", std::process::id());
    let cwd = std::env::current_dir().ok();
    shell_execute_runas(&exe, &params, cwd.as_deref())
}

#[cfg(windows)]
fn shell_execute_runas(exe: &Path, params: &str, cwd: Option<&Path>) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    let verb = wide(OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let parameters = wide(OsStr::new(params));
    let directory = cwd.map(|dir| wide(dir.as_os_str()));
    let directory_ptr = directory
        .as_ref()
        .map_or(std::ptr::null(), |value| value.as_ptr());

    // SAFETY: semua pointer string berakhir NUL dan hidup selama panggilan.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            parameters.as_ptr(),
            directory_ptr,
            SW_SHOWNORMAL,
        )
    };
    let code = result as isize;
    if code > 32 {
        Ok(())
    } else {
        Err(shell_execute_error_message(code))
    }
}

#[cfg(not(windows))]
fn shell_execute_runas(_exe: &Path, _params: &str, _cwd: Option<&Path>) -> Result<(), String> {
    Err("Konfirmasi hak Administrator hanya tersedia di Windows.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn split_wait_pid_arg_extracts_internal_flag() {
        let (pid, rest) = split_wait_pid_arg(args(&[
            "splitforti.exe",
            WAIT_PID_FLAG,
            "4321",
            "--lain",
        ]));
        assert_eq!(pid, Some(4321));
        assert_eq!(rest, args(&["splitforti.exe", "--lain"]));
    }

    #[test]
    fn split_wait_pid_arg_ignores_missing_or_invalid_pid() {
        let (pid, rest) = split_wait_pid_arg(args(&["splitforti.exe", "--foo"]));
        assert_eq!(pid, None);
        assert_eq!(rest, args(&["splitforti.exe", "--foo"]));

        let (pid, rest) = split_wait_pid_arg(args(&[
            "splitforti.exe",
            WAIT_PID_FLAG,
            "bukan-angka",
            WAIT_PID_FLAG,
            "0",
        ]));
        assert_eq!(pid, None);
        assert_eq!(rest, args(&["splitforti.exe", "bukan-angka", "0"]));
    }

    #[test]
    fn shell_execute_error_messages_are_clear() {
        for code in [5, 1223] {
            let message = shell_execute_error_message(code);
            assert!(message.contains("UAC"), "{message}");
            assert!(message.contains("Jalankan sebagai Administrator"), "{message}");
        }
        assert!(shell_execute_error_message(2).contains("tidak ditemukan"));
        assert!(shell_execute_error_message(0).contains("tidak diketahui"));
        assert!(shell_execute_error_message(31).contains("31"));
    }

    #[test]
    fn waiting_for_missing_process_returns_quickly() {
        let started = std::time::Instant::now();
        wait_for_process_exit(u32::MAX, Duration::from_millis(200));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
