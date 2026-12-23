#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // Proses hasil elevasi menunggu instance lama benar-benar berhenti sebelum
    // Tauri/single-instance diinisialisasi, sehingga tidak dianggap instance kedua.
    // Argumen lain seperti `--minimized` tetap terbaca dari baris perintah saat setup.
    let (wait_pid, _rest) =
        splitforti_lib::elevation::split_wait_pid_arg(std::env::args_os());
    if let Some(pid) = wait_pid {
        splitforti_lib::elevation::wait_for_process_exit(
            pid,
            splitforti_lib::elevation::WAIT_PARENT_TIMEOUT,
        );
    }
    splitforti_lib::run();
}
