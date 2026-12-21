//! Operasi jaringan Windows: aturan NRPT (DNS Policy Table), pembersihan rute
//! host gateway, dan deteksi elevasi.
//!
//! Semua nilai yang masuk ke skrip PowerShell divalidasi lebih dulu dan dikutip
//! tunggal sehingga aman dari injeksi perintah.

use std::net::Ipv4Addr;
use std::process::Command;

use crate::allowlist::normalize_domain;
use crate::paths::apply_no_window;

pub const NRPT_COMMENT: &str = "SplitForti-Managed";

/// Abstraksi konfigurasi jaringan agar engine dapat diuji tanpa menyentuh
/// jaringan nyata.
pub trait NetworkConfigurator: Send + Sync {
    /// Terapkan aturan NRPT untuk `domains` dengan `dns_servers`.
    ///
    /// Domain kosong berarti membersihkan rule lama dan cache.
    fn apply_nrpt(&self, domains: &[String], dns_servers: &[String]) -> Result<(), String>;

    /// Hapus semua rule bertanda SplitForti dan bersihkan cache DNS.
    fn cleanup_nrpt(&self) -> Result<(), String>;

    /// Hapus rute host ke gateway VPN (best-effort, tanpa error).
    fn remove_gateway_route(&self, gateway_ip: &str);
}

/// Validasi namespace NRPT: domain exact `gitlab.example.com` atau suffix
/// berawalan titik `.example.com`. Mengembalikan bentuk Kanonik huruf kecil.
pub fn validate_nrpt_namespace(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Namespace NRPT kosong".into());
    }
    if trimmed.contains('*') {
        return Err(format!(
            "Namespace NRPT '{trimmed}' tidak boleh mengandung '*'; gunakan '.example.com' untuk suffix"
        ));
    }
    let (prefix, rest) = match trimmed.strip_prefix('.') {
        Some(rest) => (".", rest),
        None => ("", trimmed),
    };
    let normalized = normalize_domain(rest)
        .map_err(|e| format!("Namespace NRPT '{trimmed}' tidak valid: {e}"))?;
    Ok(format!("{prefix}{normalized}"))
}

fn escape_ps_single(value: &str) -> String {
    value.replace('\'', "''")
}

/// Bangun skrip PowerShell untuk menghapus semua rule milik SplitForti lalu
/// membersihkan cache DNS.
pub fn build_cleanup_nrpt_script() -> String {
    [
        "$ErrorActionPreference = 'Stop'".to_string(),
        format!("$managed = '{NRPT_COMMENT}'"),
        "Get-DnsClientNrptRule -ErrorAction SilentlyContinue |".to_string(),
        "  Where-Object { $_.Comment -eq $managed } |".to_string(),
        "  ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }"
            .to_string(),
        "Clear-DnsClientCache".to_string(),
    ]
    .join("\n")
}

/// Bangun skrip PowerShell sekali jalan: hapus rule lama → tambah rule baru →
/// bersihkan cache. Domain kosong menghasilkan skrip pembersihan.
pub fn build_apply_nrpt_script(domains: &[String], dns_servers: &[String]) -> Result<String, String> {
    let mut namespaces: Vec<String> = Vec::new();
    for raw in domains {
        let ns = validate_nrpt_namespace(raw)?;
        if !namespaces.contains(&ns) {
            namespaces.push(ns);
        }
    }
    if namespaces.is_empty() {
        return Ok(build_cleanup_nrpt_script());
    }

    if dns_servers.is_empty() {
        return Err(
            "Domain internal membutuhkan minimal satu DNS server IPv4 dari VPN, tetapi server tidak mengirim DNS"
                .into(),
        );
    }

    let mut dns: Vec<String> = Vec::new();
    for raw in dns_servers {
        let ip: Ipv4Addr = raw
            .trim()
            .parse()
            .map_err(|_| format!("DNS server NRPT '{raw}' bukan alamat IPv4 yang valid"))?;
        let s = ip.to_string();
        if !dns.contains(&s) {
            dns.push(s);
        }
    }
    let dns_list = dns
        .iter()
        .map(|ip| format!("'{}'", escape_ps_single(ip)))
        .collect::<Vec<_>>()
        .join(", ");

    let mut lines = vec![
        "$ErrorActionPreference = 'Stop'".to_string(),
        format!("$managed = '{NRPT_COMMENT}'"),
        "Get-DnsClientNrptRule -ErrorAction SilentlyContinue |".to_string(),
        "  Where-Object { $_.Comment -eq $managed } |".to_string(),
        "  ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }"
            .to_string(),
    ];
    for ns in &namespaces {
        lines.push(format!(
            "Add-DnsClientNrptRule -Namespace '{}' -NameServers {} -Comment $managed | Out-Null",
            escape_ps_single(ns),
            dns_list
        ));
    }
    lines.push("Clear-DnsClientCache".to_string());
    Ok(lines.join("\n"))
}

/// Pelaksana skrip PowerShell; diabstraksi untuk pengujian.
pub trait ScriptRunner: Send + Sync {
    fn run_powershell(&self, script: &str) -> Result<(), String>;
}

/// Pelaksana nyata: `powershell.exe -NoProfile -NonInteractive`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPowerShell;

impl ScriptRunner for SystemPowerShell {
    fn run_powershell(&self, script: &str) -> Result<(), String> {
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ]);
        apply_no_window(&mut cmd);
        let output = cmd
            .output()
            .map_err(|e| format!("gagal menjalankan powershell.exe: {e}"))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = [stderr.trim(), stdout.trim()]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("tanpa pesan kesalahan");
        let truncate: String = detail.chars().take(800).collect();
        Err(format!(
            "powershell.exe keluar dengan status {}: {truncate}",
            output.status
        ))
    }
}

/// Implementasi [`NetworkConfigurator`] untuk Windows memakai NRPT.
#[derive(Debug)]
pub struct WindowsNrpt<R = SystemPowerShell> {
    runner: R,
}

impl WindowsNrpt<SystemPowerShell> {
    pub fn new() -> Self {
        Self {
            runner: SystemPowerShell,
        }
    }
}

impl Default for WindowsNrpt<SystemPowerShell> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: ScriptRunner> WindowsNrpt<R> {
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }
}

impl<R: ScriptRunner> NetworkConfigurator for WindowsNrpt<R> {
    fn apply_nrpt(&self, domains: &[String], dns_servers: &[String]) -> Result<(), String> {
        let script = build_apply_nrpt_script(domains, dns_servers)?;
        self.runner
            .run_powershell(&script)
            .map_err(|e| format!("Gagal menerapkan aturan NRPT: {e}"))
    }

    fn cleanup_nrpt(&self) -> Result<(), String> {
        let script = build_cleanup_nrpt_script();
        self.runner
            .run_powershell(&script)
            .map_err(|e| format!("Gagal membersihkan aturan NRPT: {e}"))
    }

    fn remove_gateway_route(&self, gateway_ip: &str) {
        let Ok(ip) = gateway_ip.trim().parse::<Ipv4Addr>() else {
            return;
        };
        let mut cmd = Command::new("route.exe");
        cmd.args(["delete", &ip.to_string()]);
        apply_no_window(&mut cmd);
        // Best-effort: rute mungkin sudah hilang bersama adapter Wintun.
        let _ = cmd.output();
    }
}

/// Apakah proses berjalan dengan hak Administrator (UAC elevated)?
#[cfg(windows)]
pub fn is_elevated() -> bool {
    // SAFETY: IsUserAnAdmin tidak menerima pointer dan tidak memiliki prasyarat.
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct RecordingRunner {
        scripts: Arc<Mutex<Vec<String>>>,
        err: Option<String>,
    }

    impl RecordingRunner {
        fn ok() -> Self {
            Self {
                scripts: Arc::new(Mutex::new(Vec::new())),
                err: None,
            }
        }
        fn failing(msg: &str) -> Self {
            Self {
                scripts: Arc::new(Mutex::new(Vec::new())),
                err: Some(msg.to_string()),
            }
        }
        fn scripts(&self) -> Vec<String> {
            self.scripts.lock().unwrap().clone()
        }
    }

    impl ScriptRunner for RecordingRunner {
        fn run_powershell(&self, script: &str) -> Result<(), String> {
            self.scripts.lock().unwrap().push(script.to_string());
            match &self.err {
                Some(e) => Err(e.clone()),
                None => Ok(()),
            }
        }
    }

    #[test]
    fn apply_script_orders_delete_add_and_cache_flush() {
        let domains = vec![
            "gitlab.example.com".to_string(),
            ".example.com".to_string(),
            ".example.com".to_string(),
        ];
        let dns = vec![
            "10.1.8.28".to_string(),
            "10.1.8.29".to_string(),
            "10.1.8.28".to_string(),
        ];
        let script = build_apply_nrpt_script(&domains, &dns).unwrap();
        let delete_pos = script.find("Remove-DnsClientNrptRule").unwrap();
        let add1 = script
            .find("Add-DnsClientNrptRule -Namespace 'gitlab.example.com' -NameServers '10.1.8.28', '10.1.8.29' -Comment $managed")
            .unwrap();
        let add2 = script
            .find("Add-DnsClientNrptRule -Namespace '.example.com' -NameServers '10.1.8.28', '10.1.8.29' -Comment $managed")
            .unwrap();
        let cache_pos = script.find("Clear-DnsClientCache").unwrap();
        assert!(delete_pos < add1 && add1 < add2 && add2 < cache_pos, "{script}");
        assert!(script.contains("$ErrorActionPreference = 'Stop'"));
        assert!(script.contains("Where-Object { $_.Comment -eq $managed }"));
        assert_eq!(script.matches("Add-DnsClientNrptRule").count(), 2);
        assert_eq!(script.matches("10.1.8.28").count(), 2);
    }

    #[test]
    fn cleanup_script_removes_managed_rules_and_flushes_cache() {
        let script = build_cleanup_nrpt_script();
        assert!(script.contains("SplitForti-Managed"));
        assert!(script.find("Remove-DnsClientNrptRule").unwrap() < script.find("Clear-DnsClientCache").unwrap());
        assert!(!script.contains("Add-DnsClientNrptRule"));
    }

    #[test]
    fn empty_domains_apply_becomes_cleanup() {
        let script = build_apply_nrpt_script(&[], &["10.0.0.53".into()]).unwrap();
        assert_eq!(script, build_cleanup_nrpt_script());
    }

    #[test]
    fn domains_without_dns_is_error() {
        let err = build_apply_nrpt_script(&[".example.com".into()], &[]).unwrap_err();
        assert!(err.contains("DNS"), "{err}");
    }

    #[test]
    fn invalid_dns_or_namespace_rejected() {
        assert!(build_apply_nrpt_script(&[".example.com".into()], &["10.0.0.53".into(), "bad".into()]).is_err());
        assert!(build_apply_nrpt_script(&["bad domain".into()], &["10.0.0.53".into()]).is_err());
        assert!(build_apply_nrpt_script(&["*.example.com".into()], &["10.0.0.53".into()]).is_err());
        assert!(build_apply_nrpt_script(&[".".into()], &["10.0.0.53".into()]).is_err());
        assert!(build_apply_nrpt_script(&["evil'; Remove-Item C:\\; '".into()], &["10.0.0.53".into()]).is_err());
        assert!(build_apply_nrpt_script(&["example.com".into()], &["10.0.0.53'".into()]).is_err());
    }

    #[test]
    fn namespaces_are_normalized() {
        assert_eq!(validate_nrpt_namespace("GitLab.Example.com").unwrap(), "gitlab.example.com");
        assert_eq!(validate_nrpt_namespace(".Example.com").unwrap(), ".example.com");
        assert!(validate_nrpt_namespace("example.com.").is_ok());
        assert!(validate_nrpt_namespace("foo_bar.com").is_err());
    }

    #[test]
    fn windows_nrpt_runs_one_script_per_operation() {
        let runner = RecordingRunner::ok();
        let nrpt = WindowsNrpt::with_runner(runner.clone());
        nrpt.apply_nrpt(&[".example.com".into()], &["10.0.0.53".into()])
            .unwrap();
        nrpt.cleanup_nrpt().unwrap();
        let scripts = runner.scripts();
        assert_eq!(scripts.len(), 2);
        assert!(scripts[0].contains("Add-DnsClientNrptRule"));
        assert!(!scripts[1].contains("Add-DnsClientNrptRule"));
    }

    #[test]
    fn windows_nrpt_propagates_runner_error() {
        let runner = RecordingRunner::failing("akses ditolak");
        let nrpt = WindowsNrpt::with_runner(runner);
        let err = nrpt
            .apply_nrpt(&[".example.com".into()], &["10.0.0.53".into()])
            .unwrap_err();
        assert!(err.contains("NRPT"), "{err}");
        assert!(err.contains("akses ditolak"), "{err}");
        let err = nrpt.cleanup_nrpt().unwrap_err();
        assert!(err.contains("NRPT"), "{err}");

        // Validasi domain gagal sebelum runner dipanggil.
        let runner = RecordingRunner::ok();
        let nrpt = WindowsNrpt::with_runner(runner.clone());
        assert!(nrpt.apply_nrpt(&["bad domain".into()], &["10.0.0.53".into()]).is_err());
        assert!(runner.scripts().is_empty());
    }

    #[test]
    fn remove_gateway_route_ignores_non_ipv4() {
        let nrpt = WindowsNrpt::with_runner(RecordingRunner::ok());
        // Tidak boleh panik atau menjalankan route.exe untuk input non-IPv4.
        nrpt.remove_gateway_route("vpn.example.com");
        nrpt.remove_gateway_route("");
    }
}
