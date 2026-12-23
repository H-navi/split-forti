//! Pemeriksaan diagnostik jaringan read-only dengan batas waktu eksplisit.
//!
//! Modul ini tidak pernah mengubah konfigurasi sistem: hanya membuka koneksi
//! TCP singkat, membaca status adapter/rute/NRPT lewat PowerShell read-only,
//! membaca registry proxy WinINET, menjalankan `netsh winhttp show proxy`, dan
//! membaca variabel environment. Setiap pemeriksaan dibatasi timeout dan tetap
//! menghasilkan laporan saat VPN terputus.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::allowlist::{self, AllowlistTarget, AllowlistTestResult};
use crate::diagnostics;
use crate::models::{AllowlistPreview, ConnectionPhase, VpnStatus};
use crate::paths;

pub const GATEWAY_TCP_TIMEOUT: Duration = Duration::from_secs(3);
pub const SYSTEM_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
pub const RESOLUTION_TIMEOUT: Duration = Duration::from_secs(3);
pub const PROXY_TIMEOUT: Duration = Duration::from_secs(3);

fn timeout_ms(duration: Duration) -> u64 {
    duration.as_millis() as u64
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

/// Hasil satu pemeriksaan jaringan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkCheck {
    /// `gateway_tcp`, `vpn_adapter`, `route_to_host`, `nrpt_dns`, `domain_resolution`.
    pub id: String,
    /// `ok`, `info`, `warning`, `error`, `timeout`, `skipped`, `unavailable`.
    pub status: String,
    /// Kode hasil yang dapat dipetakan UI ke teks EN/ID.
    pub code: String,
    pub target: String,
    pub timeout_ms: u64,
    pub duration_ms: u64,
    pub detail: String,
}

/// Satu sumber konfigurasi proxy sistem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEntry {
    /// `winhttp`, `wininet`, atau `env`.
    pub source: String,
    pub name: String,
    pub active: bool,
    pub server: Option<String>,
    pub bypass: Option<String>,
    pub auto_config: Option<String>,
    pub local: bool,
    pub code: String,
    pub detail: String,
}

/// Ringkasan pemeriksaan konflik proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyDiagnostics {
    pub status: String,
    pub summary_code: String,
    pub any_proxy: bool,
    pub local_proxy: bool,
    pub entries: Vec<ProxyEntry>,
    pub no_proxy: Option<String>,
    pub timeout_ms: u64,
    pub duration_ms: u64,
    pub detail: String,
}

/// Laporan lengkap panel diagnostik jaringan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDiagnosticsReport {
    pub generated_at_ms: u64,
    pub connection_phase: String,
    pub connected: bool,
    pub active_profile: Option<String>,
    pub gateway: Option<String>,
    pub target_input: Option<String>,
    pub target: Option<String>,
    pub target_kind: String,
    pub allowlist_test: Option<AllowlistTestResult>,
    pub checks: Vec<NetworkCheck>,
    pub proxy: ProxyDiagnostics,
    pub report_text: String,
}

/// Konteks snapshot state yang diperlukan untuk merakit laporan.
pub struct NetworkDiagnosticsContext<'a> {
    pub status: &'a VpnStatus,
    pub allowlist: &'a AllowlistPreview,
    pub gateway: Option<&'a str>,
    pub profile_name: Option<&'a str>,
}

struct ProcessOutput {
    stdout: String,
    stderr: String,
    success: bool,
    timed_out: bool,
    duration_ms: u64,
}

fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<ProcessOutput, String> {
    let started = Instant::now();
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    paths::apply_no_window(&mut command);
    let mut child = command
        .spawn()
        .map_err(|e| format!("failed to start {program}: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = stdout {
            let _ = pipe.read_to_end(&mut bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    });
    let stderr_reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = stderr {
            let _ = pipe.read_to_end(&mut bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    });

    let deadline = started + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                timed_out = true;
                break None;
            }
        }
    };
    let stdout_text = stdout_reader.join().unwrap_or_default();
    let stderr_text = stderr_reader.join().unwrap_or_default();
    Ok(ProcessOutput {
        stdout: stdout_text,
        stderr: stderr_text,
        success: !timed_out && status.map(|s| s.success()).unwrap_or(false),
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

enum ResolveFailure {
    Timeout,
    Failed(String),
}

fn resolve_host_with_timeout(host: &str, timeout: Duration) -> Result<Vec<IpAddr>, ResolveFailure> {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if trimmed.is_empty() {
        return Err(ResolveFailure::Failed("empty host".into()));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let host_owned = trimmed.to_string();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (host_owned.as_str(), 443u16)
            .to_socket_addrs()
            .map(|iter| {
                let mut ips: Vec<IpAddr> = Vec::new();
                for addr in iter {
                    if !ips.contains(&addr.ip()) {
                        ips.push(addr.ip());
                    }
                }
                ips
            })
            .map_err(|e| e.to_string());
        let _ = tx.send(result);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(ips)) if !ips.is_empty() => Ok(ips),
        Ok(Ok(_)) => Err(ResolveFailure::Failed("no addresses returned".into())),
        Ok(Err(error)) => Err(ResolveFailure::Failed(error)),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(ResolveFailure::Timeout),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(ResolveFailure::Failed("resolver thread stopped".into()))
        }
    }
}

/// Pisahkan `host:port` (mendukung `[ipv6]:port`). Mengembalikan `None` bila
/// format tidak valid.
pub fn split_host_port(value: &str) -> Option<(String, u16)> {
    let raw = value.trim();
    if raw.is_empty() {
        return None;
    }
    let (host, port_text) = if let Some(rest) = raw.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        (host, port)
    } else if raw.matches(':').count() == 1 {
        let (host, port) = raw.rsplit_once(':')?;
        (host, port)
    } else {
        return None;
    };
    if host.is_empty() || port_text.is_empty() || !port_text.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_text.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

fn parse_gateway_host_port(gateway: &str) -> Option<(String, u16)> {
    if let Some(parsed) = split_host_port(gateway) {
        return Some(parsed);
    }
    let trimmed = gateway
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if trimmed.is_empty() {
        None
    } else {
        Some((trimmed.to_string(), 443))
    }
}

fn make_check(
    id: &str,
    status: &str,
    code: &str,
    target: &str,
    timeout: Duration,
    started: Instant,
    detail: String,
) -> NetworkCheck {
    NetworkCheck {
        id: id.to_string(),
        status: status.to_string(),
        code: code.to_string(),
        target: target.to_string(),
        timeout_ms: timeout_ms(timeout),
        duration_ms: started.elapsed().as_millis() as u64,
        detail,
    }
}

/// Periksa konektivitas TCP ke gateway (host:port) dengan timeout total.
pub fn check_gateway_tcp(gateway: Option<&str>) -> NetworkCheck {
    let started = Instant::now();
    let timeout = GATEWAY_TCP_TIMEOUT;
    let Some(raw_gateway) = gateway.map(str::trim).filter(|value| !value.is_empty()) else {
        return make_check(
            "gateway_tcp",
            "skipped",
            "not_configured",
            "",
            timeout,
            started,
            "No active or last profile gateway is configured.".into(),
        );
    };
    let Some((host, port)) = parse_gateway_host_port(raw_gateway) else {
        return make_check(
            "gateway_tcp",
            "error",
            "invalid_gateway",
            raw_gateway,
            timeout,
            started,
            format!("Gateway '{raw_gateway}' is not a valid host:port."),
        );
    };
    let target = raw_gateway.to_string();
    let deadline = started + timeout;

    let ips = match resolve_host_with_timeout(&host, timeout) {
        Ok(ips) => ips,
        Err(ResolveFailure::Timeout) => {
            return make_check(
                "gateway_tcp",
                "timeout",
                "timeout",
                &target,
                timeout,
                started,
                format!(
                    "Gateway host '{host}' did not resolve within {} ms.",
                    timeout_ms(timeout)
                ),
            );
        }
        Err(ResolveFailure::Failed(error)) => {
            return make_check(
                "gateway_tcp",
                "error",
                "resolution_failed",
                &target,
                timeout,
                started,
                format!("Could not resolve gateway host '{host}': {error}"),
            );
        }
    };

    let mut last_error = String::new();
    for ip in ips {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return make_check(
                "gateway_tcp",
                "timeout",
                "timeout",
                &target,
                timeout,
                started,
                format!(
                    "TCP connection to {target} timed out after {} ms.",
                    timeout_ms(timeout)
                ),
            );
        }
        let addr = SocketAddr::new(ip, port);
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(stream) => {
                drop(stream);
                return make_check(
                    "gateway_tcp",
                    "ok",
                    "connected",
                    &target,
                    timeout,
                    started,
                    format!(
                        "TCP connection to {addr} established in {} ms.",
                        started.elapsed().as_millis()
                    ),
                );
            }
            Err(error) => {
                let timed_out = matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                );
                last_error = error.to_string();
                if timed_out || Instant::now() >= deadline {
                    return make_check(
                        "gateway_tcp",
                        "timeout",
                        "timeout",
                        &target,
                        timeout,
                        started,
                        format!(
                            "TCP connection to {addr} timed out after {} ms.",
                            timeout_ms(timeout)
                        ),
                    );
                }
            }
        }
    }

    make_check(
        "gateway_tcp",
        "error",
        "connection_failed",
        &target,
        timeout,
        started,
        format!("TCP connection to {target} failed: {last_error}"),
    )
}

/// Skrip PowerShell read-only untuk status adapter VPN dan aturan NRPT.
pub fn network_probe_script() -> &'static str {
    r#"$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
'###ADAPTER###'
Get-NetAdapter | Where-Object { $_.Name -like '*SplitForti*' -or $_.InterfaceDescription -like '*Wintun*' } | Sort-Object ifIndex | Select-Object -First 5 | ForEach-Object {
  Write-Output ('ROW|{0}|{1}|{2}|{3}' -f $_.Name, $_.Status, $_.InterfaceDescription, $_.ifIndex)
}
'###NRPT###'
Get-DnsClientNrptRule | Select-Object -First 100 | ForEach-Object {
  $ns = ($_.Namespace -join ';')
  $srv = ($_.NameServers -join ',')
  Write-Output ('ROW|{0}|{1}|{2}' -f $ns, $srv, [string]$_.Comment)
}
"#
}

fn route_probe_script(ip: Ipv4Addr) -> String {
    r#"$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$target = '__TARGET__'
$rows = @(Find-NetRoute -RemoteIPAddress $target -AddressFamily IPv4 -ErrorAction SilentlyContinue)
foreach ($r in $rows) {
  $dest = [string]$r.DestinationPrefix
  $alias = [string]$r.InterfaceAlias
  $next = [string]$r.NextHop
  $metric = [string]$r.RouteMetric
  Write-Output ('ROW|{0}|{1}|{2}|{3}' -f $dest, $alias, $next, $metric)
}
"#
    .replace("__TARGET__", &ip.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct AdapterRow {
    name: String,
    status: String,
    description: String,
    if_index: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct NrptRow {
    namespace: String,
    servers: String,
    comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ProbeSections {
    adapter: Vec<AdapterRow>,
    nrpt: Vec<NrptRow>,
}

fn parse_probe_sections(output: &str) -> ProbeSections {
    let mut sections = ProbeSections::default();
    let mut current = "";
    for line in output.lines() {
        match line.trim() {
            "###ADAPTER###" => {
                current = "adapter";
                continue;
            }
            "###NRPT###" => {
                current = "nrpt";
                continue;
            }
            _ => {}
        }
        let Some(rest) = line.trim().strip_prefix("ROW|") else {
            continue;
        };
        match current {
            "adapter" => {
                let parts: Vec<&str> = rest.splitn(4, '|').collect();
                if parts.len() == 4 {
                    sections.adapter.push(AdapterRow {
                        name: parts[0].to_string(),
                        status: parts[1].to_string(),
                        description: parts[2].to_string(),
                        if_index: parts[3].to_string(),
                    });
                }
            }
            "nrpt" => {
                let parts: Vec<&str> = rest.splitn(3, '|').collect();
                if parts.len() == 3 {
                    sections.nrpt.push(NrptRow {
                        namespace: parts[0].to_string(),
                        servers: parts[1].to_string(),
                        comment: parts[2].to_string(),
                    });
                }
            }
            _ => {}
        }
    }
    sections
}

struct ProbeOutcome {
    output: Option<String>,
    status: String,
    code: String,
    detail: String,
    duration_ms: u64,
}

fn run_network_probe() -> ProbeOutcome {
    #[cfg(not(windows))]
    {
        return ProbeOutcome {
            output: None,
            status: "unavailable".into(),
            code: "unavailable".into(),
            detail: "Windows adapter/NRPT probe is only available on Windows.".into(),
            duration_ms: 0,
        };
    }

    #[cfg(windows)]
    {
        let timeout = SYSTEM_CHECK_TIMEOUT;
        match run_command_with_timeout(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                network_probe_script(),
            ],
            timeout,
        ) {
            Err(error) => ProbeOutcome {
                output: None,
                status: "error".into(),
                code: "probe_failed".into(),
                detail: format!("Failed to start Windows network probe: {error}"),
                duration_ms: 0,
            },
            Ok(process) if process.timed_out => ProbeOutcome {
                output: None,
                status: "timeout".into(),
                code: "timeout".into(),
                detail: format!(
                    "Windows adapter/NRPT probe did not finish within {} ms.",
                    timeout_ms(timeout)
                ),
                duration_ms: process.duration_ms,
            },
            Ok(process) => {
                let stdout = process.stdout;
                if !process.success && stdout.trim().is_empty() {
                    let stderr = diagnostics::redact_text(process.stderr.trim()).text;
                    ProbeOutcome {
                        output: None,
                        status: "error".into(),
                        code: "probe_failed".into(),
                        detail: format!("Windows adapter/NRPT probe failed: {stderr}"),
                        duration_ms: process.duration_ms,
                    }
                } else {
                    ProbeOutcome {
                        output: Some(stdout),
                        status: "ok".into(),
                        code: String::new(),
                        detail: String::new(),
                        duration_ms: process.duration_ms,
                    }
                }
            }
        }
    }
}

fn failed_probe_check(id: &str, target: &str, probe: &ProbeOutcome) -> NetworkCheck {
    NetworkCheck {
        id: id.to_string(),
        status: probe.status.clone(),
        code: probe.code.clone(),
        target: target.to_string(),
        timeout_ms: timeout_ms(SYSTEM_CHECK_TIMEOUT),
        duration_ms: probe.duration_ms,
        detail: probe.detail.clone(),
    }
}

fn build_adapter_check(
    probe: &ProbeOutcome,
    connected: bool,
    status_interface: Option<&str>,
) -> NetworkCheck {
    let expected = status_interface
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("SplitFortiVPN");
    let Some(output) = probe.output.as_deref() else {
        return failed_probe_check("vpn_adapter", expected, probe);
    };
    let sections = parse_probe_sections(output);
    if sections.adapter.is_empty() {
        let (status, code, detail) = if connected {
            (
                "warning",
                "adapter_missing_connected",
                "No SplitForti/Wintun adapter found while connection phase is connected.".to_string(),
            )
        } else {
            (
                "info",
                "adapter_not_found",
                "No SplitForti/Wintun adapter present (normal while VPN is disconnected)."
                    .to_string(),
            )
        };
        return NetworkCheck {
            id: "vpn_adapter".into(),
            status: status.into(),
            code: code.into(),
            target: expected.into(),
            timeout_ms: timeout_ms(SYSTEM_CHECK_TIMEOUT),
            duration_ms: probe.duration_ms,
            detail,
        };
    }
    let preferred = sections
        .adapter
        .iter()
        .find(|row| {
            row.name.eq_ignore_ascii_case(expected)
                || row.name.to_ascii_lowercase().contains("splitforti")
                || row.description.to_ascii_lowercase().contains("wintun")
        })
        .unwrap_or(&sections.adapter[0]);
    let up = preferred.status.eq_ignore_ascii_case("up");
    let (status, code) = if up {
        ("ok", "adapter_up")
    } else {
        ("warning", "adapter_down")
    };
    let detail = format!(
        "Adapter '{}' is {} ({}, ifIndex {}).",
        preferred.name, preferred.status, preferred.description, preferred.if_index
    );
    NetworkCheck {
        id: "vpn_adapter".into(),
        status: status.into(),
        code: code.into(),
        target: preferred.name.clone(),
        timeout_ms: timeout_ms(SYSTEM_CHECK_TIMEOUT),
        duration_ms: probe.duration_ms,
        detail,
    }
}

fn namespace_covers(rule_namespace: &str, expected: &str) -> bool {
    let rule = rule_namespace.trim().to_ascii_lowercase();
    let expected = expected.trim().to_ascii_lowercase();
    if rule.is_empty() || expected.is_empty() {
        return false;
    }
    if let Some(suffix) = rule.strip_prefix('.') {
        let target_host = expected.strip_prefix('.').unwrap_or(&expected);
        target_host == suffix || target_host.ends_with(&format!(".{suffix}"))
    } else {
        !expected.starts_with('.') && rule == expected
    }
}

fn summarize_nrpt_rules(rules: &[NrptRow]) -> String {
    let mut parts: Vec<String> = rules
        .iter()
        .take(8)
        .map(|row| {
            let servers = if row.servers.trim().is_empty() {
                "(no servers)"
            } else {
                row.servers.trim()
            };
            format!("{} -> {}", row.namespace.trim(), servers)
        })
        .collect();
    if rules.len() > 8 {
        parts.push(format!("... (+{} more)", rules.len() - 8));
    }
    parts.join("; ")
}

fn build_nrpt_check(
    probe: &ProbeOutcome,
    allowlist: &AllowlistPreview,
    connected: bool,
    status_domains: &[String],
    status_dns: &[String],
) -> NetworkCheck {
    let expected: Vec<String> = match allowlist::connect_allowlist(allowlist) {
        Ok(effective) => effective.domains,
        Err(_) => status_domains.to_vec(),
    };
    let target = expected.join(", ");
    let Some(output) = probe.output.as_deref() else {
        return failed_probe_check("nrpt_dns", &target, probe);
    };
    let sections = parse_probe_sections(output);
    let rules = sections.nrpt;
    let dns_suffix = if status_dns.is_empty() {
        String::new()
    } else {
        format!(" Engine DNS: {}.", status_dns.join(", "))
    };

    if rules.is_empty() {
        let (status, code, detail) = if expected.is_empty() {
            (
                "ok",
                "nrpt_none",
                format!("No NRPT rules configured; allowlist has no internal domains.{dns_suffix}"),
            )
        } else if !connected {
            (
                "info",
                "nrpt_none",
                format!(
                    "No NRPT rules configured (expected while VPN is disconnected); allowlist defines {} internal domain(s).{dns_suffix}",
                    expected.len()
                ),
            )
        } else {
            (
                "warning",
                "nrpt_missing_allowlist",
                format!(
                    "Allowlist defines {} internal domain(s) but no NRPT rules are active.{dns_suffix}",
                    expected.len()
                ),
            )
        };
        return NetworkCheck {
            id: "nrpt_dns".into(),
            status: status.into(),
            code: code.into(),
            target,
            timeout_ms: timeout_ms(SYSTEM_CHECK_TIMEOUT),
            duration_ms: probe.duration_ms,
            detail,
        };
    }

    let covered = expected
        .iter()
        .filter(|domain| rules.iter().any(|row| namespace_covers(&row.namespace, domain)))
        .count();
    let rules_summary = summarize_nrpt_rules(&rules);
    let partial = !expected.is_empty() && covered < expected.len();
    let (status, code) = if partial {
        ("warning", "nrpt_partial")
    } else {
        ("ok", "nrpt_rules")
    };
    let detail = if expected.is_empty() {
        format!(
            "{} NRPT rule(s) active (allowlist has no internal domains). Rules: {rules_summary}.{dns_suffix}",
            rules.len()
        )
    } else {
        format!(
            "{} NRPT rule(s) active; {}/{} allowlist domains covered. Rules: {rules_summary}.{dns_suffix}",
            rules.len(),
            covered,
            expected.len()
        )
    };
    NetworkCheck {
        id: "nrpt_dns".into(),
        status: status.into(),
        code: code.into(),
        target,
        timeout_ms: timeout_ms(SYSTEM_CHECK_TIMEOUT),
        duration_ms: probe.duration_ms,
        detail,
    }
}

fn resolve_target_check(
    host: Option<&str>,
    invalid_error: Option<&str>,
) -> (NetworkCheck, Vec<IpAddr>) {
    let started = Instant::now();
    let timeout = RESOLUTION_TIMEOUT;
    if let Some(error) = invalid_error {
        return (
            make_check(
                "domain_resolution",
                "skipped",
                "invalid_target",
                "",
                timeout,
                started,
                format!("Target is not valid: {error}"),
            ),
            Vec::new(),
        );
    }
    let Some(host) = host.map(str::trim).filter(|value| !value.is_empty()) else {
        return (
            make_check(
                "domain_resolution",
                "skipped",
                "no_target",
                "",
                timeout,
                started,
                "No target or gateway host is available for DNS resolution.".into(),
            ),
            Vec::new(),
        );
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return (
            make_check(
                "domain_resolution",
                "ok",
                "ip_literal",
                host,
                timeout,
                started,
                format!("{host} is an IP literal; no DNS lookup needed."),
            ),
            vec![ip],
        );
    }
    match resolve_host_with_timeout(host, timeout) {
        Ok(ips) => {
            let text = ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let elapsed = started.elapsed().as_millis();
            (
                make_check(
                    "domain_resolution",
                    "ok",
                    "resolved",
                    host,
                    timeout,
                    started,
                    format!("Resolved {host} to {text} in {elapsed} ms."),
                ),
                ips,
            )
        }
        Err(ResolveFailure::Timeout) => (
            make_check(
                "domain_resolution",
                "timeout",
                "timeout",
                host,
                timeout,
                started,
                format!(
                    "DNS resolution for {host} did not finish within {} ms.",
                    timeout_ms(timeout)
                ),
            ),
            Vec::new(),
        ),
        Err(ResolveFailure::Failed(error)) => (
            make_check(
                "domain_resolution",
                "error",
                "resolution_failed",
                host,
                timeout,
                started,
                format!("DNS resolution for {host} failed: {error}"),
            ),
            Vec::new(),
        ),
    }
}

fn check_route_to_host(
    ipv4: Option<Ipv4Addr>,
    status_interface: Option<&str>,
    skip_code: &str,
    skip_detail: &str,
) -> NetworkCheck {
    let started = Instant::now();
    let timeout = SYSTEM_CHECK_TIMEOUT;
    let Some(ip) = ipv4 else {
        return make_check(
            "route_to_host",
            "skipped",
            skip_code,
            "",
            timeout,
            started,
            skip_detail.to_string(),
        );
    };
    let target = ip.to_string();
    #[cfg(not(windows))]
    {
        let _ = status_interface;
        make_check(
            "route_to_host",
            "unavailable",
            "unavailable",
            &target,
            timeout,
            started,
            "Route lookup is only available on Windows.".into(),
        )
    }

    #[cfg(windows)]
    {
        let script = route_probe_script(ip);
        let process = match run_command_with_timeout(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &script,
            ],
            timeout,
        ) {
            Ok(process) => process,
            Err(error) => {
                return make_check(
                    "route_to_host",
                    "error",
                    "probe_failed",
                    &target,
                    timeout,
                    started,
                    format!("Failed to start route lookup: {error}"),
                );
            }
        };
        if process.timed_out {
            return make_check(
                "route_to_host",
                "timeout",
                "timeout",
                &target,
                timeout,
                started,
                format!(
                    "Route lookup for {ip} did not finish within {} ms.",
                    timeout_ms(timeout)
                ),
            );
        }
        if !process.success && process.stdout.trim().is_empty() {
            let stderr = diagnostics::redact_text(process.stderr.trim()).text;
            return make_check(
                "route_to_host",
                "error",
                "probe_failed",
                &target,
                timeout,
                started,
                format!("Route lookup failed: {stderr}"),
            );
        }
        let mut found: Option<(String, String, String, String)> = None;
        for line in process.stdout.lines() {
            let Some(rest) = line.trim().strip_prefix("ROW|") else {
                continue;
            };
            let parts: Vec<&str> = rest.splitn(4, '|').collect();
            if parts.len() == 4
                && !parts[0].trim().is_empty()
                && !parts[1].trim().is_empty()
                && found.is_none()
            {
                found = Some((
                    parts[0].trim().to_string(),
                    parts[1].trim().to_string(),
                    parts[2].trim().to_string(),
                    parts[3].trim().to_string(),
                ));
            }
        }
        let Some((destination, alias, next_hop, metric)) = found else {
            return make_check(
                "route_to_host",
                "warning",
                "route_not_found",
                &target,
                timeout,
                started,
                format!("No IPv4 route found for {ip}."),
            );
        };
        let alias_lower = alias.to_ascii_lowercase();
        let vpn_interface = alias_lower.contains("splitforti")
            || alias_lower.contains("wintun")
            || status_interface
                .map(|name| name.trim().eq_ignore_ascii_case(alias.trim()))
                .unwrap_or(false);
        let next_hop_text = if next_hop.is_empty() {
            "on-link"
        } else {
            &next_hop
        };
        let metric_text = if metric.is_empty() { "?" } else { &metric };
        let (code, detail) = if vpn_interface {
            (
                "route_vpn",
                format!(
                    "Route {destination} via VPN interface '{alias}', next hop {next_hop_text}, metric {metric_text}."
                ),
            )
        } else {
            (
                "route_physical",
                format!(
                    "Route {destination} via interface '{alias}', next hop {next_hop_text}, metric {metric_text} (not the VPN interface)."
                ),
            )
        };
        make_check(
            "route_to_host",
            "ok",
            code,
            &target,
            timeout,
            started,
            detail,
        )
    }
}

fn redact_url_userinfo(text: &str) -> String {
    let Some(scheme_end) = text.find("://") else {
        return text.to_string();
    };
    let auth_start = scheme_end + 3;
    let rest = &text[auth_start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let Some(at_rel) = rest[..authority_end].rfind('@') else {
        return text.to_string();
    };
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..auth_start]);
    out.push_str("[REDACTED]");
    out.push_str(&rest[at_rel..]);
    out
}

/// Redaksi nilai proxy: kredensial userinfo dan parameter sensitif disembunyikan,
/// host/port tetap terlihat untuk diagnosis.
pub fn redact_proxy_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let redacted = if trimmed.contains("://") {
        redact_url_userinfo(trimmed)
    } else if trimmed.contains(';') || trimmed.contains('=') {
        trimmed
            .split(';')
            .map(|segment| {
                if let Some((label, value)) = segment.split_once('=') {
                    format!("{}={}", label, redact_proxy_value(value))
                } else {
                    redact_proxy_value(segment)
                }
            })
            .collect::<Vec<_>>()
            .join(";")
    } else if let Some(at_rel) = trimmed.rfind('@') {
        format!("[REDACTED]{}", &trimmed[at_rel..])
    } else {
        trimmed.to_string()
    };
    diagnostics::redact_text(&redacted).text
}

fn proxy_value_hosts(value: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for raw_segment in value.split([';', ',']) {
        let segment = raw_segment.trim();
        if segment.is_empty() {
            continue;
        }
        let mut candidate = segment;
        if let Some((label, rest)) = segment.split_once('=') {
            if !label.is_empty() && !label.contains('.') && !label.contains(':') {
                candidate = rest.trim();
            }
        }
        if candidate.contains("://") {
            if let Ok(url) = url::Url::parse(candidate) {
                if let Some(host) = url.host_str() {
                    hosts.push(host.to_string());
                    continue;
                }
            }
            if let Some((_, rest)) = candidate.split_once("://") {
                candidate = rest;
            }
        }
        let without_auth = candidate
            .rsplit_once('@')
            .map(|(_, rest)| rest)
            .unwrap_or(candidate);
        let authority = without_auth
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(without_auth)
            .trim();
        if authority.is_empty() {
            continue;
        }
        if let Some(rest) = authority.strip_prefix('[') {
            if let Some((host, _)) = rest.split_once(']') {
                if !host.is_empty() {
                    hosts.push(host.to_string());
                }
                continue;
            }
        }
        let host = if authority.matches(':').count() == 1 {
            let (host, port) = authority.rsplit_once(':').unwrap();
            if !host.is_empty() && (port.is_empty() || port.chars().all(|c| c.is_ascii_digit()))
            {
                host
            } else {
                authority
            }
        } else {
            authority
        };
        if !host.is_empty() {
            hosts.push(host.to_string());
        }
    }
    hosts
}

fn host_is_local(host: &str) -> bool {
    let normalized = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        return true;
    }
    normalized
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback() || ip.is_unspecified())
        .unwrap_or(false)
}

fn proxy_value_has_local_host(value: &str) -> bool {
    proxy_value_hosts(value).iter().any(|host| host_is_local(host))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct WinHttpParsed {
    direct: bool,
    server: Option<String>,
    bypass: Option<String>,
}

fn split_label_value(line: &str) -> Option<(&str, &str)> {
    let (label, value) = line.split_once(':')?;
    Some((label.trim(), value.trim()))
}

fn parse_winhttp_proxy(output: &str) -> WinHttpParsed {
    let mut parsed = WinHttpParsed::default();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("direct access")
            || lower.contains("akses langsung")
            || lower.contains("no proxy server")
            || lower.contains("tidak ada server proxy")
        {
            parsed.direct = true;
        }
        if lower.contains("proxy server") || lower.contains("server proxy") {
            if let Some((_, value)) = split_label_value(trimmed) {
                if !value.is_empty() {
                    parsed.server = Some(value.to_string());
                }
            }
        }
        if lower.contains("bypass") || lower.contains("lewati") || lower.contains("kecuali") {
            if let Some((_, value)) = split_label_value(trimmed) {
                if !value.is_empty() {
                    parsed.bypass = Some(value.to_string());
                }
            }
        }
    }
    parsed
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct WinInetSettings {
    proxy_enable: bool,
    proxy_server: Option<String>,
    auto_config_url: Option<String>,
    proxy_override: Option<String>,
}

#[cfg(windows)]
fn read_wininet_proxy() -> Result<WinInetSettings, String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    };

    fn wide(value: &std::ffi::OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    unsafe fn query_string(key: HKEY, name: &str) -> Option<String> {
        let name_wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut value_type: u32 = 0;
        let mut size: u32 = 0;
        let status = RegQueryValueExW(
            key,
            name_wide.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut size,
        );
        if status != ERROR_SUCCESS || size == 0 {
            return None;
        }
        if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
            return None;
        }
        let mut buffer = vec![0u8; size as usize];
        let status = RegQueryValueExW(
            key,
            name_wide.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            buffer.as_mut_ptr(),
            &mut size,
        );
        if status != ERROR_SUCCESS {
            return None;
        }
        let units: Vec<u16> = buffer
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .take_while(|unit| *unit != 0)
            .collect();
        Some(String::from_utf16_lossy(&units))
    }

    unsafe fn query_dword(key: HKEY, name: &str) -> Option<u32> {
        let name_wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut value_type: u32 = 0;
        let mut data: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let status = RegQueryValueExW(
            key,
            name_wide.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            &mut data as *mut u32 as *mut u8,
            &mut size,
        );
        if status == ERROR_SUCCESS && value_type == REG_DWORD && size >= 4 {
            Some(data)
        } else {
            None
        }
    }

    let subkey_wide = wide(std::ffi::OsStr::new(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
    ));
    let mut key: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_wide.as_ptr(),
            0,
            KEY_READ,
            &mut key,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(WinInetSettings::default());
    }
    if status != ERROR_SUCCESS {
        return Err(format!(
            "Could not open WinINET proxy registry key (code {status})"
        ));
    }
    let settings = unsafe {
        let proxy_enable = query_dword(key, "ProxyEnable").unwrap_or(0) != 0;
        let proxy_server = query_string(key, "ProxyServer")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let auto_config_url = query_string(key, "AutoConfigURL")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let proxy_override = query_string(key, "ProxyOverride")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        WinInetSettings {
            proxy_enable,
            proxy_server,
            auto_config_url,
            proxy_override,
        }
    };
    let close = unsafe { RegCloseKey(key) };
    if close != ERROR_SUCCESS {
        return Err(format!("Could not close WinINET proxy registry key (code {close})"));
    }
    Ok(settings)
}

#[cfg(not(windows))]
fn read_wininet_proxy() -> Result<WinInetSettings, String> {
    Err("WinINET proxy check is only available on Windows".into())
}

fn winhttp_entry() -> ProxyEntry {
    #[cfg(not(windows))]
    {
        return ProxyEntry {
            source: "winhttp".into(),
            name: "WinHTTP".into(),
            active: false,
            server: None,
            bypass: None,
            auto_config: None,
            local: false,
            code: "unavailable".into(),
            detail: "WinHTTP proxy check is only available on Windows.".into(),
        };
    }

    #[cfg(windows)]
    {
        let timeout = PROXY_TIMEOUT;
        match run_command_with_timeout("netsh", &["winhttp", "show", "proxy"], timeout) {
            Err(error) => ProxyEntry {
                source: "winhttp".into(),
                name: "WinHTTP".into(),
                active: false,
                server: None,
                bypass: None,
                auto_config: None,
                local: false,
                code: "error".into(),
                detail: format!("Failed to run netsh winhttp show proxy: {error}"),
            },
            Ok(process) if process.timed_out => ProxyEntry {
                source: "winhttp".into(),
                name: "WinHTTP".into(),
                active: false,
                server: None,
                bypass: None,
                auto_config: None,
                local: false,
                code: "timeout".into(),
                detail: format!(
                    "netsh winhttp show proxy did not finish within {} ms.",
                    timeout_ms(timeout)
                ),
            },
            Ok(process) => {
                let combined = if process.stdout.trim().is_empty() {
                    process.stderr.clone()
                } else {
                    process.stdout.clone()
                };
                let parsed = parse_winhttp_proxy(&combined);
                if let Some(server) = parsed.server.as_deref().filter(|value| !value.is_empty()) {
                    let server = redact_proxy_value(server);
                    let bypass = parsed
                        .bypass
                        .as_deref()
                        .filter(|value| !value.is_empty())
                        .map(redact_proxy_value);
                    let local = proxy_value_has_local_host(
                        parsed.server.as_deref().unwrap_or_default(),
                    );
                    return ProxyEntry {
                        source: "winhttp".into(),
                        name: "WinHTTP".into(),
                        active: true,
                        detail: format!("WinHTTP proxy server: {server}."),
                        server: Some(server),
                        bypass,
                        auto_config: None,
                        local,
                        code: "configured".into(),
                    };
                }
                if parsed.direct {
                    return ProxyEntry {
                        source: "winhttp".into(),
                        name: "WinHTTP".into(),
                        active: false,
                        server: None,
                        bypass: None,
                        auto_config: None,
                        local: false,
                        code: "direct".into(),
                        detail: "WinHTTP is set to direct access (no proxy server).".into(),
                    };
                }
                if !process.success {
                    let text = diagnostics::redact_text(combined.trim()).text;
                    return ProxyEntry {
                        source: "winhttp".into(),
                        name: "WinHTTP".into(),
                        active: false,
                        server: None,
                        bypass: None,
                        auto_config: None,
                        local: false,
                        code: "error".into(),
                        detail: format!("netsh winhttp show proxy failed: {text}"),
                    };
                }
                ProxyEntry {
                    source: "winhttp".into(),
                    name: "WinHTTP".into(),
                    active: false,
                    server: None,
                    bypass: None,
                    auto_config: None,
                    local: false,
                    code: "error".into(),
                    detail: "Could not determine WinHTTP proxy configuration.".into(),
                }
            }
        }
    }
}

fn wininet_entry() -> ProxyEntry {
    #[cfg(not(windows))]
    {
        return ProxyEntry {
            source: "wininet".into(),
            name: "WinINET (Windows user proxy)".into(),
            active: false,
            server: None,
            bypass: None,
            auto_config: None,
            local: false,
            code: "unavailable".into(),
            detail: "WinINET proxy check is only available on Windows.".into(),
        };
    }

    #[cfg(windows)]
    {
        match read_wininet_proxy() {
            Err(error) => ProxyEntry {
                source: "wininet".into(),
                name: "WinINET (Windows user proxy)".into(),
                active: false,
                server: None,
                bypass: None,
                auto_config: None,
                local: false,
                code: "error".into(),
                detail: error,
            },
            Ok(settings) => {
                let has_server = settings
                    .proxy_server
                    .as_deref()
                    .map(|value| !value.trim().is_empty())
                    .unwrap_or(false);
                let has_pac = settings.auto_config_url.is_some();
                let bypass = settings
                    .proxy_override
                    .as_deref()
                    .map(redact_proxy_value)
                    .filter(|value| !value.is_empty());
                if (settings.proxy_enable && has_server) || has_pac {
                    let server = if settings.proxy_enable && has_server {
                        settings
                            .proxy_server
                            .as_deref()
                            .map(redact_proxy_value)
                            .filter(|value| !value.is_empty())
                    } else {
                        None
                    };
                    let auto_config = settings
                        .auto_config_url
                        .as_deref()
                        .map(redact_proxy_value)
                        .filter(|value| !value.is_empty());
                    let local = settings
                        .proxy_server
                        .as_deref()
                        .map(proxy_value_has_local_host)
                        .unwrap_or(false)
                        || settings
                            .auto_config_url
                            .as_deref()
                            .map(proxy_value_has_local_host)
                            .unwrap_or(false);
                    let mut parts = Vec::new();
                    if let Some(server) = &server {
                        parts.push(format!("proxy server: {server}"));
                    }
                    if let Some(pac) = &auto_config {
                        parts.push(format!("PAC URL: {pac}"));
                    }
                    if let Some(bypass) = &bypass {
                        parts.push(format!("bypass: {bypass}"));
                    }
                    return ProxyEntry {
                        source: "wininet".into(),
                        name: "WinINET (Windows user proxy)".into(),
                        active: true,
                        detail: format!("WinINET user proxy configured ({}).", parts.join("; ")),
                        server,
                        bypass,
                        auto_config,
                        local,
                        code: "configured".into(),
                    };
                }
                if settings.proxy_enable && !has_server && !has_pac {
                    return ProxyEntry {
                        source: "wininet".into(),
                        name: "WinINET (Windows user proxy)".into(),
                        active: false,
                        server: None,
                        bypass,
                        auto_config: None,
                        local: false,
                        code: "incomplete".into(),
                        detail: "WinINET proxy is enabled but no proxy server or PAC URL is set."
                            .into(),
                    };
                }
                ProxyEntry {
                    source: "wininet".into(),
                    name: "WinINET (Windows user proxy)".into(),
                    active: false,
                    server: None,
                    bypass,
                    auto_config: None,
                    local: false,
                    code: "disabled".into(),
                    detail: "WinINET user proxy is disabled (ProxyEnable=0).".into(),
                }
            }
        }
    }
}

fn env_proxy_entries() -> (Vec<ProxyEntry>, Option<String>) {
    let mut found: Vec<(String, String)> = Vec::new();
    let mut no_proxy: Option<String> = None;
    let mut seen: Vec<String> = Vec::new();
    for (key, value) in std::env::vars_os() {
        let name = key.to_string_lossy().to_string();
        let upper = name.to_ascii_uppercase();
        let text = value.to_string_lossy().trim().to_string();
        if text.is_empty() {
            continue;
        }
        if upper == "NO_PROXY" {
            no_proxy = Some(diagnostics::redact_text(&text).text);
        } else if matches!(upper.as_str(), "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY") {
            if seen.iter().any(|existing| existing == &upper) {
                continue;
            }
            seen.push(upper);
            found.push((name, text));
        }
    }
    found.sort_by_key(|(name, _)| match name.to_ascii_uppercase().as_str() {
        "HTTP_PROXY" => 0,
        "HTTPS_PROXY" => 1,
        _ => 2,
    });
    let entries = found
        .into_iter()
        .map(|(name, value)| ProxyEntry {
            source: "env".into(),
            name: name.clone(),
            active: true,
            server: Some(redact_proxy_value(&value)),
            bypass: None,
            auto_config: None,
            local: proxy_value_has_local_host(&value),
            code: "configured".into(),
            detail: format!("Environment variable {name} is set."),
        })
        .collect();
    (entries, no_proxy)
}

/// Jalankan pemeriksaan proxy read-only (WinHTTP, WinINET, environment).
pub fn collect_proxy_diagnostics() -> ProxyDiagnostics {
    let started = Instant::now();
    let entries = vec![winhttp_entry(), wininet_entry()];
    let (mut env_entries, no_proxy) = env_proxy_entries();
    let mut entries = entries;
    entries.append(&mut env_entries);

    let any_proxy = entries.iter().any(|entry| entry.active);
    let local_proxy = entries.iter().any(|entry| entry.active && entry.local);
    let check_failed = entries
        .iter()
        .any(|entry| matches!(entry.code.as_str(), "timeout" | "error"));
    let (status, summary_code, detail) = if local_proxy {
        (
            "warning",
            "local_proxy",
            "A proxy pointing to loopback/localhost (127.0.0.1, localhost, ::1, or 0.0.0.0) is configured. VPN routes can capture traffic meant for that local proxy, or the proxy may not be running, which can make git/curl commands appear to hang. Disable the system proxy or bypass internal hosts via NO_PROXY/WinHTTP bypass.",
        )
    } else if any_proxy {
        (
            "info",
            "proxy_configured",
            "A system or environment proxy is configured. Tools such as git and curl may use it; if they fail, check the proxy or add the target to NO_PROXY/bypass.",
        )
    } else if check_failed {
        (
            "warning",
            "check_failed",
            "Some proxy sources could not be checked within the timeout; see the entries below.",
        )
    } else {
        (
            "ok",
            "none",
            "No system or environment proxy is configured.",
        )
    };
    ProxyDiagnostics {
        status: status.to_string(),
        summary_code: summary_code.to_string(),
        any_proxy,
        local_proxy,
        entries,
        no_proxy,
        timeout_ms: timeout_ms(PROXY_TIMEOUT),
        duration_ms: started.elapsed().as_millis() as u64,
        detail: detail.to_string(),
    }
}

/// Format laporan teks siap salin/tempel (selalu diredaksi).
pub fn format_report_text(report: &NetworkDiagnosticsReport) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("SplitForti Network Diagnostics".into());
    lines.push(format!(
        "Generated: {}",
        diagnostics::format_timestamp_ms(report.generated_at_ms)
    ));
    lines.push(format!(
        "Connection: {} (profile: {})",
        report.connection_phase,
        report.active_profile.as_deref().unwrap_or("(none)")
    ));
    lines.push(format!(
        "Gateway: {}",
        report.gateway.as_deref().unwrap_or("(none)")
    ));
    if let Some(input) = &report.target_input {
        lines.push(format!("Target input: {input}"));
    }
    match &report.target {
        Some(target) => lines.push(format!("Target: {target} ({})", report.target_kind)),
        None => lines.push(format!("Target: (none) ({})", report.target_kind)),
    }
    if let Some(test) = &report.allowlist_test {
        lines.push(String::new());
        lines.push("Allowlist test:".into());
        if !test.valid {
            lines.push(format!(
                "- invalid: {}",
                test.error.as_deref().unwrap_or("invalid target")
            ));
        } else {
            lines.push(format!(
                "- kind={} normalized={}",
                test.kind, test.normalized
            ));
            lines.push(format!(
                "- matched={} via_vpn={} match_type={} decision={} matched_rule={} matched_rules={}",
                yes_no(test.matched),
                yes_no(test.via_vpn),
                test.match_type,
                test.decision,
                test.matched_rule.as_deref().unwrap_or("(none)"),
                if test.matched_rules.is_empty() {
                    "(none)".to_string()
                } else {
                    test.matched_rules.join(", ")
                }
            ));
        }
    }
    lines.push(String::new());
    lines.push("Checks:".into());
    for check in &report.checks {
        let target = if check.target.trim().is_empty() {
            "(none)"
        } else {
            check.target.trim()
        };
        lines.push(format!(
            "- {} [{}] target={} timeout={}ms elapsed={}ms",
            check.id, check.status, target, check.timeout_ms, check.duration_ms
        ));
        lines.push(format!("  code={}: {}", check.code, check.detail));
    }
    lines.push(String::new());
    lines.push("Proxy:".into());
    lines.push(format!(
        "- status={} summary={} any_proxy={} local_proxy={} timeout={}ms elapsed={}ms",
        report.proxy.status,
        report.proxy.summary_code,
        yes_no(report.proxy.any_proxy),
        yes_no(report.proxy.local_proxy),
        report.proxy.timeout_ms,
        report.proxy.duration_ms
    ));
    for entry in &report.proxy.entries {
        lines.push(format!(
            "- {} [{}] active={} local={} server={} bypass={} auto_config={}: {}",
            entry.name,
            entry.code,
            yes_no(entry.active),
            yes_no(entry.local),
            entry.server.as_deref().unwrap_or("(none)"),
            entry.bypass.as_deref().unwrap_or("(none)"),
            entry.auto_config.as_deref().unwrap_or("(none)"),
            entry.detail
        ));
    }
    if let Some(no_proxy) = &report.proxy.no_proxy {
        lines.push(format!("- NO_PROXY: {no_proxy}"));
    }
    lines.push(format!("- note: {}", report.proxy.detail));
    if report.proxy.local_proxy {
        lines.push(
            "- conflict: local proxy detected; this can explain git/curl commands hanging on a local proxy while VPN routes are active."
                .into(),
        );
    }
    let raw = lines.join("\n");
    diagnostics::redact_text(&raw).text
}

/// Jalankan semua pemeriksaan jaringan read-only dan rakit laporan.
pub fn collect_network_diagnostics(
    ctx: &NetworkDiagnosticsContext<'_>,
    target: Option<&str>,
    generated_at_ms: u64,
) -> NetworkDiagnosticsReport {
    let raw_target = target
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let allowlist_test = raw_target
        .as_deref()
        .map(|value| allowlist::test_allowlist_target(ctx.allowlist, value));

    let mut target_kind = "none".to_string();
    let mut target_display: Option<String> = None;
    let mut target_host: Option<String> = None;
    let mut invalid_error: Option<String> = None;
    if let Some(raw) = raw_target.as_deref() {
        match allowlist::parse_allowlist_target(raw) {
            Ok(AllowlistTarget::Route(net)) => {
                target_kind = "ipv4".into();
                target_display = Some(net.cidr());
                target_host = Some(net.addr().to_string());
            }
            Ok(AllowlistTarget::Domain(domain)) => {
                target_kind = "domain".into();
                target_host = Some(domain.trim_start_matches('.').to_string());
                target_display = Some(domain);
            }
            Err(error) => {
                target_kind = "invalid".into();
                invalid_error = Some(error);
            }
        }
    } else if let Some(gateway) = ctx.gateway {
        if let Some((host, _port)) = parse_gateway_host_port(gateway) {
            target_kind = "gateway_host".into();
            target_display = Some(host.clone());
            target_host = Some(host);
        }
    }

    let connected = ctx.status.phase == ConnectionPhase::Connected;
    let gateway_owned = ctx.gateway.map(str::to_string);
    let host_for_resolve = target_host.clone();
    let invalid_for_resolve = invalid_error.clone();

    let (gateway_check, probe_outcome, proxy, (resolution_check, resolved_ips)) =
        thread::scope(|scope| {
            let gateway_handle =
                scope.spawn(move || check_gateway_tcp(gateway_owned.as_deref()));
            let probe_handle = scope.spawn(run_network_probe);
            let proxy_handle = scope.spawn(collect_proxy_diagnostics);
            let resolve_handle = scope.spawn(move || {
                resolve_target_check(host_for_resolve.as_deref(), invalid_for_resolve.as_deref())
            });

            let gateway_check = gateway_handle.join().unwrap_or_else(|_| {
                let started = Instant::now();
                make_check(
                    "gateway_tcp",
                    "error",
                    "probe_failed",
                    "",
                    GATEWAY_TCP_TIMEOUT,
                    started,
                    "Gateway check failed internally.".into(),
                )
            });
            let probe_outcome = probe_handle.join().unwrap_or_else(|_| ProbeOutcome {
                output: None,
                status: "error".into(),
                code: "probe_failed".into(),
                detail: "Windows adapter/NRPT probe failed internally.".into(),
                duration_ms: 0,
            });
            let proxy = proxy_handle.join().unwrap_or_else(|_| ProxyDiagnostics {
                status: "warning".into(),
                summary_code: "check_failed".into(),
                any_proxy: false,
                local_proxy: false,
                entries: Vec::new(),
                no_proxy: None,
                timeout_ms: timeout_ms(PROXY_TIMEOUT),
                duration_ms: 0,
                detail: "Proxy check failed internally.".into(),
            });
            let (resolution_check, resolved_ips) =
                resolve_handle.join().unwrap_or_else(|_| {
                    let started = Instant::now();
                    (
                        make_check(
                            "domain_resolution",
                            "error",
                            "probe_failed",
                            "",
                            RESOLUTION_TIMEOUT,
                            started,
                            "DNS resolution check failed internally.".into(),
                        ),
                        Vec::new(),
                    )
                });
            (gateway_check, probe_outcome, proxy, (resolution_check, resolved_ips))
        });

    let adapter_check =
        build_adapter_check(&probe_outcome, connected, ctx.status.interface.as_deref());
    let nrpt_check = build_nrpt_check(
        &probe_outcome,
        ctx.allowlist,
        connected,
        &ctx.status.domains,
        &ctx.status.dns_servers,
    );

    let route_ipv4 = resolved_ips.iter().find_map(|ip| match ip {
        IpAddr::V4(v4) => Some(*v4),
        IpAddr::V6(_) => None,
    });
    let (route_skip_code, route_skip_detail) = if invalid_error.is_some() {
        (
            "invalid_target",
            "Route lookup skipped because target is invalid.".to_string(),
        )
    } else if target_host.is_none() {
        (
            "no_target",
            "No IPv4 target or gateway address is available for route lookup.".to_string(),
        )
    } else if resolution_check.status == "timeout" {
        (
            "unresolved",
            "Target DNS resolution timed out; route lookup skipped.".to_string(),
        )
    } else if resolution_check.status == "error" {
        (
            "unresolved",
            "Target could not be resolved to IPv4; route lookup skipped.".to_string(),
        )
    } else if route_ipv4.is_none() {
        (
            "no_ipv4",
            "Target resolved only to IPv6; route lookup supports IPv4 only.".to_string(),
        )
    } else {
        ("", String::new())
    };
    let route_check = check_route_to_host(
        route_ipv4,
        ctx.status.interface.as_deref(),
        route_skip_code,
        &route_skip_detail,
    );

    let connection_phase = match ctx.status.phase {
        ConnectionPhase::Disconnected => "disconnected",
        ConnectionPhase::Connecting => "connecting",
        ConnectionPhase::Connected => "connected",
        ConnectionPhase::Disconnecting => "disconnecting",
    }
    .to_string();

    let mut report = NetworkDiagnosticsReport {
        generated_at_ms,
        connection_phase,
        connected,
        active_profile: ctx.profile_name.map(str::to_string),
        gateway: ctx.gateway.map(str::to_string),
        target_input: raw_target,
        target: target_display,
        target_kind,
        allowlist_test,
        checks: vec![
            gateway_check,
            adapter_check,
            route_check,
            nrpt_check,
            resolution_check,
        ],
        proxy,
        report_text: String::new(),
    };
    report.report_text = format_report_text(&report);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AuthPrompt, ReconnectStatus, VpnStatus};

    fn disconnected_status() -> VpnStatus {
        VpnStatus {
            phase: ConnectionPhase::Disconnected,
            step: crate::models::ConnectionStep::Idle,
            step_detail: None,
            active_profile_id: None,
            active_profile_name: None,
            assigned_ip: None,
            interface: None,
            dns_servers: Vec::new(),
            routes: Vec::new(),
            domains: Vec::new(),
            prompt: None as Option<AuthPrompt>,
            last_error: None,
            warnings: Vec::new(),
            reconnect: None as Option<ReconnectStatus>,
        }
    }

    #[test]
    fn split_host_port_handles_common_forms() {
        assert_eq!(
            split_host_port("vpn.example.com:10443"),
            Some(("vpn.example.com".into(), 10443))
        );
        assert_eq!(
            split_host_port("103.229.164.113:443"),
            Some(("103.229.164.113".into(), 443))
        );
        assert_eq!(
            split_host_port("[2001:db8::1]:8443"),
            Some(("2001:db8::1".into(), 8443))
        );
        assert_eq!(split_host_port("vpn.example.com"), None);
        assert_eq!(split_host_port("vpn.example.com:0"), None);
        assert_eq!(split_host_port("vpn.example.com:abc"), None);
        assert_eq!(split_host_port(""), None);
    }

    #[test]
    fn proxy_redaction_hides_credentials() {
        let redacted = redact_proxy_value("http://proxyuser:proxypass@proxy.local:8080/path");
        assert!(!redacted.contains("proxyuser"), "{redacted}");
        assert!(!redacted.contains("proxypass"), "{redacted}");
        assert!(redacted.contains("proxy.local:8080"), "{redacted}");
        assert!(redacted.contains("[REDACTED]@"), "{redacted}");

        let winhttp = redact_proxy_value("http=user:secret@127.0.0.1:7890;https=user2:secret2@p2:8443");
        assert!(!winhttp.contains("user"), "{winhttp}");
        assert!(!winhttp.contains("secret"), "{winhttp}");
        assert!(winhttp.contains("127.0.0.1:7890"), "{winhttp}");
        assert!(winhttp.contains("p2:8443"), "{winhttp}");

        assert_eq!(redact_proxy_value("plain:8080"), "plain:8080");
    }

    #[test]
    fn local_proxy_detection_handles_loopback_forms() {
        for value in [
            "http://127.0.0.1:7890",
            "http://localhost:8080",
            "http://[::1]:8080",
            "0.0.0.0:8080",
            "http=127.0.0.1:7890;https=proxy.corp:8443",
            "user:pass@127.0.0.1:8080",
        ] {
            assert!(proxy_value_has_local_host(value), "{value}");
        }
        for value in [
            "http://proxy.corp.local:8080",
            "10.10.10.10:3128",
            "https://p2.example.com:8443",
        ] {
            assert!(!proxy_value_has_local_host(value), "{value}");
        }
    }

    #[test]
    fn winhttp_output_parsing_is_read_only_and_tolerant() {
        let direct = parse_winhttp_proxy("Current WinHTTP proxy settings:\n\n    Direct access (no proxy server).\n");
        assert!(direct.direct);
        assert!(direct.server.is_none());

        let configured = parse_winhttp_proxy(
            "Current WinHTTP proxy settings:\n\n    Proxy Server(s) : proxy.corp:8080\n    Bypass List     : <local>;*.corp.local\n",
        );
        assert!(!configured.direct);
        assert_eq!(configured.server.as_deref(), Some("proxy.corp:8080"));
        assert_eq!(configured.bypass.as_deref(), Some("<local>;*.corp.local"));
    }

    #[test]
    fn probe_section_parsing_handles_adapter_and_nrpt_rows() {
        let output = "###ADAPTER###\nROW|SplitFortiVPN|Up|Wintun Userspace Tunnel|27\n###NRPT###\nROW|.corp.local|10.1.8.28,10.1.8.29|managed\nROW|gitlab.example.com|10.1.8.28|\n";
        let sections = parse_probe_sections(output);
        assert_eq!(sections.adapter.len(), 1);
        assert_eq!(sections.adapter[0].name, "SplitFortiVPN");
        assert_eq!(sections.adapter[0].status, "Up");
        assert_eq!(sections.adapter[0].if_index, "27");
        assert_eq!(sections.nrpt.len(), 2);
        assert_eq!(sections.nrpt[0].namespace, ".corp.local");
        assert_eq!(sections.nrpt[0].servers, "10.1.8.28,10.1.8.29");
        assert_eq!(sections.nrpt[1].namespace, "gitlab.example.com");
    }

    #[test]
    fn nrpt_namespace_coverage_matches_exact_and_suffix() {
        assert!(namespace_covers(".corp.local", "gitlab.corp.local"));
        assert!(namespace_covers(".corp.local", "corp.local"));
        assert!(namespace_covers(".corp.local", ".corp.local"));
        assert!(namespace_covers("gitlab.example.com", "gitlab.example.com"));
        assert!(!namespace_covers(".corp.local", "example.com"));
        assert!(!namespace_covers("gitlab.example.com", "api.example.com"));
        assert!(!namespace_covers("gitlab.example.com", ".example.com"));
    }

    #[test]
    fn gateway_tcp_check_connects_to_local_listener_and_reports_failure() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let gateway = format!("127.0.0.1:{}", addr.port());
        let ok = check_gateway_tcp(Some(&gateway));
        assert_eq!(ok.status, "ok", "{ok:?}");
        assert_eq!(ok.code, "connected");
        assert_eq!(ok.timeout_ms, timeout_ms(GATEWAY_TCP_TIMEOUT));
        drop(listener);

        let closed = check_gateway_tcp(Some("127.0.0.1:1"));
        assert_eq!(closed.status, "error", "{closed:?}");
        assert!(matches!(closed.code.as_str(), "connection_failed" | "timeout"));
        assert!(closed.timeout_ms > 0);

        let missing = check_gateway_tcp(None);
        assert_eq!(missing.status, "skipped");
        assert_eq!(missing.code, "not_configured");
        assert!(missing.timeout_ms > 0);
    }

    #[test]
    fn resolve_check_handles_ip_literal_invalid_and_blank() {
        let (check, ips) = resolve_target_check(Some("10.1.2.3"), None);
        assert_eq!(check.status, "ok");
        assert_eq!(check.code, "ip_literal");
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))]);

        let (check, ips) = resolve_target_check(None, Some("bad target"));
        assert_eq!(check.status, "skipped");
        assert_eq!(check.code, "invalid_target");
        assert!(ips.is_empty());

        let (check, ips) = resolve_target_check(None, None);
        assert_eq!(check.status, "skipped");
        assert_eq!(check.code, "no_target");
        assert!(ips.is_empty());
        assert!(check.timeout_ms > 0);
    }

    #[test]
    fn offline_report_has_all_checks_with_explicit_timeouts_and_redacted_text() {
        let status = disconnected_status();
        let allowlist = AllowlistPreview {
            routes: vec!["10.0.0.0/8".into()],
            domains: vec![".corp.local".into()],
            errors: Vec::new(),
        };
        let ctx = NetworkDiagnosticsContext {
            status: &status,
            allowlist: &allowlist,
            gateway: None,
            profile_name: None,
        };
        let report = collect_network_diagnostics(&ctx, None, 42);
        assert_eq!(report.connection_phase, "disconnected");
        assert!(!report.connected);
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
            assert!(check.timeout_ms > 0, "timeout hilang untuk {}", check.id);
        }
        assert!(report.proxy.timeout_ms > 0);
        assert_eq!(report.checks[0].code, "not_configured");
        assert_eq!(report.checks[4].code, "no_target");
        assert!(report.report_text.contains("SplitForti Network Diagnostics"));
        assert!(report.report_text.contains("timeout="));
        assert!(!report.report_text.contains("password="));
    }

    #[test]
    fn report_text_redacts_proxy_and_url_secrets() {
        let report = NetworkDiagnosticsReport {
            generated_at_ms: 42,
            connection_phase: "disconnected".into(),
            connected: false,
            active_profile: None,
            gateway: Some("vpn.example.com:443".into()),
            target_input: Some("https://user:urlsecret@gitlab.example.com/path".into()),
            target: Some("gitlab.example.com".into()),
            target_kind: "domain".into(),
            allowlist_test: Some(AllowlistTestResult {
                input: "https://user:urlsecret@gitlab.example.com/path".into(),
                valid: true,
                error: None,
                kind: "domain".into(),
                normalized: "gitlab.example.com".into(),
                matched: true,
                via_vpn: true,
                match_type: "domain_exact".into(),
                decision: "nrpt_dns".into(),
                matched_rule: Some("gitlab.example.com".into()),
                matched_rules: vec!["gitlab.example.com".into()],
            }),
            checks: vec![NetworkCheck {
                id: "gateway_tcp".into(),
                status: "ok".into(),
                code: "connected".into(),
                target: "vpn.example.com:443".into(),
                timeout_ms: 3000,
                duration_ms: 10,
                detail: "Connected with token=detailsecret".into(),
            }],
            proxy: ProxyDiagnostics {
                status: "warning".into(),
                summary_code: "local_proxy".into(),
                any_proxy: true,
                local_proxy: true,
                entries: vec![ProxyEntry {
                    source: "winhttp".into(),
                    name: "WinHTTP".into(),
                    active: true,
                    server: Some("http://[REDACTED]@127.0.0.1:7890".into()),
                    bypass: None,
                    auto_config: None,
                    local: true,
                    code: "configured".into(),
                    detail: "WinHTTP proxy server: http://proxyuser:proxypass@127.0.0.1:7890".into(),
                }],
                no_proxy: Some("localhost".into()),
                timeout_ms: 3000,
                duration_ms: 5,
                detail: "A proxy pointing to loopback/localhost".into(),
            },
            report_text: String::new(),
        };
        let text = format_report_text(&report);
        for secret in ["urlsecret", "detailsecret", "proxyuser", "proxypass"] {
            assert!(!text.contains(secret), "secret bocor: {secret}\n{text}");
        }
        assert!(text.contains("127.0.0.1:7890"));
        assert!(text.contains("local proxy detected"));
        assert!(text.contains("matched=yes via_vpn=yes"));
    }

    #[test]
    fn scripts_are_read_only_and_route_script_uses_validated_ip() {
        let probe = network_probe_script();
        assert!(probe.contains("###ADAPTER###"));
        assert!(probe.contains("###NRPT###"));
        assert!(probe.contains("Get-NetAdapter"));
        assert!(probe.contains("Get-DnsClientNrptRule"));
        assert!(!probe.contains("Set-Net"));
        assert!(!probe.contains("Remove-Net"));
        assert!(!probe.contains("New-Net"));

        let route = route_probe_script(Ipv4Addr::new(10, 1, 2, 3));
        assert!(route.contains("Find-NetRoute"));
        assert!(route.contains("'10.1.2.3'"));
        assert!(!route.contains("New-NetRoute"));
        assert!(!route.contains("Remove-NetRoute"));
        assert!(!route.contains("Set-NetRoute"));
    }
}
