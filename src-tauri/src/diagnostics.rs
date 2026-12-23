//! Ekspor log dan paket diagnostics yang aman.
//!
//! Semua teks yang keluar dari modul ini melewati [`redact_text`] agar
//! password, OTP, token, cookie, header Authorization, dan pola rahasia lain
//! tidak ikut tersimpan. Modul ini tidak menyentuh engine atau konfigurasi
//! jaringan; operasi hanya membaca state yang sudah ada.

use std::collections::HashSet;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::models::{
    AllowlistPreview, AppInfo, ConnectionPhase, ConnectionStep, LogEntry, PromptKind,
    ReconnectPhase, VpnStatus,
};
use crate::netdiag::NetworkDiagnosticsReport;
use crate::runtime_info::RuntimeInfo;
use crate::update;

const DIAGNOSTICS_FORMAT: &str = "splitforti-diagnostics v1";
const SYSTEM_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const SYSTEM_PROBE_MAX_CHARS: usize = 12_000;

/// Teks yang sudah diredaksi beserta jumlah penggantian yang dilakukan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedText {
    pub text: String,
    pub redactions: usize,
}

/// Snapshot read-only jaringan sistem untuk bagian adapter/rute/NRPT.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemNetworkSnapshot {
    pub adapter: String,
    pub routes: String,
    pub nrpt: String,
}

impl SystemNetworkSnapshot {
    pub fn is_available(&self) -> bool {
        !self.adapter.trim().is_empty()
            || !self.routes.trim().is_empty()
            || !self.nrpt.trim().is_empty()
    }
}

/// Hasil perintah `export_logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogExport {
    pub filename: String,
    pub content: String,
    pub entry_count: usize,
    pub redaction_count: usize,
    pub size_bytes: usize,
    pub saved_path: Option<String>,
}

/// Ringkasan satu bagian paket diagnostics untuk ditampilkan di UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsSectionSummary {
    pub id: String,
    pub line_count: usize,
    pub byte_count: usize,
}

/// Ringkasan isi paket diagnostics yang ditampilkan sebelum disimpan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsSummary {
    pub app_version: String,
    pub distribution_mode: String,
    pub connection_phase: String,
    pub active_profile: Option<String>,
    pub interface: Option<String>,
    pub assigned_ip: Option<String>,
    pub route_count: usize,
    pub nrpt_domain_count: usize,
    pub dns_count: usize,
    pub allowlist_route_count: usize,
    pub allowlist_domain_count: usize,
    pub log_entries: usize,
    pub redaction_count: usize,
    pub system_probe_available: bool,
    pub sections: Vec<DiagnosticsSectionSummary>,
}

/// Paket diagnostics teks siap disimpan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsBundle {
    pub filename: String,
    pub content: String,
    pub size_bytes: usize,
    pub summary: DiagnosticsSummary,
    pub saved_path: Option<String>,
}

/// Data yang dibutuhkan untuk merakit paket diagnostics.
pub struct DiagnosticsInput<'a> {
    pub app_info: &'a AppInfo,
    pub status: &'a VpnStatus,
    pub allowlist: &'a AllowlistPreview,
    pub logs: &'a [LogEntry],
    pub runtime_info: Option<&'a RuntimeInfo>,
    pub active_routes: &'a [String],
    pub system: &'a SystemNetworkSnapshot,
    pub network: Option<&'a NetworkDiagnosticsReport>,
    pub distribution_mode: String,
    pub generated_at_ms: u64,
}

/// Aturan redaksi berurutan. Urutan penting: nilai JSON/XML dan header yang
/// memakan satu baris diproses sebelum pola key-value umum.
static REDACTION_RULES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    let sensitive_keys = concat!(
        r"[a-z0-9_.-]*",
        r"(?:password|passwd|passcode|passphrase|secret|token|otp|totp|pin|",
        r"api[_-]?key|apikey|cookie|authorization|session[_-]?id|sessionid|",
        r"svpncookie|samlresponse|dsid)",
        r"[a-z0-9_.-]*",
    );
    let mut rules = Vec::new();

    // Nilai JSON dengan key sensitif: {"password": "rahasia"}.
    let json_pattern = format!(
        r#"(?i)("(?:{keys})"\s*:\s*)"(?:\\.|[^"\\])*""#,
        keys = concat!(
            r"password|passwd|pwd|passcode|passphrase|secret|client_secret|",
            r"otp|totp|mfa|token|access_token|refresh_token|id_token|api_key|",
            r"apikey|session|session_id|sessionid|svpncookie|samlresponse|dsid|",
            r"cookie|set-cookie|authorization|proxy-authorization"
        )
    );
    rules.push((Regex::new(&json_pattern).unwrap(), r#"${1}"[REDACTED]""#));

    // Header HTTP yang nilainya bisa berisi spasi/beberapa token.
    rules.push((
        Regex::new(r"(?i)\b(proxy-authorization|authorization)\s*:\s*[^\r\n]*").unwrap(),
        "${1}: [REDACTED]",
    ));
    rules.push((
        Regex::new(r"(?i)\b(set-cookie|cookie)\s*:\s*[^\r\n]*").unwrap(),
        "${1}: [REDACTED]",
    ));
    rules.push((
        Regex::new(
            r"(?i)\b(x-[a-z0-9-]*(?:token|auth|key|secret)[a-z0-9-]*)\s*:\s*[^\r\n]*",
        )
        .unwrap(),
        "${1}: [REDACTED]",
    ));

    // Elemen XML seperti <password>...</password> atau <token>...</token>.
    rules.push((
        Regex::new(
            r"(?i)(<(?:password|passwd|pwd|passcode|secret|token|otp|totp|svpncookie|samlresponse|cookie|authorization)[^>]*>)(?s:.*?)(</[^>]+>)",
        )
        .unwrap(),
        "${1}[REDACTED]${2}",
    ));

    // Kredensial di dalam URL: https://user:password@host.
    rules.push((
        Regex::new(r"(?i)\b(https?://)([^/\s:@]+):([^/\s@]+)@").unwrap(),
        "${1}[REDACTED]@",
    ));

    // Kode OTP/verifikasi yang ditulis tanpa label key-value standar.
    rules.push((
        Regex::new(
            r"(?i)\b((?:otp|mfa|verification|auth|one[- ]time)(?:[ _-]?code)?)\b(\s*[:=]?\s*)\d{4,8}\b",
        )
        .unwrap(),
        "${1}${2}[REDACTED]",
    ));

    // Token Bearer/Basic yang berdiri sendiri.
    rules.push((
        Regex::new(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+").unwrap(),
        "${1} [REDACTED]",
    ));

    // JWT tiga segmen (header.payload.signature).
    rules.push((
        Regex::new(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b").unwrap(),
        "[REDACTED_JWT]",
    ));

    // Key sensitif dengan nilai ber-kutip: password="rahasia".
    let double_quoted = format!(
        r#"(?i)\b({keys})\b(\s*[:=]\s*)"(?:\\.|[^"\\])*""#,
        keys = sensitive_keys
    );
    rules.push((
        Regex::new(&double_quoted).unwrap(),
        r#"${1}${2}"[REDACTED]""#,
    ));
    let single_quoted = format!(
        r"(?i)\b({keys})\b(\s*[:=]\s*)'(?:\\.|[^'\\])*'",
        keys = sensitive_keys
    );
    rules.push((Regex::new(&single_quoted).unwrap(), "${1}${2}'[REDACTED]'"));

    // Label sensitif dengan titik dua memakai sisa baris (mis. password: frasa).
    let colon_like = format!(
        r"(?i)\b({keys})\b(\s*:\s*)[^\r\n]+",
        keys = sensitive_keys
    );
    rules.push((Regex::new(&colon_like).unwrap(), "${1}${2}[REDACTED]"));

    // Key=value tanpa tanda kutip; berhenti di pemisah field agar sisa baris
    // (mis. parameter URL lain) tetap terbaca.
    let equals_like = format!(
        r"(?i)\b({keys})\b(\s*=\s*)[^\s,;&}}\]]+",
        keys = sensitive_keys
    );
    rules.push((Regex::new(&equals_like).unwrap(), "${1}${2}[REDACTED]"));

    rules
});

/// Redaksi otomatis untuk teks log/diagnostics.
pub fn redact_text(input: &str) -> RedactedText {
    let mut redactions = 0usize;
    let mut out = String::with_capacity(input.len());
    let mut in_private_key = false;

    for line in input.split_inclusive('\n') {
        let (body, newline) = match line.strip_suffix('\n') {
            Some(rest) => {
                if let Some(stripped) = rest.strip_suffix('\r') {
                    (stripped, "\r\n")
                } else {
                    (rest, "\n")
                }
            }
            None => (line, ""),
        };
        let trimmed = body.trim_start();

        if in_private_key {
            out.push_str("[REDACTED PRIVATE KEY]");
            out.push_str(newline);
            redactions += 1;
            if trimmed.contains("-----END ") && trimmed.contains("PRIVATE KEY-----") {
                in_private_key = false;
            }
            continue;
        }
        if trimmed.contains("-----BEGIN ")
            && trimmed.contains("PRIVATE KEY-----")
        {
            out.push_str("[REDACTED PRIVATE KEY]");
            out.push_str(newline);
            redactions += 1;
            if !(trimmed.contains("-----END ") && trimmed.contains("PRIVATE KEY-----")) {
                in_private_key = true;
            }
            continue;
        }

        let mut redacted = body.to_string();
        for (rule, replacement) in REDACTION_RULES.iter() {
            let next = rule.replace_all(&redacted, *replacement).into_owned();
            if next != redacted {
                let matches = rule.find_iter(&redacted).count().max(1);
                redactions += matches;
                redacted = next;
            }
        }
        out.push_str(&redacted);
        out.push_str(newline);
    }

    RedactedText {
        text: out,
        redactions,
    }
}

#[cfg(test)]
fn has_sensitive_content(line: &str) -> bool {
    redact_text(line).redactions > 0
}

/// Timestamp Unix ms saat ini.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// Format Unix ms menjadi UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn format_timestamp_ms(ms: u64) -> String {
    let total_seconds = ms / 1000;
    let millis = ms % 1000;
    let days = (total_seconds / 86_400) as i64;
    let seconds_of_day = total_seconds % 86_400;
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;

    // Civil date from days since Unix epoch (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    )
}

/// Saring log berdasarkan stream dan pencarian teks (tanpa membedakan huruf).
pub fn filter_log_entries(
    entries: &[LogEntry],
    stream: Option<&str>,
    query: Option<&str>,
) -> Vec<LogEntry> {
    let stream_filter = stream
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("all"));
    let needle = query
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.to_lowercase());

    entries
        .iter()
        .filter(|entry| match stream_filter {
            Some(filter) => entry.stream.eq_ignore_ascii_case(filter),
            None => true,
        })
        .filter(|entry| match &needle {
            Some(needle) => {
                entry.line.to_lowercase().contains(needle)
                    || entry.stream.to_lowercase().contains(needle)
            }
            None => true,
        })
        .cloned()
        .collect()
}

fn log_line(entry: &LogEntry) -> String {
    format!(
        "[{}] [{}] {}",
        format_timestamp_ms(entry.timestamp_ms),
        entry.stream,
        entry.line
    )
}

/// Bangun berkas log teks yang sudah diredaksi.
pub fn build_log_export(
    entries: &[LogEntry],
    stream_filter: Option<&str>,
    query: Option<&str>,
    generated_at_ms: u64,
) -> LogExport {
    let filtered = filter_log_entries(entries, stream_filter, query);
    let entries = filtered.as_slice();
    let stream_label = stream_filter
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("all");
    let query_label = query
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("(none)");

    let mut raw = String::new();
    raw.push_str("SplitForti Log Export\n");
    raw.push_str(&format!(
        "Generated: {}\n",
        format_timestamp_ms(generated_at_ms)
    ));
    raw.push_str(&format!("Stream filter: {stream_label}\n"));
    raw.push_str(&format!("Search query: {query_label}\n"));
    raw.push_str(&format!("Entries: {}\n", entries.len()));
    raw.push_str("---\n");
    for entry in entries {
        raw.push_str(&log_line(entry));
        raw.push('\n');
    }

    let redacted = redact_text(&raw);
    LogExport {
        filename: format!("splitforti-logs-{generated_at_ms}.txt"),
        size_bytes: redacted.text.len(),
        content: redacted.text,
        entry_count: entries.len(),
        redaction_count: redacted.redactions,
        saved_path: None,
    }
}

fn phase_label(phase: ConnectionPhase) -> &'static str {
    match phase {
        ConnectionPhase::Disconnected => "disconnected",
        ConnectionPhase::Connecting => "connecting",
        ConnectionPhase::Connected => "connected",
        ConnectionPhase::Disconnecting => "disconnecting",
    }
}

fn step_label(step: ConnectionStep) -> &'static str {
    match step {
        ConnectionStep::Idle => "idle",
        ConnectionStep::Starting => "starting",
        ConnectionStep::Authenticating => "authenticating",
        ConnectionStep::Tunnel => "tunnel",
        ConnectionStep::ApplyingRoutes => "applying_routes",
        ConnectionStep::Ready => "ready",
        ConnectionStep::Disconnecting => "disconnecting",
    }
}

fn prompt_label(kind: PromptKind) -> &'static str {
    match kind {
        PromptKind::Otp => "otp",
        PromptKind::Prompt => "prompt",
    }
}

fn reconnect_label(phase: ReconnectPhase) -> &'static str {
    match phase {
        ReconnectPhase::Waiting => "waiting",
        ReconnectPhase::Trying => "trying",
        ReconnectPhase::Failed => "failed",
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

fn push_list(lines: &mut Vec<String>, title: &str, items: &[String], empty_text: &str) {
    lines.push(format!("{title} ({}):", items.len()));
    if items.is_empty() {
        lines.push(format!("  {empty_text}"));
    } else {
        for item in items {
            lines.push(format!("  - {item}"));
        }
    }
}

struct Section {
    id: &'static str,
    title: &'static str,
    raw: String,
}

impl Section {
    fn from_lines(id: &'static str, title: &'static str, lines: Vec<String>) -> Self {
        Self {
            id,
            title,
            raw: lines.join("\n"),
        }
    }
}

fn section_application(input: &DiagnosticsInput<'_>) -> Section {
    let info = input.app_info;
    let lines = vec![
        format!("Version: {}", info.version),
        format!("Distribution mode: {}", input.distribution_mode),
        format!(
            "Generated at: {}",
            format_timestamp_ms(input.generated_at_ms)
        ),
        format!(
            "Operating system: {} {}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
        format!("Elevated: {}", yes_no(info.is_elevated)),
        format!("Resources ready: {}", yes_no(info.resources_ready)),
        format!(
            "OpenConnect version: {}",
            info.openconnect_version.as_deref().unwrap_or("unknown")
        ),
        format!("Credential backend: {}", info.credential_backend),
        format!("Config directory: {}", info.config_dir),
        format!("Runtime directory: {}", info.runtime_dir),
        format!("OpenConnect path: {}", info.openconnect_path),
        format!("Resources directory: {}", info.resources_dir),
    ];
    Section::from_lines("application", "Application", lines)
}

fn section_connection(input: &DiagnosticsInput<'_>) -> Section {
    let status = input.status;
    let mut lines = vec![
        format!("Phase: {}", phase_label(status.phase)),
        format!("Step: {}", step_label(status.step)),
    ];
    if let Some(detail) = status.step_detail.as_deref() {
        if !detail.trim().is_empty() {
            lines.push(format!("Step detail: {detail}"));
        }
    }
    match (status.active_profile_name.as_deref(), status.active_profile_id.as_deref()) {
        (Some(name), Some(id)) => {
            lines.push(format!("Active profile: {name} ({id})"));
        }
        (Some(name), None) => lines.push(format!("Active profile: {name}")),
        (None, Some(id)) => lines.push(format!("Active profile id: {id}")),
        (None, None) => lines.push("Active profile: (none)".into()),
    }
    lines.push(format!(
        "Assigned IP: {}",
        status.assigned_ip.as_deref().unwrap_or("(none)")
    ));
    lines.push(format!(
        "Interface: {}",
        status.interface.as_deref().unwrap_or("(none)")
    ));
    push_list(&mut lines, "DNS servers", &status.dns_servers, "(none)");
    push_list(&mut lines, "Routes", &status.routes, "(none)");
    push_list(&mut lines, "Domains / NRPT", &status.domains, "(none)");
    if let Some(prompt) = &status.prompt {
        lines.push(format!(
            "Prompt: {} - {}",
            prompt_label(prompt.kind),
            prompt.message
        ));
    }
    match &status.reconnect {
        Some(reconnect) => lines.push(format!(
            "Reconnect: {} (attempt {}/{}{})",
            reconnect_label(reconnect.phase),
            reconnect.attempt,
            reconnect.max_attempts,
            reconnect
                .delay_seconds
                .map(|seconds| format!(", next in {seconds}s"))
                .unwrap_or_default()
        )),
        None => lines.push("Reconnect: (none)".into()),
    }
    lines.push(format!(
        "Last error: {}",
        status.last_error.as_deref().unwrap_or("(none)")
    ));
    if status.warnings.is_empty() {
        lines.push("Warnings (0):".into());
    } else {
        lines.push(format!("Warnings ({}):", status.warnings.len()));
        for warning in &status.warnings {
            lines.push(format!("  - {warning}"));
        }
    }
    Section::from_lines("connection", "Connection Status", lines)
}

fn section_adapter(input: &DiagnosticsInput<'_>) -> Section {
    let mut lines = Vec::new();
    lines.push("[Session runtime]".into());
    match input.runtime_info {
        Some(info) => {
            lines.push(format!("Reason: {}", info.reason));
            lines.push(format!("Tunnel device: {}", info.tundev));
            lines.push(format!(
                "Tunnel index: {}",
                info.tunidx
                    .map(|index| index.to_string())
                    .unwrap_or_else(|| "(none)".into())
            ));
            lines.push(format!(
                "VPN gateway: {}",
                info.vpngateway.as_deref().unwrap_or("(none)")
            ));
            lines.push(format!(
                "Internal IPv4 address: {}",
                info.internal_ip4_address.as_deref().unwrap_or("(none)")
            ));
            lines.push(format!(
                "Internal IPv4 netmask: {}",
                info.internal_ip4_netmask.as_deref().unwrap_or("(none)")
            ));
            lines.push(format!(
                "Internal MTU: {}",
                info.internal_ip4_mtu
                    .map(|mtu| mtu.to_string())
                    .unwrap_or_else(|| "(none)".into())
            ));
            push_list(
                &mut lines,
                "Internal DNS",
                &info.internal_ip4_dns,
                "(none)",
            );
            lines.push(format!("Route count: {}", info.route_count));
            lines.push(format!("Dummy route: {}", yes_no(info.dummy_route)));
            if let Some(error) = info.error.as_deref() {
                lines.push(format!("Runtime error: {error}"));
            }
        }
        None => lines.push("Runtime info file: unavailable or no active session.".into()),
    }
    lines.push(String::new());
    lines.push("[System adapter snapshot]".into());
    if input.system.adapter.trim().is_empty() {
        lines.push("(system probe unavailable or returned no data)".into());
    } else {
        lines.extend(input.system.adapter.lines().map(str::to_string));
    }
    Section::from_lines("adapter", "Adapter & Runtime Info", lines)
}

fn section_routes(input: &DiagnosticsInput<'_>) -> Section {
    let mut lines = Vec::new();
    push_list(
        &mut lines,
        "Active status routes",
        &input.status.routes,
        "(none)",
    );
    lines.push(String::new());
    let active_routes: Vec<String> = input
        .active_routes
        .iter()
        .map(|route| route.trim().to_string())
        .filter(|route| !route.is_empty() && !route.starts_with('#'))
        .collect();
    push_list(
        &mut lines,
        "Active route file (active-routes.txt)",
        &active_routes,
        "(empty)",
    );
    lines.push(String::new());
    lines.push("[System route snapshot]".into());
    if input.system.routes.trim().is_empty() {
        lines.push("(system probe unavailable or returned no data)".into());
    } else {
        lines.extend(input.system.routes.lines().map(str::to_string));
    }
    Section::from_lines("routes", "Routes", lines)
}

fn section_nrpt(input: &DiagnosticsInput<'_>) -> Section {
    let mut lines = Vec::new();
    push_list(
        &mut lines,
        "Status NRPT domains",
        &input.status.domains,
        "(none)",
    );
    push_list(
        &mut lines,
        "Status DNS servers",
        &input.status.dns_servers,
        "(none)",
    );
    lines.push(String::new());
    lines.push("[System NRPT snapshot]".into());
    if input.system.nrpt.trim().is_empty() {
        lines.push("(system probe unavailable or returned no data)".into());
    } else {
        lines.extend(input.system.nrpt.lines().map(str::to_string));
    }
    Section::from_lines("nrpt", "NRPT / DNS", lines)
}

fn section_allowlist(input: &DiagnosticsInput<'_>) -> Section {
    let mut lines = Vec::new();
    push_list(
        &mut lines,
        "Global allowlist routes",
        &input.allowlist.routes,
        "(none)",
    );
    lines.push(String::new());
    push_list(
        &mut lines,
        "Global allowlist domains",
        &input.allowlist.domains,
        "(none)",
    );
    Section::from_lines("allowlist", "Global Allowlist", lines)
}

fn section_network(input: &DiagnosticsInput<'_>) -> Section {
    let lines = match input.network {
        Some(report) => report
            .report_text
            .lines()
            .map(str::to_string)
            .collect::<Vec<_>>(),
        None => vec!["(network diagnostics not collected)".into()],
    };
    Section::from_lines("network", "Network Diagnostics", lines)
}

fn section_logs(input: &DiagnosticsInput<'_>) -> Section {
    let mut lines = vec![format!("Entries: {}", input.logs.len())];
    if input.logs.is_empty() {
        lines.push("(no log entries)".into());
    } else {
        lines.extend(input.logs.iter().map(log_line));
    }
    Section::from_lines("logs", "Logs", lines)
}

/// Rakit paket diagnostics teks yang sudah diredaksi.
pub fn build_diagnostics_bundle(input: DiagnosticsInput<'_>) -> DiagnosticsBundle {
    let sections = vec![
        section_application(&input),
        section_connection(&input),
        section_adapter(&input),
        section_routes(&input),
        section_nrpt(&input),
        section_allowlist(&input),
        section_network(&input),
        section_logs(&input),
    ];

    let mut content = String::new();
    content.push_str("SplitForti Diagnostics Bundle\n");
    content.push_str(&format!("Format: {DIAGNOSTICS_FORMAT}\n"));
    content.push_str(&format!(
        "Generated: {}\n",
        format_timestamp_ms(input.generated_at_ms)
    ));
    content.push_str("Note: secrets (passwords, OTP, tokens, cookies, Authorization headers) are redacted.\n");

    let mut total_redactions = 0usize;
    let mut section_summaries = Vec::with_capacity(sections.len());
    for section in &sections {
        let redacted = redact_text(&section.raw);
        total_redactions += redacted.redactions;
        content.push('\n');
        content.push_str("============================================================\n");
        content.push_str(&format!("[{}]\n", section.title));
        content.push_str("============================================================\n");
        content.push_str(&redacted.text);
        if !redacted.text.ends_with('\n') {
            content.push('\n');
        }
        section_summaries.push(DiagnosticsSectionSummary {
            id: section.id.to_string(),
            line_count: section.raw.lines().count(),
            byte_count: redacted.text.len(),
        });
    }

    let redacted_profile = input
        .status
        .active_profile_name
        .as_deref()
        .map(|name| redact_text(name).text);

    let summary = DiagnosticsSummary {
        app_version: input.app_info.version.clone(),
        distribution_mode: input.distribution_mode.clone(),
        connection_phase: phase_label(input.status.phase).to_string(),
        active_profile: redacted_profile,
        interface: input.status.interface.clone(),
        assigned_ip: input.status.assigned_ip.clone(),
        route_count: input.status.routes.len(),
        nrpt_domain_count: input.status.domains.len(),
        dns_count: input.status.dns_servers.len(),
        allowlist_route_count: input.allowlist.routes.len(),
        allowlist_domain_count: input.allowlist.domains.len(),
        log_entries: input.logs.len(),
        redaction_count: total_redactions,
        system_probe_available: input.system.is_available(),
        sections: section_summaries,
    };

    DiagnosticsBundle {
        filename: format!("splitforti-diagnostics-{}.txt", input.generated_at_ms),
        size_bytes: content.len(),
        content,
        summary,
        saved_path: None,
    }
}

/// Skrip PowerShell read-only untuk snapshot adapter/rute/NRPT ringkas.
pub fn system_probe_script() -> &'static str {
    r#"$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
'###ADAPTER###'
Get-NetAdapter | Sort-Object ifIndex | Select-Object -First 12 Name,InterfaceDescription,Status,LinkSpeed,ifIndex | Format-Table -AutoSize | Out-String -Width 200
'###ROUTES###'
$names = @('SplitFortiVPN')
Get-NetAdapter | Where-Object { $_.Name -like '*SplitForti*' -or $_.InterfaceDescription -like '*Wintun*' } | ForEach-Object { $names += $_.Name }
$routeRows = @()
foreach ($name in ($names | Select-Object -Unique)) {
    $routeRows += Get-NetRoute -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue
}
if ($routeRows.Count -eq 0) {
    $routeRows = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue
}
$routeRows | Select-Object -First 100 DestinationPrefix,NextHop,InterfaceAlias,RouteMetric | Format-Table -AutoSize | Out-String -Width 200
'###NRPT###'
Get-DnsClientNrptRule | Select-Object -First 100 Namespace,NameServers,Comment | Format-Table -AutoSize | Out-String -Width 200
"#
}

fn trim_probe_output(text: &str) -> String {
    let text = text.trim();
    if text.chars().count() <= SYSTEM_PROBE_MAX_CHARS {
        text.to_string()
    } else {
        let mut truncated: String = text.chars().take(SYSTEM_PROBE_MAX_CHARS).collect();
        truncated.push_str("\n... (truncated)");
        truncated
    }
}

fn split_probe_sections(output: &str) -> SystemNetworkSnapshot {
    let mut adapter = String::new();
    let mut routes = String::new();
    let mut nrpt = String::new();
    let mut current = "";
    for line in output.lines() {
        match line.trim() {
            "###ADAPTER###" => {
                current = "adapter";
                continue;
            }
            "###ROUTES###" => {
                current = "routes";
                continue;
            }
            "###NRPT###" => {
                current = "nrpt";
                continue;
            }
            _ => {}
        }
        match current {
            "adapter" => {
                adapter.push_str(line);
                adapter.push('\n');
            }
            "routes" => {
                routes.push_str(line);
                routes.push('\n');
            }
            "nrpt" => {
                nrpt.push_str(line);
                nrpt.push('\n');
            }
            _ => {}
        }
    }
    SystemNetworkSnapshot {
        adapter: trim_probe_output(&adapter),
        routes: trim_probe_output(&routes),
        nrpt: trim_probe_output(&nrpt),
    }
}

fn run_probe_with_timeout() -> Result<String, String> {
    #[cfg(not(windows))]
    {
        return Err("System network probe hanya tersedia di Windows.".into());
    }

    #[cfg(windows)]
    {
        let mut command = Command::new("powershell.exe");
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            system_probe_script(),
        ]);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        crate::paths::apply_no_window(&mut command);

        let mut child = command
            .spawn()
            .map_err(|e| format!("Gagal menjalankan system probe: {e}"))?;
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

        let deadline = Instant::now() + SYSTEM_PROBE_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(30));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err("System probe melebihi batas waktu.".into());
                }
            }
        };
        let stdout = stdout_reader.join().unwrap_or_default();
        let stderr = stderr_reader.join().unwrap_or_default();
        if !status.success() && stdout.trim().is_empty() {
            return Err(format!("System probe gagal: {}", stderr.trim()));
        }
        Ok(stdout)
    }
}

/// Jalankan snapshot jaringan read-only; kegagalan hanya menghasilkan snapshot
/// kosong agar ekspor diagnostics tetap berjalan.
pub fn collect_system_network_snapshot() -> SystemNetworkSnapshot {
    match run_probe_with_timeout() {
        Ok(output) => split_probe_sections(&output),
        Err(_) => SystemNetworkSnapshot::default(),
    }
}

/// Mode distribusi aktif (`portable` atau `installer`).
pub fn current_distribution_mode() -> String {
    update::current_mode().as_str().to_string()
}

/// Daftar stream unik untuk ringkasan (tidak dipakai di UI secara langsung,
/// berguna untuk pengujian helper filter).
#[allow(dead_code)]
pub fn unique_streams(entries: &[LogEntry]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut streams = Vec::new();
    for entry in entries {
        if seen.insert(entry.stream.clone()) {
            streams.push(entry.stream.clone());
        }
    }
    streams
}

/// Kumpulan helper untuk unit test modul ini.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AuthPrompt, ReconnectStatus};
    use crate::runtime_info::RuntimeInfo;

    fn sample_status() -> VpnStatus {
        VpnStatus {
            phase: ConnectionPhase::Connected,
            step: ConnectionStep::Ready,
            step_detail: Some("Sesi siap; password=stepsecret".into()),
            active_profile_id: Some("p1".into()),
            active_profile_name: Some("Head Office".into()),
            assigned_ip: Some("10.250.10.25".into()),
            interface: Some("SplitFortiVPN".into()),
            dns_servers: vec!["10.1.8.28".into()],
            routes: vec!["10.0.0.0/8".into(), "192.168.50.0/24".into()],
            domains: vec![".corp.local".into()],
            prompt: Some(AuthPrompt {
                kind: PromptKind::Otp,
                message: "OTP code=123456".into(),
            }),
            last_error: Some("Authorization: Bearer last-error-token".into()),
            warnings: vec!["cookie: session=warning-cookie".into()],
            reconnect: Some(ReconnectStatus {
                phase: ReconnectPhase::Waiting,
                attempt: 1,
                max_attempts: 5,
                delay_seconds: Some(3),
                message: Some("token=reconnect-token".into()),
            }),
        }
    }

    #[test]
    fn redacts_known_secret_patterns() {
        let raw = concat!(
            "password=SuperSecret123 next=keep\n",
            "passwd: my secret phrase\n",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature\n",
            "Cookie: SVPNCOOKIE=forticookievalue; DSID=dsid-cookie\n",
            "Set-Cookie: sessionid=session-cookie\n",
            "X-Fortinet-Auth-Token: topsecret-token\n",
            "otp=654321\n",
            "token: tok_123\n",
            "client_secret=\"shh-client-secret\"\n",
            "{\"password\":\"jsonpass\",\"token\":\"jsontok\"}\n",
            "https://user:urlpass@example.com/path?access_token=urltok&x=1\n",
            "SVPNCOOKIE=forti-cookie-2\n",
            "-----BEGIN PRIVATE KEY-----\n",
            "pem-secret-line-1\n",
            "pem-secret-line-2\n",
            "-----END PRIVATE KEY-----\n",
            "Normal log line remains here\n",
        );
        let redacted = redact_text(raw);
        let text = &redacted.text;
        for secret in [
            "SuperSecret123",
            "my secret phrase",
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
            "forticookievalue",
            "dsid-cookie",
            "session-cookie",
            "topsecret-token",
            "654321",
            "tok_123",
            "shh-client-secret",
            "jsonpass",
            "jsontok",
            "urlpass",
            "urltok",
            "forti-cookie-2",
            "pem-secret-line-1",
            "pem-secret-line-2",
        ] {
            assert!(!text.contains(secret), "secret bocor: {secret}\n{text}");
        }
        assert!(text.contains("password=[REDACTED]"), "{text}");
        assert!(text.contains("Authorization: [REDACTED]"), "{text}");
        assert!(text.contains("Cookie: [REDACTED]"), "{text}");
        assert!(text.contains("[REDACTED PRIVATE KEY]"), "{text}");
        assert!(text.contains("Normal log line remains here"), "{text}");
        assert!(text.contains("next=keep"), "{text}");
        assert!(redacted.redactions >= 10, "redactions={}", redacted.redactions);
    }

    #[test]
    fn redacts_multiline_private_key_and_xml_json() {
        let raw = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\ndef\n-----END OPENSSH PRIVATE KEY-----\n<password>xmlsecret</password>\n{\"Cookie\": \"a=b\"}";
        let redacted = redact_text(raw);
        assert!(!redacted.text.contains("abc"));
        assert!(!redacted.text.contains("def"));
        assert!(!redacted.text.contains("xmlsecret"));
        assert!(!redacted.text.contains("a=b"));
        assert!(redacted.text.contains("<password>[REDACTED]</password>"));
        assert!(redacted.text.contains("\"Cookie\": \"[REDACTED]\""));
    }

    #[test]
    fn timestamp_formats_known_epoch_values() {
        assert_eq!(format_timestamp_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_timestamp_ms(1_709_164_800_123),
            "2024-02-29T00:00:00.123Z"
        );
    }

    #[test]
    fn log_export_filters_and_redacts() {
        let entries = vec![
            LogEntry {
                timestamp_ms: 1_700_000_000_000,
                stream: "app".into(),
                line: "password=log-app-secret".into(),
            },
            LogEntry {
                timestamp_ms: 1_700_000_001_000,
                stream: "stdout".into(),
                line: "Connected successfully".into(),
            },
            LogEntry {
                timestamp_ms: 1_700_000_002_000,
                stream: "stderr".into(),
                line: "Authorization: Bearer stderr-token".into(),
            },
        ];
        let filtered = filter_log_entries(&entries, Some("stderr"), Some("bearer"));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].stream, "stderr");

        let exported = build_log_export(&entries, None, None, 42);
        assert_eq!(exported.entry_count, 3);
        assert!(exported.redaction_count >= 2);
        assert!(exported.content.contains("Connected successfully"));
        assert!(!exported.content.contains("log-app-secret"));
        assert!(!exported.content.contains("stderr-token"));
        assert!(exported.content.contains("password=[REDACTED]"));
        assert_eq!(exported.filename, "splitforti-logs-42.txt");
        assert_eq!(exported.size_bytes, exported.content.len());

        let none = build_log_export(&entries, Some("stdout"), Some("tidak-ada"), 43);
        assert_eq!(none.entry_count, 0);
        assert!(none.content.contains("Entries: 0"));
    }

    #[test]
    fn diagnostics_bundle_contains_summary_and_no_secrets() {
        let app_info = AppInfo {
            version: "0.2.0".into(),
            is_elevated: true,
            resources_ready: true,
            resources_dir: r"C:\res".into(),
            openconnect_path: r"C:\res\openconnect.exe".into(),
            openconnect_version: Some("OpenConnect v9.21".into()),
            config_dir: r"C:\cfg".into(),
            runtime_dir: r"C:\run".into(),
            credential_backend: "Windows Credential Manager".into(),
        };
        let status = sample_status();
        let allowlist = AllowlistPreview {
            routes: vec!["10.0.0.0/8".into()],
            domains: vec![".corp.local".into()],
            errors: Vec::new(),
        };
        let logs = vec![
            LogEntry {
                timestamp_ms: 1_700_000_000_000,
                stream: "app".into(),
                line: "password=diag-log-secret".into(),
            },
            LogEntry {
                timestamp_ms: 1_700_000_001_000,
                stream: "stdout".into(),
                line: "Normal output".into(),
            },
        ];
        let runtime = RuntimeInfo::parse(
            "reason=connect\ntundev=SplitFortiVPN\ntunidx=27\nvpngateway=103.229.164.113\ninternal_ip4_address=10.250.10.25\ninternal_ip4_dns=10.1.8.28\ninternal_ip4_mtu=1354\nroute_count=2\ndummy_route=0\n",
        )
        .unwrap();
        let active_routes = vec!["10.0.0.0/8".to_string(), "192.168.50.0/24".to_string()];
        let system = SystemNetworkSnapshot {
            adapter: "SplitFortiVPN Up".into(),
            routes: "10.0.0.0/8 via SplitFortiVPN".into(),
            nrpt: ".corp.local -> 10.1.8.28".into(),
        };
        let bundle = build_diagnostics_bundle(DiagnosticsInput {
            app_info: &app_info,
            status: &status,
            allowlist: &allowlist,
            logs: &logs,
            runtime_info: Some(&runtime),
            active_routes: &active_routes,
            system: &system,
            network: None,
            distribution_mode: "portable".into(),
            generated_at_ms: 42,
        });

        assert_eq!(bundle.filename, "splitforti-diagnostics-42.txt");
        assert_eq!(bundle.summary.app_version, "0.2.0");
        assert_eq!(bundle.summary.distribution_mode, "portable");
        assert_eq!(bundle.summary.connection_phase, "connected");
        assert_eq!(bundle.summary.route_count, 2);
        assert_eq!(bundle.summary.nrpt_domain_count, 1);
        assert_eq!(bundle.summary.allowlist_route_count, 1);
        assert_eq!(bundle.summary.log_entries, 2);
        assert!(bundle.summary.system_probe_available);
        assert!(bundle.summary.redaction_count >= 5);
        assert_eq!(bundle.summary.sections.len(), 8);
        assert_eq!(
            bundle
                .summary
                .sections
                .iter()
                .map(|section| section.id.as_str())
                .collect::<Vec<_>>(),
            vec![
                "application",
                "connection",
                "adapter",
                "routes",
                "nrpt",
                "allowlist",
                "network",
                "logs"
            ]
        );
        assert_eq!(bundle.size_bytes, bundle.content.len());

        for needle in [
            "Distribution mode: portable",
            "Connection Status",
            "Adapter & Runtime Info",
            "SplitFortiVPN",
            "NRPT / DNS",
            "Global Allowlist",
            "Entries: 2",
            "Normal output",
            "10.0.0.0/8",
        ] {
            assert!(bundle.content.contains(needle), "tidak menemukan {needle}");
        }
        for secret in [
            "stepsecret",
            "123456",
            "last-error-token",
            "warning-cookie",
            "reconnect-token",
            "diag-log-secret",
        ] {
            assert!(
                !bundle.content.contains(secret),
                "secret bocor: {secret}\n{}",
                bundle.content
            );
        }
    }

    #[test]
    fn system_probe_script_has_sections_and_never_writes() {
        let script = system_probe_script();
        assert!(script.contains("###ADAPTER###"));
        assert!(script.contains("###ROUTES###"));
        assert!(script.contains("###NRPT###"));
        assert!(script.contains("Get-NetAdapter"));
        assert!(script.contains("Get-NetRoute"));
        assert!(script.contains("Get-DnsClientNrptRule"));
        assert!(!script.contains("Set-Net"));
        assert!(!script.contains("Remove-Net"));
    }

    #[test]
    fn probe_splitting_truncates_and_splits_sections() {
        let snapshot = split_probe_sections(
            "###ADAPTER###\nAdapter A\n###ROUTES###\nRoute A\n###NRPT###\nRule A\n",
        );
        assert_eq!(snapshot.adapter, "Adapter A");
        assert_eq!(snapshot.routes, "Route A");
        assert_eq!(snapshot.nrpt, "Rule A");
        let huge = format!(
            "###ADAPTER###\n{}",
            "x".repeat(SYSTEM_PROBE_MAX_CHARS + 100)
        );
        let snapshot = split_probe_sections(&huge);
        assert!(snapshot.adapter.contains("truncated"));
        assert!(snapshot.adapter.chars().count() <= SYSTEM_PROBE_MAX_CHARS + 32);
    }

    #[test]
    fn sensitive_helper_detects_redacted_content() {
        assert!(has_sensitive_content("password=abc"));
        assert!(!has_sensitive_content("normal log line"));
    }
}
