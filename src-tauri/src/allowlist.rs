//! Parser dan normalisasi allowlist, gateway, sertifikat, serta builder argumen
//! `openconnect`.
//!
//! Aturan lengkap ada di `ARSITEKTUR.md §4`. Modul ini murni (tanpa I/O) agar
//! mudah diuji.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::Path;
use url::{Host, Url};

use crate::models::{
    AllowlistPreview, VpnProfile, DEFAULT_INTERFACE, DEFAULT_MTU, MAX_MTU, MIN_MTU,
};

/// Jaringan IPv4 dalam notasi CIDR. Alamat selalu alamat network (host bit 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Net {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self, String> {
        if prefix > 32 {
            return Err(format!("prefiks /{prefix} di luar rentang 0..=32"));
        }
        let mask = mask_u32(prefix);
        let network = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self {
            addr: network,
            prefix,
        })
    }

    pub fn from_host(addr: Ipv4Addr) -> Self {
        Self { addr, prefix: 32 }
    }

    /// Parse `a.b.c.d/prefix`. Host bit dimask; hasil selalu alamat network.
    pub fn parse(input: &str) -> Result<Self, String> {
        let s = input.trim();
        let (ip_part, prefix_part) = s
            .split_once('/')
            .ok_or_else(|| format!("CIDR '{s}' harus memakai format alamat/prefiks"))?;
        if prefix_part.contains('/') {
            return Err(format!("CIDR '{s}' memiliki lebih dari satu '/'"));
        }
        let addr: Ipv4Addr = ip_part
            .parse()
            .map_err(|_| format!("alamat IPv4 '{ip_part}' tidak valid"))?;
        if prefix_part.is_empty() || !prefix_part.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("prefiks '/{prefix_part}' tidak valid"));
        }
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("prefiks '/{prefix_part}' tidak valid"))?;
        Self::new(addr, prefix)
    }

    pub fn addr(self) -> Ipv4Addr {
        self.addr
    }

    pub fn prefix(self) -> u8 {
        self.prefix
    }

    pub fn netmask_u32(self) -> u32 {
        mask_u32(self.prefix)
    }

    pub fn netmask(self) -> Ipv4Addr {
        Ipv4Addr::from(self.netmask_u32())
    }

    pub fn cidr(self) -> String {
        format!("{}/{}", self.addr, self.prefix)
    }

    pub fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.netmask_u32()) == u32::from(self.addr)
    }
}

fn mask_u32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

/// Parse pola IPv4 dengan wildcard di akhir: `10.*`, `192.168.*`,
/// `10.1.2.*`, atau `10.*.*.*`.
///
/// Mengembalikan `None` bila input bukan pola wildcard IPv4 (mis. wildcard
/// domain `*.example.com`).
fn parse_ipv4_wildcard(entry: &str) -> Option<Result<Ipv4Net, String>> {
    if !entry.contains('*') {
        return None;
    }
    let first = entry.chars().next()?;
    if !first.is_ascii_digit() {
        return None;
    }
    if !entry
        .chars()
        .all(|c| c.is_ascii_digit() || c == '.' || c == '*')
    {
        return None;
    }
    let parts: Vec<&str> = entry.split('.').collect();
    if parts.len() > 4 {
        return Some(Err(format!(
            "pola IPv4 '{entry}' maksimal 4 oktet, mis. 10.* atau 192.168.*"
        )));
    }
    let mut octets = [0u8; 4];
    let mut wildcard_started = false;
    let mut numeric_count = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if *part == "*" {
            wildcard_started = true;
            continue;
        }
        if part.is_empty() {
            return Some(Err(format!("pola IPv4 '{entry}' memiliki oktet kosong")));
        }
        if wildcard_started {
            return Some(Err(format!(
                "wildcard IPv4 '{entry}' hanya boleh di bagian akhir, mis. 10.* atau 192.168.*"
            )));
        }
        if !part.chars().all(|c| c.is_ascii_digit()) {
            return Some(Err(format!("pola IPv4 '{entry}' tidak valid")));
        }
        let value: u16 = match part.parse() {
            Ok(v) => v,
            Err(_) => return Some(Err(format!("oktet '{part}' pada '{entry}' tidak valid"))),
        };
        if value > 255 {
            return Some(Err(format!(
                "oktet '{part}' pada '{entry}' di luar rentang 0..=255"
            )));
        }
        octets[i] = value as u8;
        numeric_count += 1;
    }
    if !wildcard_started {
        return None;
    }
    if numeric_count == 0 {
        return Some(Err(format!(
            "pola IPv4 '{entry}' membutuhkan minimal satu oktet angka"
        )));
    }
    let prefix = (numeric_count * 8) as u8;
    Some(Ipv4Net::new(Ipv4Addr::from(octets), prefix))
}

/// Parse teks allowlist (satu entri per baris, `#` komentar).
///
/// Kesalahan tidak menghentikan parsing baris lain; semuanya dikumpulkan di
/// `errors` dengan nomor baris. Entri duplikat dibuang dengan mempertahankan
/// kemunculan pertama.
pub fn parse_allowlist_text(text: &str) -> AllowlistPreview {
    let mut preview = AllowlistPreview::default();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_line_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        match parse_allowlist_entry(line) {
            Ok(ParsedEntry::Route(route)) => {
                let cidr = route.cidr();
                if !preview.routes.contains(&cidr) {
                    preview.routes.push(cidr);
                }
            }
            Ok(ParsedEntry::Domain(domain)) => {
                if !preview.domains.contains(&domain) {
                    preview.domains.push(domain);
                }
            }
            Err(message) => {
                preview
                    .errors
                    .push(format!("Baris {line_no}: {message} (entri: '{}')", ellipsize(line)));
            }
        }
    }
    preview
}

/// Normalisasi daftar rute dan domain kanonik (mis. dari berkas backup JSON).
/// Entri yang tidak valid dilewati dan dilaporkan di `errors`.
pub fn normalize_allowlist_lists(routes: &[String], domains: &[String]) -> AllowlistPreview {
    let mut preview = AllowlistPreview::default();
    for raw in routes {
        match normalize_route_entry(raw) {
            Ok(route) => {
                let cidr = route.cidr();
                if !preview.routes.contains(&cidr) {
                    preview.routes.push(cidr);
                }
            }
            Err(message) => preview.errors.push(format!(
                "Rute '{}' tidak valid: {message}",
                ellipsize(raw.trim())
            )),
        }
    }
    for raw in domains {
        match normalize_internal_domain_entry(raw) {
            Ok(domain) => {
                if !preview.domains.contains(&domain) {
                    preview.domains.push(domain);
                }
            }
            Err(message) => preview.errors.push(format!(
                "Domain '{}' tidak valid: {message}",
                ellipsize(raw.trim())
            )),
        }
    }
    preview
}

fn strip_line_comment(line: &str) -> &str {
    // '#' di awal baris atau didahului spasi dianggap komentar; '#' di dalam URL
    // (mis. fragmen) tidak dipotong.
    let mut prev_ws = true;
    for (idx, ch) in line.char_indices() {
        if ch == '#' && prev_ws {
            return &line[..idx];
        }
        prev_ws = ch.is_whitespace();
    }
    line
}

fn ellipsize(s: &str) -> String {
    const MAX: usize = 80;
    if s.chars().count() <= MAX {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(MAX).collect();
        out.push_str("...");
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedEntry {
    Route(Ipv4Net),
    Domain(String),
}

/// Target yang sudah dinormalisasi dengan parser allowlist yang sama.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistTarget {
    Route(Ipv4Net),
    Domain(String),
}

impl AllowlistTarget {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Route(_) => "ipv4",
            Self::Domain(_) => "domain",
        }
    }

    pub fn normalized(&self) -> String {
        match self {
            Self::Route(net) => net.cidr(),
            Self::Domain(domain) => domain.clone(),
        }
    }
}

/// Normalisasi target IP/domain/URL dengan parser yang sama dengan allowlist.
pub fn parse_allowlist_target(raw: &str) -> Result<AllowlistTarget, String> {
    let entry = raw.trim();
    if entry.is_empty() {
        return Err("Target wajib diisi (IP, domain, atau URL)".into());
    }
    match parse_allowlist_entry(entry)? {
        ParsedEntry::Route(net) => Ok(AllowlistTarget::Route(net)),
        ParsedEntry::Domain(domain) => Ok(AllowlistTarget::Domain(domain)),
    }
}

/// Hasil tes allowlist untuk satu IP/domain/URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistTestResult {
    pub input: String,
    pub valid: bool,
    pub error: Option<String>,
    /// `ipv4`, `domain`, atau `unknown` bila input tidak valid.
    pub kind: String,
    /// Bentuk kanonik (CIDR IPv4 atau domain/NRPT namespace).
    pub normalized: String,
    pub matched: bool,
    pub via_vpn: bool,
    /// `route`, `domain_exact`, `domain_suffix`, atau `none`.
    pub match_type: String,
    /// `tunnel`, `nrpt_dns`, atau `direct`.
    pub decision: String,
    pub matched_rule: Option<String>,
    pub matched_rules: Vec<String>,
}

impl AllowlistTestResult {
    fn invalid(input: &str, kind: &str, normalized: &str, error: String) -> Self {
        Self {
            input: input.to_string(),
            valid: false,
            error: Some(error),
            kind: kind.to_string(),
            normalized: normalized.to_string(),
            matched: false,
            via_vpn: false,
            match_type: "none".into(),
            decision: "direct".into(),
            matched_rule: None,
            matched_rules: Vec::new(),
        }
    }
}

fn networks_overlap(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(b.addr()) || b.contains(a.addr())
}

fn domain_rule_matches(rule: &str, target: &str) -> bool {
    let target_host = target.strip_prefix('.').unwrap_or(target);
    if let Some(suffix) = rule.strip_prefix('.') {
        target_host == suffix || target_host.ends_with(&format!(".{suffix}"))
    } else {
        target == rule
    }
}

/// Uji apakah target IP/domain/URL cocok dengan allowlist global dan apakah
/// akan lewat VPN. Memakai parser dan normalisasi yang sama dengan koneksi.
pub fn test_allowlist_target(allowlist: &AllowlistPreview, target: &str) -> AllowlistTestResult {
    let raw = target.trim();
    let parsed = match parse_allowlist_target(raw) {
        Ok(parsed) => parsed,
        Err(error) => return AllowlistTestResult::invalid(raw, "unknown", "", error),
    };
    let kind = parsed.kind();
    let normalized = parsed.normalized();
    let effective = match connect_allowlist(allowlist) {
        Ok(effective) => effective,
        Err(error) => {
            return AllowlistTestResult::invalid(
                raw,
                kind,
                &normalized,
                format!("Allowlist tidak valid: {error}"),
            );
        }
    };

    let mut matched_rules: Vec<String> = Vec::new();
    let mut exact_domain_match = false;
    let mut suffix_domain_match = false;
    let match_type = match &parsed {
        AllowlistTarget::Route(target_net) => {
            for rule in &effective.routes {
                if networks_overlap(*rule, *target_net) {
                    matched_rules.push(rule.cidr());
                }
            }
            if matched_rules.is_empty() {
                "none"
            } else {
                "route"
            }
        }
        AllowlistTarget::Domain(domain) => {
            // Aturan exact ditampilkan lebih dulu karena lebih spesifik.
            for rule in &effective.domains {
                if !rule.starts_with('.') && domain_rule_matches(rule, domain) {
                    exact_domain_match = true;
                    matched_rules.push(rule.clone());
                }
            }
            for rule in &effective.domains {
                if rule.starts_with('.') && domain_rule_matches(rule, domain) {
                    suffix_domain_match = true;
                    matched_rules.push(rule.clone());
                }
            }
            if exact_domain_match {
                "domain_exact"
            } else if suffix_domain_match {
                "domain_suffix"
            } else {
                "none"
            }
        }
    };

    let matched = !matched_rules.is_empty();
    let decision = if !matched {
        "direct"
    } else if kind == "ipv4" {
        "tunnel"
    } else {
        "nrpt_dns"
    };

    AllowlistTestResult {
        input: raw.to_string(),
        valid: true,
        error: None,
        kind: kind.to_string(),
        normalized,
        matched,
        via_vpn: matched,
        match_type: match_type.to_string(),
        decision: decision.to_string(),
        matched_rule: matched_rules.first().cloned(),
        matched_rules,
    }
}

fn parse_allowlist_entry(raw: &str) -> Result<ParsedEntry, String> {
    let entry = raw.trim();
    if entry.is_empty() {
        return Err("entri kosong".into());
    }
    if entry.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("entri tidak boleh mengandung spasi".into());
    }

    // URL: ambil host, abaikan skema/path/port.
    if entry.contains("://") {
        let url = Url::parse(entry).map_err(|_| format!("URL '{entry}' tidak valid"))?;
        return match url.host() {
            Some(Host::Ipv4(ip)) => Ok(ParsedEntry::Route(Ipv4Net::from_host(ip))),
            Some(Host::Ipv6(_)) => Err("IPv6 belum didukung; gunakan alamat IPv4".into()),
            Some(Host::Domain(domain)) => {
                // Skema non-khusus (mis. ssh://) tidak mem-parse IPv4 menjadi Host::Ipv4.
                if let Ok(ip) = domain.parse::<Ipv4Addr>() {
                    return Ok(ParsedEntry::Route(Ipv4Net::from_host(ip)));
                }
                if looks_like_ipv4(domain) {
                    return Err(format!("alamat IPv4 '{domain}' tidak valid"));
                }
                let normalized = normalize_domain(domain)?;
                Ok(ParsedEntry::Domain(normalized))
            }
            None => Err(format!("URL '{entry}' tidak memiliki host")),
        };
    }

    // Pola IPv4 wildcard: 10.*, 192.168.*, 10.1.2.*
    if let Some(result) = parse_ipv4_wildcard(entry) {
        return result.map(ParsedEntry::Route);
    }

    // Wildcard suffix: *.example.com
    if let Some(rest) = entry.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') {
            return Err("wildcard hanya boleh di awal, mis. *.example.com".into());
        }
        let domain = normalize_domain(rest)?;
        return Ok(ParsedEntry::Domain(format!(".{domain}")));
    }

    // Suffix eksplisit: .example.com
    if let Some(rest) = entry.strip_prefix('.') {
        if rest.is_empty() || rest.contains('*') {
            return Err("suffix domain tidak valid, mis. .example.com".into());
        }
        let domain = normalize_domain(rest)?;
        return Ok(ParsedEntry::Domain(format!(".{domain}")));
    }

    // CIDR (mengandung '/').
    if entry.contains('/') {
        return Ipv4Net::parse(entry).map(ParsedEntry::Route);
    }

    // IPv4 tunggal.
    if let Ok(ip) = entry.parse::<Ipv4Addr>() {
        return Ok(ParsedEntry::Route(Ipv4Net::from_host(ip)));
    }

    // IPv6 tanpa kurung (lebih dari satu titik dua) tidak didukung.
    let colon_count = entry.matches(':').count();
    if entry.starts_with('[') || colon_count > 1 {
        return Err("IPv6 belum didukung; gunakan alamat IPv4".into());
    }

    // host:port atau ip:port
    if colon_count == 1 {
        let (host_part, port_part) = entry.split_once(':').expect("satu titik dua");
        if host_part.is_empty() {
            return Err("host sebelum ':' kosong".into());
        }
        if port_part.is_empty() || !port_part.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("port '{port_part}' tidak valid"));
        }
        let port: u32 = port_part
            .parse()
            .map_err(|_| format!("port '{port_part}' tidak valid"))?;
        if !(1..=65535).contains(&port) {
            return Err(format!("port {port} di luar rentang 1..=65535"));
        }
        if let Ok(ip) = host_part.parse::<Ipv4Addr>() {
            return Ok(ParsedEntry::Route(Ipv4Net::from_host(ip)));
        }
        if looks_like_ipv4(host_part) {
            return Err(format!("alamat IPv4 '{host_part}' tidak valid"));
        }
        return normalize_domain(host_part).map(ParsedEntry::Domain);
    }

    if looks_like_ipv4(entry) {
        return Err(format!("alamat IPv4 '{entry}' tidak valid"));
    }

    normalize_domain(entry).map(ParsedEntry::Domain)
}

fn looks_like_ipv4(s: &str) -> bool {
    s.contains('.') && s.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Validasi dan normalisasi domain: huruf kecil, tanpa titik di akhir.
pub fn normalize_domain(input: &str) -> Result<String, String> {
    let mut domain = input.trim().to_ascii_lowercase();
    if let Some(stripped) = domain.strip_suffix('.') {
        domain = stripped.to_string();
    }
    if domain.is_empty() {
        return Err("domain kosong".into());
    }
    if domain.contains('*') {
        return Err("wildcard hanya boleh di awal ( *.example.com )".into());
    }
    if domain.len() > 253 {
        return Err("domain lebih dari 253 karakter".into());
    }
    for label in domain.split('.') {
        if label.is_empty() {
            return Err("domain memiliki label kosong".into());
        }
        if label.len() > 63 {
            return Err("label domain lebih dari 63 karakter".into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("label '{label}' tidak boleh diawali/diakhiri '-'"));
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(format!(
                "label '{label}' hanya boleh berisi huruf, angka, dan '-'"
            ));
        }
    }
    Ok(domain)
}

fn normalize_route_entry(input: &str) -> Result<Ipv4Net, String> {
    let entry = input.trim();
    if entry.is_empty() {
        return Err("rute kosong".into());
    }
    if entry.contains("://") {
        return match parse_allowlist_entry(entry)? {
            ParsedEntry::Route(r) => Ok(r),
            ParsedEntry::Domain(_) => Err(format!("'{entry}' adalah domain, bukan IP/CIDR")),
        };
    }
    if let Some(result) = parse_ipv4_wildcard(entry) {
        return result;
    }
    if entry.contains('/') {
        return Ipv4Net::parse(entry);
    }
    if let Ok(ip) = entry.parse::<Ipv4Addr>() {
        return Ok(Ipv4Net::from_host(ip));
    }
    if let Some((host, port)) = entry.split_once(':') {
        if !entry.contains("::") && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                let port: u32 = port.parse().map_err(|_| format!("port '{port}' tidak valid"))?;
                if (1..=65535).contains(&port) {
                    return Ok(Ipv4Net::from_host(ip));
                }
                return Err(format!("port {port} di luar rentang 1..=65535"));
            }
        }
    }
    Err(format!("'{entry}' bukan alamat IP atau CIDR IPv4 yang valid"))
}

fn normalize_internal_domain_entry(input: &str) -> Result<String, String> {
    let entry = input.trim();
    if entry.is_empty() {
        return Err("domain kosong".into());
    }
    if entry.contains("://") {
        return match parse_allowlist_entry(entry)? {
            ParsedEntry::Domain(d) => Ok(d),
            ParsedEntry::Route(_) => Err(format!("'{entry}' adalah IP/CIDR, bukan domain")),
        };
    }
    if let Some(rest) = entry.strip_prefix("*.") {
        let domain = normalize_domain(rest)?;
        return Ok(format!(".{domain}"));
    }
    if let Some(rest) = entry.strip_prefix('.') {
        let domain = normalize_domain(rest)?;
        return Ok(format!(".{domain}"));
    }
    if entry.contains('/')
        || entry.parse::<Ipv4Addr>().is_ok()
        || looks_like_ipv4(entry)
        || parse_ipv4_wildcard(entry).is_some()
    {
        return Err(format!("'{entry}' adalah IP/CIDR, bukan domain"));
    }
    let host = if let Some((host, port)) = entry.split_once(':') {
        if host.contains(':') || port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("domain '{entry}' tidak valid"));
        }
        host
    } else {
        entry
    };
    normalize_domain(host)
}

/// Normalisasi gateway ke bentuk `host:port` (port default 443).
pub fn normalize_gateway(input: &str) -> Result<String, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("Gateway wajib diisi (contoh: vpn.example.com:10443)".into());
    }
    let candidate = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let url = Url::parse(&candidate)
        .map_err(|_| format!("Gateway '{raw}' tidak valid; gunakan host:port, mis. vpn.example.com:10443"))?;
    if !matches!(url.scheme(), "https" | "http") {
        return Err(format!("Skema URL gateway '{}' tidak didukung; gunakan https://", url.scheme()));
    }
    let host = match url.host() {
        Some(Host::Ipv4(ip)) => ip.to_string(),
        Some(Host::Ipv6(ip)) => format!("[{ip}]"),
        Some(Host::Domain(domain)) => normalize_domain(domain)?,
        None => return Err(format!("Gateway '{raw}' tidak memiliki host")),
    };
    // Port eksplisit dari URL; jika tidak ada, gunakan 443 (termasuk input http://).
    let port = url.port().unwrap_or(443);
    Ok(format!("{host}:{port}"))
}

/// Konversi 64 digit hex SHA-256 menjadi `pin-sha256:<base64>`.
pub fn hex_sha256_to_pin(hex: &str) -> Result<String, String> {
    let h = hex.trim();
    if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("fingerprint SHA-256 harus 64 digit heksadesimal".into());
    }
    let mut bytes = Vec::with_capacity(32);
    for i in (0..64).step_by(2) {
        let byte = u8::from_str_radix(&h[i..i + 2], 16)
            .map_err(|_| "fingerprint SHA-256 tidak valid".to_string())?;
        bytes.push(byte);
    }
    Ok(format!("pin-sha256:{}", BASE64.encode(bytes)))
}

/// Normalisasi pin sertifikat server.
///
/// Menerima `pin-sha256:<base64>`, `sha256:<64 hex>`, atau 64 digit hex polos.
/// String kosong menjadi `None`.
pub fn normalize_server_cert(input: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = input.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Some(rest) = raw.strip_prefix("pin-sha256:") {
        let rest = rest.trim();
        let decoded = BASE64
            .decode(rest)
            .map_err(|_| "Pin sertifikat pin-sha256 harus base64 yang valid".to_string())?;
        if decoded.len() != 32 {
            return Err("Pin sertifikat pin-sha256 harus berisi 32 byte (SHA-256)".into());
        }
        // Pastikan bentuk kanonik (padding benar).
        if BASE64.encode(&decoded) != rest {
            return Err("Pin sertifikat pin-sha256 bukan base64 kanonik".into());
        }
        return Ok(Some(format!("pin-sha256:{rest}")));
    }
    if let Some(rest) = raw.strip_prefix("sha256:") {
        let h = rest.trim();
        if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Pin sertifikat sha256 harus 64 digit heksadesimal".into());
        }
        return Ok(Some(format!("sha256:{}", h.to_ascii_lowercase())));
    }
    // 64 hex polos (format openfortivpn trusted-cert) -> pin-sha256.
    if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return hex_sha256_to_pin(raw).map(Some);
    }
    Err(
        "Format pin sertifikat tidak dikenal; gunakan pin-sha256:<base64>, sha256:<64 hex>, atau 64 digit hex"
            .into(),
    )
}

/// Normalisasi profil (nama, gateway, username, authgroup, cert, MTU, allowlist).
///
/// Allowlist boleh kosong saat menyimpan draf; koneksi memakai
/// [`connect_allowlist`] yang mewajibkan minimal satu entri.
pub fn normalize_profile(mut profile: VpnProfile) -> Result<VpnProfile, String> {
    profile.name = profile.name.trim().to_string();
    if profile.name.is_empty() {
        return Err("Nama profil wajib diisi".into());
    }
    if profile.name.chars().count() > 100 {
        return Err("Nama profil maksimal 100 karakter".into());
    }
    profile.gateway = normalize_gateway(&profile.gateway)?;
    profile.username = profile.username.trim().to_string();
    profile.authgroup = profile
        .authgroup
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    profile.server_cert = normalize_server_cert(profile.server_cert.as_deref())?;
    if !(MIN_MTU..=MAX_MTU).contains(&profile.mtu) {
        return Err(format!(
            "MTU harus di antara {MIN_MTU} dan {MAX_MTU} (saat ini {})",
            profile.mtu
        ));
    }

    // Normalisasi ulang daftar kanonik (defensif terhadap JSON yang diedit manual).
    let mut routes: Vec<String> = Vec::new();
    for raw in &profile.split_routes {
        let route = normalize_route_entry(raw).map_err(|e| format!("Rute '{raw}' tidak valid: {e}"))?;
        let cidr = route.cidr();
        if !routes.contains(&cidr) {
            routes.push(cidr);
        }
    }
    let mut domains: Vec<String> = Vec::new();
    for raw in &profile.internal_domains {
        let domain = normalize_internal_domain_entry(raw)
            .map_err(|e| format!("Domain internal '{raw}' tidak valid: {e}"))?;
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    profile.split_routes = routes;
    profile.internal_domains = domains;

    // Metadata manajemen profil (Sesi 16); field opsional agar JSON lama tetap terbaca.
    profile.group = profile
        .group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(group) = &profile.group {
        if group.chars().count() > 60 {
            return Err("Grup profil maksimal 60 karakter".into());
        }
    }
    let mut tags: Vec<String> = Vec::new();
    for raw in &profile.tags {
        let tag = raw.trim();
        if tag.is_empty() {
            continue;
        }
        if tag.chars().count() > 32 {
            return Err("Tag profil maksimal 32 karakter".into());
        }
        if !tags.iter().any(|t| t.to_lowercase() == tag.to_lowercase()) {
            tags.push(tag.to_string());
        }
    }
    if tags.len() > 20 {
        return Err("Tag profil maksimal 20".into());
    }
    profile.tags = tags;
    if profile.order < 0 {
        return Err("Urutan profil tidak boleh negatif".into());
    }
    if let Some(config) = profile.totp.take() {
        profile.totp = Some(crate::totp::normalize_config(config)?);
    }
    Ok(profile)
}

/// Allowlist efektif yang siap dipakai engine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectiveAllowlist {
    pub routes: Vec<Ipv4Net>,
    pub domains: Vec<String>,
}

/// Ambil allowlist global yang sudah dinormalisasi.
pub fn connect_allowlist(allowlist: &AllowlistPreview) -> Result<EffectiveAllowlist, String> {
    let mut out = EffectiveAllowlist::default();
    for raw in &allowlist.routes {
        let route = normalize_route_entry(raw).map_err(|e| format!("Rute '{raw}' tidak valid: {e}"))?;
        if !out.routes.contains(&route) {
            out.routes.push(route);
        }
    }
    for raw in &allowlist.domains {
        let domain = normalize_internal_domain_entry(raw)
            .map_err(|e| format!("Domain internal '{raw}' tidak valid: {e}"))?;
        if !out.domains.contains(&domain) {
            out.domains.push(domain);
        }
    }
    Ok(out)
}

/// Validasi tambahan sebelum membuka koneksi (memakai allowlist global).
pub fn validate_for_connect(
    profile: &VpnProfile,
    allowlist: &AllowlistPreview,
) -> Result<EffectiveAllowlist, String> {
    if profile.name.trim().is_empty() {
        return Err("Nama profil wajib diisi".into());
    }
    normalize_gateway(&profile.gateway)?;
    if profile.username.trim().is_empty() {
        return Err("Username wajib diisi sebelum menghubungkan".into());
    }
    if !(MIN_MTU..=MAX_MTU).contains(&profile.mtu) {
        return Err(format!("MTU tidak valid (harus {MIN_MTU}..={MAX_MTU})"));
    }
    normalize_server_cert(profile.server_cert.as_deref())?;
    let effective = connect_allowlist(allowlist)?;
    if effective.routes.is_empty() && effective.domains.is_empty() {
        return Err(
            "Allowlist global masih kosong; tambahkan minimal satu domain, URL, IP, CIDR, atau pola seperti 10.* / *.domain.com lewat menu Allowlist"
                .into(),
        );
    }
    Ok(effective)
}

/// Bangun argumen `openconnect` (tanpa nama program). Gateway menjadi argumen terakhir.
pub fn build_openconnect_args(profile: &VpnProfile, script_path: &Path) -> Result<Vec<String>, String> {
    let normalized = normalize_profile(profile.clone())?;
    if normalized.username.trim().is_empty() {
        return Err("Username wajib diisi sebelum menghubungkan".into());
    }

    let mut args: Vec<String> = Vec::new();
    args.push(format!("--protocol={}", normalized.protocol.as_str()));
    if normalized.no_dtls {
        args.push("--no-dtls".to_string());
    }
    args.push(format!("--mtu={}", normalized.mtu));
    args.push("--timestamp".to_string());
    args.push(format!("--user={}", normalized.username));
    args.push("--passwd-on-stdin".to_string());
    args.push(format!("--interface={DEFAULT_INTERFACE}"));
    args.push(format!("--script={}", script_path.display()));
    if let Some(cert) = &normalized.server_cert {
        args.push(format!("--servercert={cert}"));
    }
    if let Some(group) = &normalized.authgroup {
        args.push(format!("--authgroup={group}"));
    }
    args.push(normalized.gateway);
    Ok(args)
}

/// Nilai default MTU yang diekspor untuk UI/importer.
pub const fn default_mtu() -> u16 {
    DEFAULT_MTU
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile() -> VpnProfile {
        VpnProfile {
            id: "p1".into(),
            name: "Kantor".into(),
            protocol: crate::models::VpnProtocol::Fortinet,
            gateway: "vpn.example.com:10443".into(),
            username: "alice".into(),
            server_cert: Some("pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
            authgroup: Some("staff".into()),
            no_dtls: true,
            mtu: 1354,
            split_routes: vec!["10.0.0.0/8".into()],
            internal_domains: vec![".example.co.id".into()],
            group: None,
            tags: Vec::new(),
            order: 0,
            last_used_at: None,
            totp: None,
        }
    }

    #[test]
    fn ipv4net_normalizes_host_bits() {
        let net = Ipv4Net::parse("10.1.2.3/24").unwrap();
        assert_eq!(net.cidr(), "10.1.2.0/24");
        assert_eq!(net.netmask(), Ipv4Addr::new(255, 255, 255, 0));
        assert!(net.contains(Ipv4Addr::new(10, 1, 2, 200)));
        assert!(!net.contains(Ipv4Addr::new(10, 1, 3, 1)));
    }

    #[test]
    fn ipv4net_handles_zero_and_thirty_two_prefix() {
        let any = Ipv4Net::parse("0.0.0.0/0").unwrap();
        assert_eq!(any.netmask(), Ipv4Addr::new(0, 0, 0, 0));
        assert!(any.contains(Ipv4Addr::new(8, 8, 8, 8)));
        let host = Ipv4Net::parse("192.168.1.9/32").unwrap();
        assert_eq!(host.cidr(), "192.168.1.9/32");
        assert_eq!(host.netmask(), Ipv4Addr::new(255, 255, 255, 255));
    }

    #[test]
    fn ipv4net_rejects_bad_input() {
        assert!(Ipv4Net::parse("10.0.0.0/33").is_err());
        assert!(Ipv4Net::parse("10.0.0.0/-1").is_err());
        assert!(Ipv4Net::parse("10.0.0.0/").is_err());
        assert!(Ipv4Net::parse("10.0.0.0/8/9").is_err());
        assert!(Ipv4Net::parse("10.0.0.999/8").is_err());
        assert!(Ipv4Net::parse("10.0.0.0").is_err());
    }

    #[test]
    fn allowlist_handles_all_entry_forms() {
        let text = r#"
            # komentar penuh
            10.0.0.0/8
            10.1.2.3/24 # host bits dinormalisasi
            192.168.15.10
            192.168.15.11:8443
            https://10.1.2.3/app
            gitlab.example.co.id
            https://GitLab2.Example.co.id/path?q=1#frag
            *.example.co.id
            .pln.co.id
            example.com.
            10.0.0.0/8
        "#;
        let p = parse_allowlist_text(text);
        assert!(p.errors.is_empty(), "{:?}", p.errors);
        assert_eq!(
            p.routes,
            vec![
                "10.0.0.0/8",
                "10.1.2.0/24",
                "192.168.15.10/32",
                "192.168.15.11/32",
                "10.1.2.3/32",
            ]
        );
        assert_eq!(
            p.domains,
            vec![
                "gitlab.example.co.id",
                "gitlab2.example.co.id",
                ".example.co.id",
                ".pln.co.id",
                "example.com",
            ]
        );
    }

    #[test]
    fn allowlist_collects_errors_with_line_numbers() {
        let p = parse_allowlist_text("10.0.0.0/8\n2001:db8::1\nfoo_bar\n999.1.1.1\n10.0.0.0/33\n");
        assert_eq!(p.routes, vec!["10.0.0.0/8"]);
        assert!(p.domains.is_empty());
        assert_eq!(p.errors.len(), 4, "{:?}", p.errors);
        assert!(p.errors[0].starts_with("Baris 2:"));
        assert!(p.errors[1].starts_with("Baris 3:"));
        assert!(p.errors[2].starts_with("Baris 4:"));
        assert!(p.errors[3].starts_with("Baris 5:"));
    }

    #[test]
    fn allowlist_does_not_treat_bare_domain_as_suffix() {
        let p = parse_allowlist_text("example.com\n.example.com\n*.example.com\n");
        assert_eq!(p.domains, vec!["example.com", ".example.com"]);
        assert!(p.errors.is_empty());
    }

    #[test]
    fn allowlist_strips_inline_comment_but_keeps_url_fragment() {
        let p = parse_allowlist_text("https://intranet.example.com/#/dashboard # halaman utama");
        assert!(p.errors.is_empty(), "{:?}", p.errors);
        assert_eq!(p.domains, vec!["intranet.example.com"]);
    }

    #[test]
    fn allowlist_accepts_url_ip_with_port() {
        let p = parse_allowlist_text("https://10.20.30.40:8443/login\nssh://10.20.30.41/x\n");
        assert_eq!(p.routes, vec!["10.20.30.40/32", "10.20.30.41/32"]);
        assert!(p.errors.is_empty());
    }

    #[test]
    fn allowlist_accepts_ipv4_wildcards_and_domain_wildcards() {
        let p = parse_allowlist_text(
            "10.*\n192.168.*\n10.1.*\n10.1.2.*\n10.*.*.*\n*.domain.com\n*.Example.CO.ID\n",
        );
        assert!(p.errors.is_empty(), "{:?}", p.errors);
        assert_eq!(
            p.routes,
            vec![
                "10.0.0.0/8",
                "192.168.0.0/16",
                "10.1.0.0/16",
                "10.1.2.0/24",
            ]
        );
        assert_eq!(p.domains, vec![".domain.com", ".example.co.id"]);

        let bad = parse_allowlist_text("10.*.5\n10*\n10.256.*\n10.1.2.3.4.*\n");
        assert_eq!(bad.errors.len(), 4, "{:?}", bad.errors);
        assert!(bad.errors[0].contains("akhir"), "{:?}", bad.errors);
        assert!(bad.errors[2].contains("0..=255"), "{:?}", bad.errors);
        assert!(bad.errors[3].contains("maksimal 4"), "{:?}", bad.errors);
    }

    #[test]
    fn gateway_is_normalized() {
        assert_eq!(normalize_gateway("vpn.example.com").unwrap(), "vpn.example.com:443");
        assert_eq!(
            normalize_gateway("VPN.Example.com:10443").unwrap(),
            "vpn.example.com:10443"
        );
        assert_eq!(
            normalize_gateway("https://vpn.example.com:10443/remote/login").unwrap(),
            "vpn.example.com:10443"
        );
        assert_eq!(
            normalize_gateway("103.229.164.113:10443").unwrap(),
            "103.229.164.113:10443"
        );
        assert_eq!(
            normalize_gateway("https://[2001:db8::1]:8443/").unwrap(),
            "[2001:db8::1]:8443"
        );
        assert_eq!(normalize_gateway("http://vpn.example.com").unwrap(), "vpn.example.com:443");
    }

    #[test]
    fn gateway_rejects_bad_input() {
        assert!(normalize_gateway("").is_err());
        assert!(normalize_gateway("vpn.example.com:99999").is_err());
        assert!(normalize_gateway("vpn.example.com:abc").is_err());
        assert!(normalize_gateway("ftp://vpn.example.com").is_err());
        assert!(normalize_gateway("bad host").is_err());
        assert!(normalize_gateway("https://").is_err());
    }

    #[test]
    fn certificate_pin_normalization() {
        let hex = "00".repeat(32);
        let expected = format!("pin-sha256:{}", BASE64.encode([0u8; 32]));
        assert_eq!(normalize_server_cert(Some(&hex)).unwrap().unwrap(), expected);
        assert_eq!(normalize_server_cert(Some(&*hex.to_uppercase())).unwrap().unwrap(), expected);
        assert_eq!(
            normalize_server_cert(Some(&expected)).unwrap().unwrap(),
            expected
        );
        assert_eq!(
            normalize_server_cert(Some(&format!("sha256:{}", hex.to_uppercase())))
                .unwrap()
                .unwrap(),
            format!("sha256:{hex}")
        );
        assert_eq!(normalize_server_cert(Some("  ")).unwrap(), None);
        assert_eq!(normalize_server_cert(None).unwrap(), None);
    }

    #[test]
    fn certificate_pin_rejects_bad_input() {
        assert!(normalize_server_cert(Some("abc")).is_err());
        assert!(normalize_server_cert(Some("pin-sha256:abc")).is_err());
        assert!(normalize_server_cert(Some(&format!("sha256:{}", "zz".repeat(32)))).is_err());
        assert!(normalize_server_cert(Some("pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
            .is_err()); // 32 byte tanpa paddingkanonik? 44 char 'A' = 33 byte
    }

    #[test]
    fn known_fingerprint_conversion_matches_openconnect_format() {
        // Digest dari contoh vpn-lms.ps1: pin-sha256:ppHsUo+TLiwraj9NNC9OxcApJ8ksgvQWC1vLMpyIwNg=
        let pin = "pin-sha256:ppHsUo+TLiwraj9NNC9OxcApJ8ksgvQWC1vLMpyIwNg=";
        let bytes = BASE64.decode(pin.trim_start_matches("pin-sha256:")).unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex_sha256_to_pin(&hex).unwrap(), pin);
    }

    #[test]
    fn normalize_profile_validates_fields() {
        let mut profile = sample_profile();
        profile.name = "  Kantor  ".into();
        profile.split_routes = vec!["10.1.2.3/24".into(), "10.1.2.0/24".into()];
        profile.internal_domains = vec!["GitLab.Example.com".into(), "gitlab.example.com".into()];
        let p = normalize_profile(profile).unwrap();
        assert_eq!(p.name, "Kantor");
        assert_eq!(p.split_routes, vec!["10.1.2.0/24"]);
        assert_eq!(p.internal_domains, vec!["gitlab.example.com"]);

        let mut bad = sample_profile();
        bad.name = "   ".into();
        assert!(normalize_profile(bad).is_err());

        let mut bad = sample_profile();
        bad.mtu = 100;
        assert!(normalize_profile(bad).is_err());

        let mut bad = sample_profile();
        bad.gateway = "bad host".into();
        assert!(normalize_profile(bad).is_err());
    }

    #[test]
    fn normalize_profile_normalizes_management_metadata() {
        let mut profile = sample_profile();
        profile.group = Some("  Cabang  ".into());
        profile.tags = vec![
            " VPN ".into(),
            "".into(),
            "vpn".into(),
            "Penting".into(),
        ];
        profile.order = 3;
        let normalized = normalize_profile(profile).unwrap();
        assert_eq!(normalized.group.as_deref(), Some("Cabang"));
        assert_eq!(normalized.tags, vec!["VPN", "Penting"]);
        assert_eq!(normalized.order, 3);

        let mut empty_group = sample_profile();
        empty_group.group = Some("   ".into());
        empty_group.tags = vec!["".into()];
        let normalized = normalize_profile(empty_group).unwrap();
        assert_eq!(normalized.group, None);
        assert!(normalized.tags.is_empty());

        let mut bad_order = sample_profile();
        bad_order.order = -1;
        assert!(normalize_profile(bad_order).is_err());

        let mut long_group = sample_profile();
        long_group.group = Some("g".repeat(61));
        assert!(normalize_profile(long_group).is_err());

        let mut long_tag = sample_profile();
        long_tag.tags = vec!["t".repeat(33)];
        assert!(normalize_profile(long_tag).is_err());

        let mut with_totp = sample_profile();
        with_totp.totp = Some(crate::models::TotpConfig {
            issuer: Some("  Kantor  ".into()),
            account: Some("  budi@example.com ".into()),
            digits: 8,
            period: 60,
        });
        let normalized = normalize_profile(with_totp).unwrap();
        let totp = normalized.totp.unwrap();
        assert_eq!(totp.issuer.as_deref(), Some("Kantor"));
        assert_eq!(totp.account.as_deref(), Some("budi@example.com"));
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.period, 60);

        let mut bad_totp = sample_profile();
        bad_totp.totp = Some(crate::models::TotpConfig {
            digits: 4,
            ..crate::models::TotpConfig::default()
        });
        assert!(normalize_profile(bad_totp).is_err());
    }

    #[test]
    fn connect_requires_username_and_allowlist() {
        let global = AllowlistPreview {
            routes: vec!["10.0.0.0/8".into()],
            domains: vec![".example.co.id".into()],
            errors: Vec::new(),
        };
        let mut p = sample_profile();
        p.username = "  ".into();
        assert!(validate_for_connect(&p, &global).unwrap_err().contains("Username"));

        let p = sample_profile();
        let empty = AllowlistPreview::default();
        assert!(validate_for_connect(&p, &empty)
            .unwrap_err()
            .contains("Allowlist global"));

        let p = sample_profile();
        let allow = validate_for_connect(&p, &global).unwrap();
        assert_eq!(allow.routes, vec![Ipv4Net::parse("10.0.0.0/8").unwrap()]);
        assert_eq!(allow.domains, vec![".example.co.id"]);
    }

    #[test]
    fn connect_allowlist_accepts_domain_only_global_list() {
        let p = sample_profile();
        let global = AllowlistPreview {
            routes: vec![],
            domains: vec![".domain.com".into()],
            errors: vec![],
        };
        let allow = validate_for_connect(&p, &global).unwrap();
        assert!(allow.routes.is_empty());
        assert_eq!(allow.domains, vec![".domain.com"]);

        // Pola wildcard dinormalisasi saat koneksi.
        let wild = AllowlistPreview {
            routes: vec!["10.*".into(), "192.168.*".into()],
            domains: vec!["*.domain.com".into()],
            errors: vec![],
        };
        let allow = connect_allowlist(&wild).unwrap();
        assert_eq!(
            allow.routes,
            vec![
                Ipv4Net::parse("10.0.0.0/8").unwrap(),
                Ipv4Net::parse("192.168.0.0/16").unwrap()
            ]
        );
        assert_eq!(allow.domains, vec![".domain.com"]);
    }

    #[test]
    fn openconnect_args_are_complete() {
        let p = sample_profile();
        let args = build_openconnect_args(&p, Path::new(r"C:\Program Files\SplitForti\scripts\splitforti-script.js")).unwrap();
        assert_eq!(args[0], "--protocol=fortinet");
        assert!(args.contains(&"--no-dtls".to_string()));
        assert!(args.contains(&"--mtu=1354".to_string()));
        assert!(args.contains(&"--timestamp".to_string()));
        assert!(args.contains(&"--user=alice".to_string()));
        assert!(args.contains(&"--passwd-on-stdin".to_string()));
        assert!(args.contains(&"--interface=SplitFortiVPN".to_string()));
        assert!(args.contains(&r"--script=C:\Program Files\SplitForti\scripts\splitforti-script.js".to_string()));
        assert!(args.contains(&"--servercert=pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string()));
        assert!(args.contains(&"--authgroup=staff".to_string()));
        assert_eq!(args.last().unwrap(), "vpn.example.com:10443");
        // Password tidak pernah masuk argumen.
        assert!(!args.iter().any(|a| a.contains("password=")));
    }

    #[test]
    fn openconnect_args_optional_flags() {
        let mut p = sample_profile();
        p.no_dtls = false;
        p.server_cert = None;
        p.authgroup = None;
        p.protocol = crate::models::VpnProtocol::Anyconnect;
        let args = build_openconnect_args(&p, Path::new("script.js")).unwrap();
        assert_eq!(args[0], "--protocol=anyconnect");
        assert!(!args.contains(&"--no-dtls".to_string()));
        assert!(!args.iter().any(|a| a.starts_with("--servercert")));
        assert!(!args.iter().any(|a| a.starts_with("--authgroup")));
        assert_eq!(args.last().unwrap(), "vpn.example.com:10443");
    }

    #[test]
    fn protocol_round_trip() {
        for proto in crate::models::VpnProtocol::ALL {
            let s = proto.as_str();
            assert_eq!(crate::models::VpnProtocol::parse(s).unwrap(), proto);
            let json = serde_json::to_string(&proto).unwrap();
            assert_eq!(json, format!("\"{s}\""));
            let de: crate::models::VpnProtocol = serde_json::from_str(&json).unwrap();
            assert_eq!(de, proto);
        }
        assert!(crate::models::VpnProtocol::parse("openvpn").is_err());
    }

    fn matcher_allowlist() -> AllowlistPreview {
        AllowlistPreview {
            routes: vec![
                "10.0.0.0/8".into(),
                "192.168.0.0/16".into(),
                "172.16.5.0/24".into(),
            ],
            domains: vec![
                "gitlab.example.co.id".into(),
                ".example.co.id".into(),
                "*.corp.local".into(),
            ],
            errors: Vec::new(),
        }
    }

    #[test]
    fn allowlist_test_matches_wildcard_and_cidr_targets() {
        let allow = matcher_allowlist();
        let by_cidr = test_allowlist_target(&allow, "10.1.2.3");
        assert!(by_cidr.valid);
        assert_eq!(by_cidr.kind, "ipv4");
        assert_eq!(by_cidr.normalized, "10.1.2.3/32");
        assert!(by_cidr.matched);
        assert!(by_cidr.via_vpn);
        assert_eq!(by_cidr.match_type, "route");
        assert_eq!(by_cidr.decision, "tunnel");
        assert_eq!(by_cidr.matched_rule.as_deref(), Some("10.0.0.0/8"));
        assert_eq!(by_cidr.matched_rules, vec!["10.0.0.0/8"]);

        let wildcard = AllowlistPreview {
            routes: vec!["10.*".into(), "192.168.*".into()],
            domains: Vec::new(),
            errors: Vec::new(),
        };
        let matched = test_allowlist_target(&wildcard, "10.4.5.6:8443");
        assert!(matched.matched);
        assert_eq!(matched.matched_rule.as_deref(), Some("10.0.0.0/8"));
        let matched = test_allowlist_target(&wildcard, "192.168.99.1");
        assert!(matched.matched);
        assert_eq!(matched.matched_rule.as_deref(), Some("192.168.0.0/16"));
        let direct = test_allowlist_target(&wildcard, "192.169.0.1");
        assert!(direct.valid);
        assert!(!direct.matched);
        assert!(!direct.via_vpn);
        assert_eq!(direct.match_type, "none");
        assert_eq!(direct.decision, "direct");
        assert!(direct.matched_rule.is_none());

        let overlap = test_allowlist_target(&allow, "10.9.8.0/16");
        assert!(overlap.matched);
        assert_eq!(overlap.normalized, "10.9.0.0/16");
        assert_eq!(overlap.matched_rule.as_deref(), Some("10.0.0.0/8"));
    }

    #[test]
    fn allowlist_test_matches_exact_and_suffix_domains_and_urls() {
        let allow = matcher_allowlist();

        let exact = test_allowlist_target(&allow, "https://GitLab.Example.co.id:8443/path?q=1#frag");
        assert!(exact.valid);
        assert_eq!(exact.kind, "domain");
        assert_eq!(exact.normalized, "gitlab.example.co.id");
        assert!(exact.matched);
        assert!(exact.via_vpn);
        assert_eq!(exact.match_type, "domain_exact");
        assert_eq!(exact.decision, "nrpt_dns");
        assert_eq!(exact.matched_rule.as_deref(), Some("gitlab.example.co.id"));
        assert_eq!(
            exact.matched_rules,
            vec!["gitlab.example.co.id", ".example.co.id"]
        );

        let suffix = test_allowlist_target(&allow, "api.example.co.id");
        assert_eq!(suffix.match_type, "domain_suffix");
        assert_eq!(suffix.matched_rule.as_deref(), Some(".example.co.id"));
        assert_eq!(suffix.decision, "nrpt_dns");

        let apex = test_allowlist_target(&allow, "example.co.id");
        assert!(apex.matched);
        assert_eq!(apex.match_type, "domain_suffix");

        let wildcard = test_allowlist_target(&allow, "git.corp.local");
        assert!(wildcard.matched);
        assert_eq!(wildcard.match_type, "domain_suffix");
        assert_eq!(wildcard.matched_rule.as_deref(), Some(".corp.local"));

        let other = test_allowlist_target(&allow, "example.com");
        assert!(other.valid);
        assert!(!other.matched);
        assert_eq!(other.decision, "direct");

        let bare_exact = test_allowlist_target(&allow, "gitlab.example.co.id:443");
        assert!(bare_exact.matched);
        assert_eq!(bare_exact.match_type, "domain_exact");
    }

    #[test]
    fn allowlist_test_accepts_url_ip_and_wildcard_rules() {
        let wildcard = AllowlistPreview {
            routes: vec!["10.20.*".into()],
            domains: vec![],
            errors: vec![],
        };
        let url_ip = test_allowlist_target(&wildcard, "https://10.20.30.40:8443/login");
        assert!(url_ip.valid);
        assert_eq!(url_ip.kind, "ipv4");
        assert_eq!(url_ip.normalized, "10.20.30.40/32");
        assert!(url_ip.matched);
        assert_eq!(url_ip.matched_rule.as_deref(), Some("10.20.0.0/16"));
        assert_eq!(url_ip.decision, "tunnel");

        // URL dengan skema non-khusus tetap mem-parse IPv4 sebagai route.
        let ssh_ip = test_allowlist_target(&wildcard, "ssh://10.20.30.41/x");
        assert!(ssh_ip.matched);
        assert_eq!(ssh_ip.normalized, "10.20.30.41/32");
    }

    #[test]
    fn allowlist_test_rejects_invalid_targets_and_handles_empty_allowlist() {
        let allow = matcher_allowlist();
        for bad in ["", "2001:db8::1", "https://[2001:db8::1]/", "bad host", "999.1.1.1"] {
            let result = test_allowlist_target(&allow, bad);
            assert!(!result.valid, "seharusnya tidak valid: {bad}");
            assert!(!result.matched);
            assert!(!result.via_vpn);
            assert_eq!(result.kind, "unknown");
            assert_eq!(result.decision, "direct");
            assert!(result.error.is_some());
        }

        let empty = AllowlistPreview::default();
        let none = test_allowlist_target(&empty, "10.1.2.3");
        assert!(none.valid);
        assert!(!none.matched);
        assert_eq!(none.decision, "direct");

        let invalid_allow = AllowlistPreview {
            routes: vec!["10.0.0.0/33".into()],
            domains: vec![],
            errors: vec![],
        };
        let result = test_allowlist_target(&invalid_allow, "10.1.2.3");
        assert!(!result.valid);
        assert!(result.error.unwrap_or_default().contains("Allowlist"));
    }
}
