//! Importer konfigurasi openfortivpn dan OpenConnect.
//!
//! Mendukung berkas config (`key = value` / `key value`) serta command line.
//! Password yang ditemukan dikembalikan terpisah dari [`ImportPreview`] agar
//! tidak pernah ikut terserialisasi ke UI.

use std::collections::HashSet;

use url::Url;

use crate::allowlist::{normalize_gateway, normalize_profile, normalize_server_cert, parse_allowlist_text};
use crate::models::{
    ImportPreview, VpnProfile, VpnProtocol, DEFAULT_MTU, MAX_MTU, MIN_MTU,
};

pub const FORMAT_OFVPN_CONFIG: &str = "openfortivpn-config";
pub const FORMAT_OFVPN_CLI: &str = "openfortivpn-cli";
pub const FORMAT_OC_CONFIG: &str = "openconnect-config";
pub const FORMAT_OC_CLI: &str = "openconnect-cli";

/// Hasil parsing lengkap, termasuk password sementara.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedImport {
    pub preview: ImportPreview,
    pub password: Option<String>,
}

/// Parse konten konfigurasi/CLI dan konversi menjadi profil SplitForti.
///
/// `hint` dapat berupa nama berkas atau petunjuk format; hanya dipakai untuk
/// memutus deteksi format yang ambigu.
pub fn parse_import(content: &str, hint: Option<&str>) -> Result<ParsedImport, String> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    if content.trim().is_empty() {
        return Err("Konten konfigurasi kosong".into());
    }

    if let Some(command) = first_command(content) {
        return parse_cli(content, &command);
    }

    let entries = parse_config_entries(content);
    if entries.is_empty() {
        return Err("Konten konfigurasi tidak berisi opsi yang dapat dibaca".into());
    }

    let format = detect_config_format(&entries, hint)?;
    match format {
        ConfigKind::OpenFortiVpn => parse_ofvpn_config(entries),
        ConfigKind::OpenConnect => parse_oc_config(entries),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfigEntry {
    /// Kunci lowercase tanpa `-` di depan dan `_` dinormalisasi ke `-`.
    /// Kosong berarti baris posisi (mis. host tanpa kunci).
    key: String,
    value: Option<String>,
    line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigKind {
    OpenFortiVpn,
    OpenConnect,
}

fn hint_ofvpn(hint: Option<&str>) -> bool {
    hint.map(|h| {
        let h = h.to_ascii_lowercase();
        h.contains("openfortivpn") || h.contains("fortivpn")
    })
    .unwrap_or(false)
}

fn hint_openconnect(hint: Option<&str>) -> bool {
    hint.map(|h| h.to_ascii_lowercase().contains("openconnect"))
        .unwrap_or(false)
}

/// Nama perintah jika baris pertama non-komentar adalah `openconnect` /
/// `openfortivpn` (boleh didahului `&` atau path executable).
fn first_command(content: &str) -> Option<String> {
    let first = content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))?;
    let mut rest = first.trim_start();
    if let Some(after) = rest.strip_prefix('&') {
        rest = after.trim_start();
    }
    // Ambil token pertama secara toleran (tanpa menuntut seluruh baris valid)
    // agar kesalahan kutip dilaporkan oleh parser CLI, bukan jatuh ke config.
    let token = if let Some(after_quote) = rest.strip_prefix('"') {
        after_quote.split('"').next()?
    } else if let Some(after_quote) = rest.strip_prefix('\'') {
        after_quote.split('\'').next()?
    } else {
        rest.split_whitespace().next()?
    };
    command_name(token)
}

fn command_name(token: &str) -> Option<String> {
    let cleaned = token.trim_matches('"').trim_matches('\'');
    let base = cleaned.rsplit(['\\', '/']).next().unwrap_or(cleaned);
    let lower = base.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    match stem {
        "openconnect" => Some("openconnect".into()),
        "openfortivpn" => Some("openfortivpn".into()),
        _ => None,
    }
}

fn normalize_key(key: &str) -> String {
    key.trim()
        .trim_start_matches('-')
        .to_ascii_lowercase()
        .replace('_', "-")
}

fn unquote(value: &str) -> String {
    let v = value.trim();
    if v.len() >= 2 {
        let bytes = v.as_bytes();
        if (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'')
        {
            return v[1..v.len() - 1].to_string();
        }
    }
    v.to_string()
}

fn parse_config_entries(content: &str) -> Vec<ConfigEntry> {
    let mut entries = Vec::new();
    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((key_raw, value_raw)) = line.split_once('=') {
            let key = normalize_key(key_raw);
            if key.split_whitespace().count() > 1 {
                // Mis. "server = ..." sudah terpecah benar; ini menangani
                // "foo bar = baz" yang tidak valid sebagai kunci.
                let mut parts = key.split_whitespace();
                let k = parts.next().unwrap_or("").to_string();
                let rest: Vec<&str> = parts.collect();
                let combined = format!("{} {}", rest.join(" "), value_raw.trim());
                entries.push(ConfigEntry {
                    key: k,
                    value: Some(unquote(&combined)),
                    line: line_no,
                });
            } else if key.is_empty() {
                entries.push(ConfigEntry {
                    key: String::new(),
                    value: Some(unquote(value_raw)),
                    line: line_no,
                });
            } else {
                entries.push(ConfigEntry {
                    key,
                    value: Some(unquote(value_raw)),
                    line: line_no,
                });
            }
            continue;
        }

        let mut parts = line.splitn(2, char::is_whitespace);
        let key = normalize_key(parts.next().unwrap_or(""));
        let value = parts
            .next()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(unquote);
        if key.is_empty() {
            continue;
        }
        entries.push(ConfigEntry {
            key,
            value,
            line: line_no,
        });
    }
    entries
}

/// Kata kunci yang merupakan flag boolean saat muncul tanpa nilai.
fn is_bool_flag_key(key: &str) -> bool {
    matches!(
        key,
        "no-dtls"
            | "passwd-on-stdin"
            | "non-inter"
            | "no-passwd"
            | "no-routes"
            | "no-dns"
            | "no-ftm-push"
            | "insecure-ssl"
            | "use-syslog"
            | "pppd-no-peerdns"
            | "timestamp"
            | "verbose"
            | "quiet"
            | "deflate"
            | "no-deflate"
            | "pfs"
            | "disable-ipv6"
            | "no-proxy"
            | "no-system-trust"
            | "no-http-keepalive"
            | "no-xmlpost"
            | "allow-insecure-crypto"
            | "no-external-auth"
            | "cookieonly"
            | "printcookie"
            | "authenticate"
            | "background"
            | "syslog"
            | "libproxy"
            | "seclevel-1"
    )
}

fn ofvpn_only_key(key: &str) -> bool {
    matches!(
        key,
        "host"
            | "port"
            | "trusted-cert"
            | "set-routes"
            | "set-dns"
            | "no-routes"
            | "no-dns"
            | "realm"
            | "otp"
            | "otp-prompt"
            | "otp-delay"
            | "no-ftm-push"
            | "pinentry"
            | "saml-login"
            | "user-cert"
            | "user-key"
            | "pem-passphrase"
            | "pppd-use-peerdns"
            | "pppd-no-peerdns"
            | "pppd-log"
            | "pppd-plugin"
            | "pppd-ipparam"
            | "pppd-ifname"
            | "pppd-call"
            | "pppd-accept-remote"
            | "ppp-system"
            | "use-resolvconf"
            | "persistent"
            | "insecure-ssl"
            | "ifname"
            | "use-syslog"
            | "cipher-list"
            | "min-tls"
            | "seclevel-1"
            | "half-internet-routes"
    )
}

fn oc_only_key(key: &str) -> bool {
    matches!(
        key,
        "protocol"
            | "server"
            | "servercert"
            | "user"
            | "authgroup"
            | "no-dtls"
            | "script"
            | "passwd-on-stdin"
            | "non-inter"
            | "no-passwd"
            | "certificate"
            | "sslkey"
            | "cookie"
            | "cookie-on-stdin"
            | "cookieonly"
            | "printcookie"
            | "token-mode"
            | "token-secret"
            | "timestamp"
            | "verbose"
            | "quiet"
            | "cafile"
            | "no-system-trust"
            | "disable-ipv6"
            | "base-mtu"
            | "force-dpd"
            | "queue-len"
            | "reconnect-timeout"
            | "proxy"
            | "proxy-auth"
            | "no-proxy"
            | "resolve"
            | "sni"
            | "useragent"
            | "local-hostname"
            | "os"
            | "version-string"
            | "xmlconfig"
            | "external-browser"
            | "no-external-auth"
            | "form-entry"
            | "usergroup"
            | "key-password"
            | "deflate"
            | "no-deflate"
            | "pfs"
            | "allow-insecure-crypto"
            | "csd-user"
            | "csd-wrapper"
            | "force-trojan"
            | "no-http-keepalive"
            | "no-xmlpost"
            | "dtls-ciphers"
            | "dtls12-ciphers"
            | "gnutls-debug"
            | "gnutls-priority"
            | "openssl-ciphers"
            | "interface"
            | "mtu"
            | "cert-expire-warning"
            | "http-auth"
            | "dtls-local-port"
    )
}

fn detect_config_format(entries: &[ConfigEntry], hint: Option<&str>) -> Result<ConfigKind, String> {
    let mut of_score = 0usize;
    let mut oc_score = 0usize;
    let mut has_positional = false;
    for e in entries {
        if e.key.is_empty() {
            has_positional = true;
            continue;
        }
        if e.value.is_none() && !is_bool_flag_key(&e.key) {
            // Token tunggal tanpa nilai lebih mungkin host posisi.
            has_positional = true;
            continue;
        }
        let of = ofvpn_only_key(&e.key);
        let oc = oc_only_key(&e.key);
        if of && !oc {
            of_score += 1;
        } else if oc && !of {
            oc_score += 1;
        }
    }

    if of_score > 0 && oc_score == 0 {
        return Ok(ConfigKind::OpenFortiVpn);
    }
    if oc_score > 0 && of_score == 0 {
        return Ok(ConfigKind::OpenConnect);
    }
    if of_score > 0 && oc_score > 0 {
        // Campuran: hint yang eksplisit mengalahkan penanda; tanpa hint gunakan
        // kunci pembeda kuat.
        if hint_ofvpn(hint) && !hint_openconnect(hint) {
            return Ok(ConfigKind::OpenFortiVpn);
        }
        if hint_openconnect(hint) && !hint_ofvpn(hint) {
            return Ok(ConfigKind::OpenConnect);
        }
        let has_trusted = entries.iter().any(|e| e.key == "trusted-cert");
        let has_servercert = entries.iter().any(|e| e.key == "servercert");
        let has_protocol = entries.iter().any(|e| e.key == "protocol");
        let has_host = entries.iter().any(|e| e.key == "host");
        let has_server = entries.iter().any(|e| e.key == "server");
        if has_trusted && !has_servercert && !has_protocol {
            return Ok(ConfigKind::OpenFortiVpn);
        }
        if has_servercert || has_protocol || (has_server && !has_host) {
            return Ok(ConfigKind::OpenConnect);
        }
        return Err(
            "Format konfigurasi ambigu: terdapat kunci openfortivpn dan OpenConnect sekaligus"
                .into(),
        );
    }
    if has_positional {
        return Ok(ConfigKind::OpenConnect);
    }
    if hint_ofvpn(hint) {
        return Ok(ConfigKind::OpenFortiVpn);
    }
    if hint_openconnect(hint) {
        return Ok(ConfigKind::OpenConnect);
    }
    Err(
        "Format konfigurasi tidak dikenali. Gunakan config/CLI openfortivpn (host/port/trusted-cert) atau OpenConnect (protocol/server/servercert)."
            .into(),
    )
}

#[derive(Debug, Clone, Default)]
struct Collected {
    gateway_raw: Option<String>,
    port: Option<u16>,
    protocol: Option<VpnProtocol>,
    username: Option<String>,
    password: Option<String>,
    server_cert: Option<String>,
    authgroup: Option<String>,
    mtu: Option<u16>,
    no_dtls: Option<bool>,
    set_routes: Option<bool>,
    allow_tokens: Vec<String>,
    domain_tokens: Vec<String>,
    warnings: Vec<String>,
    ignored_seen: HashSet<String>,
}

impl Collected {
    fn warn(&mut self, msg: impl AsRef<str>) {
        let msg = msg.as_ref().to_string();
        if !self.warnings.contains(&msg) {
            self.warnings.push(msg);
        }
    }

    fn warn_ignored(&mut self, key: &str, context: Option<usize>) {
        let k = normalize_key(key);
        if self.ignored_seen.insert(k.clone()) {
            let msg = match context {
                Some(line) => format!("Baris {line}: opsi '{k}' diabaikan (tidak didukung/diganti SplitForti)"),
                None => format!("Opsi '--{k}' diabaikan (tidak didukung/diganti SplitForti)"),
            };
            self.warn(msg);
        }
    }

    fn push_split_tokens(&mut self, value: &str) {
        self.allow_tokens.extend(split_list_tokens(value));
    }

    fn push_domain_tokens(&mut self, value: &str) {
        self.domain_tokens.extend(split_list_tokens(value));
    }
}

fn split_list_tokens(value: &str) -> Vec<String> {
    value
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(unquote)
        .filter(|t| !t.is_empty())
        .collect()
}

fn parse_bool(value: Option<&str>, default_missing: bool) -> Result<bool, String> {
    match value.map(|v| v.trim().to_ascii_lowercase()) {
        None => Ok(default_missing),
        Some(ref s) if s.is_empty() => Ok(default_missing),
        Some(ref s) if matches!(s.as_str(), "1" | "true" | "yes" | "on") => Ok(true),
        Some(ref s) if matches!(s.as_str(), "0" | "false" | "no" | "off") => Ok(false),
        Some(other) => Err(format!(
            "nilai boolean '{other}' tidak valid (gunakan 1/0, true/false, yes/no)"
        )),
    }
}

fn parse_port(value: &str) -> Result<u16, String> {
    let v = value.trim();
    if v.is_empty() || !v.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("port '{v}' tidak valid"));
    }
    let port: u16 = v.parse().map_err(|_| format!("port '{v}' tidak valid"))?;
    if port == 0 {
        return Err("port harus 1..=65535".into());
    }
    Ok(port)
}

fn parse_mtu(value: &str) -> Result<u16, String> {
    let v = value.trim();
    if v.is_empty() || !v.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("MTU '{v}' tidak valid"));
    }
    let mtu: u16 = v.parse().map_err(|_| format!("MTU '{v}' tidak valid"))?;
    if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        return Err(format!("MTU harus di antara {MIN_MTU} dan {MAX_MTU} (saat ini {mtu})"));
    }
    Ok(mtu)
}

fn gateway_with_port(host: &str, port: Option<u16>) -> Result<String, String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("Host/server VPN kosong".into());
    }
    if let Some(port) = port {
        let candidate = if host.contains("://") {
            host.to_string()
        } else {
            format!("https://{host}")
        };
        let mut url = Url::parse(&candidate)
            .map_err(|_| format!("Gateway '{host}' tidak valid"))?;
        // Port eksplisit pada host dihormati; jika tidak ada, pakai kunci port.
        if url.port().is_none() {
            url.set_port(Some(port))
                .map_err(|_| format!("Port {port} tidak dapat dipakai pada gateway '{host}'"))?;
        }
        normalize_gateway(url.as_str())
    } else {
        normalize_gateway(host)
    }
}

fn profile_name_from_gateway(gateway: &str) -> String {
    if let Some(rest) = gateway.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    gateway
        .rsplit_once(':')
        .map(|(host, _)| host.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| gateway.to_string())
}

fn apply_oc_option(
    collected: &mut Collected,
    key: &str,
    value: Option<&str>,
    line: Option<usize>,
) -> Result<(), String> {
    let ctx = |msg: String| match line {
        Some(n) => format!("Baris {n}: {msg}"),
        None => msg,
    };
    let key = normalize_key(key);
    match key.as_str() {
        "protocol" => {
            let v = value.ok_or_else(|| ctx("opsi 'protocol' membutuhkan nilai".into()))?;
            collected.protocol = Some(VpnProtocol::parse(v).map_err(ctx)?);
        }
        "server" => {
            let v = value
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ctx("opsi 'server' membutuhkan nilai".into()))?;
            if collected.gateway_raw.is_some() {
                collected.warn(ctx("Server ganda ditemukan; nilai terakhir dipakai".into()));
            }
            collected.gateway_raw = Some(v.to_string());
        }
        "user" | "username" => {
            let v = value.ok_or_else(|| ctx("opsi 'user' membutuhkan nilai".into()))?;
            collected.username = Some(unquote(v));
        }
        "password" | "passwd" => {
            if let Some(v) = value {
                let p = unquote(v);
                collected.password = if p.is_empty() { None } else { Some(p) };
            }
        }
        "servercert" | "trusted-cert" => {
            let v = value
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ctx(format!("opsi '{key}' membutuhkan nilai")))?;
            let pin = normalize_server_cert(Some(v)).map_err(ctx)?;
            if collected.server_cert.is_some() {
                collected.warn(ctx(format!(
                    "Sertifikat '{key}' tambahan diabaikan; hanya pin pertama yang dipakai"
                )));
            } else {
                collected.server_cert = pin;
            }
        }
        "authgroup" | "realm" => {
            let v = value.map(str::trim).unwrap_or("");
            if !v.is_empty() {
                collected.authgroup = Some(unquote(v));
            }
        }
        "mtu" => {
            let v = value.ok_or_else(|| ctx("opsi 'mtu' membutuhkan nilai".into()))?;
            collected.mtu = Some(parse_mtu(v).map_err(ctx)?);
        }
        "no-dtls" => {
            let enabled = parse_bool(value, true).map_err(ctx)?;
            collected.no_dtls = Some(enabled);
        }
        "routes" | "split-routes" | "subnets" | "allowlist" | "internal-routes" => {
            if let Some(v) = value {
                collected.push_split_tokens(v);
            }
        }
        "internal-domains" | "domains" | "split-dns" | "search-domains" => {
            if let Some(v) = value {
                collected.push_domain_tokens(v);
            }
        }
        "passwd-on-stdin" | "timestamp" | "non-inter" | "no-passwd" | "no-proxy"
        | "no-system-trust" | "no-http-keepalive" | "no-xmlpost" | "allow-insecure-crypto"
        | "no-external-auth" | "cookieonly" | "printcookie" | "authenticate" | "verbose"
        | "quiet" | "deflate" | "no-deflate" | "pfs" | "disable-ipv6" | "background"
        | "syslog" | "libproxy" | "printcookie-only" => {
            collected.warn_ignored(&key, line);
        }
        _ => {
            if oc_only_key(&key) || key == "username" {
                collected.warn_ignored(&key, line);
            } else {
                let msg = match line {
                    Some(n) => format!("Baris {n}: kunci '{key}' tidak dikenal dan diabaikan"),
                    None => format!("Opsi '--{key}' tidak dikenal dan diabaikan"),
                };
                collected.warn(msg);
            }
        }
    }
    Ok(())
}

fn oc_value_option(key: &str) -> bool {
    matches!(
        key,
        "protocol"
            | "server"
            | "user"
            | "username"
            | "password"
            | "passwd"
            | "servercert"
            | "trusted-cert"
            | "authgroup"
            | "realm"
            | "mtu"
            | "routes"
            | "split-routes"
            | "subnets"
            | "allowlist"
            | "internal-routes"
            | "internal-domains"
            | "domains"
            | "split-dns"
            | "search-domains"
            | "script"
            | "interface"
            | "certificate"
            | "sslkey"
            | "cert-expire-warning"
            | "usergroup"
            | "key-password"
            | "cookie"
            | "cookie-on-stdin"
            | "token-mode"
            | "token-secret"
            | "cafile"
            | "xmlconfig"
            | "external-browser"
            | "form-entry"
            | "csd-user"
            | "csd-wrapper"
            | "force-trojan"
            | "force-dpd"
            | "base-mtu"
            | "queue-len"
            | "reconnect-timeout"
            | "proxy"
            | "proxy-auth"
            | "resolve"
            | "sni"
            | "useragent"
            | "local-hostname"
            | "os"
            | "version-string"
            | "dtls-ciphers"
            | "dtls12-ciphers"
            | "dtls-local-port"
            | "gnutls-debug"
            | "gnutls-priority"
            | "openssl-ciphers"
            | "http-auth"
            | "mca-certificate"
            | "mca-key"
            | "mca-key-password"
            | "no-proxy-auth"
    )
}

fn oc_flag_option(key: &str) -> bool {
    matches!(
        key,
        "no-dtls"
            | "passwd-on-stdin"
            | "timestamp"
            | "non-inter"
            | "no-passwd"
            | "verbose"
            | "quiet"
            | "deflate"
            | "no-deflate"
            | "pfs"
            | "disable-ipv6"
            | "no-proxy"
            | "no-system-trust"
            | "no-http-keepalive"
            | "no-xmlpost"
            | "allow-insecure-crypto"
            | "no-external-auth"
            | "cookieonly"
            | "printcookie"
            | "authenticate"
            | "background"
            | "syslog"
            | "libproxy"
    )
}

fn parse_ofvpn_config(entries: Vec<ConfigEntry>) -> Result<ParsedImport, String> {
    let mut c = Collected::default();
    let mut positional: Vec<(String, usize)> = Vec::new();
    for e in entries {
        if e.key.is_empty() {
            if let Some(v) = e.value {
                positional.push((v, e.line));
            }
            continue;
        }
        if e.value.is_none() && !is_bool_flag_key(&e.key) {
            positional.push((e.key, e.line));
            continue;
        }
        apply_ofvpn_option(&mut c, &e.key, e.value.as_deref(), Some(e.line))?;
    }
    assign_positional_host(&mut c, positional)?;
    finalize_import(FORMAT_OFVPN_CONFIG, c, VpnProtocol::Fortinet, true)
}

fn apply_ofvpn_option(
    c: &mut Collected,
    key: &str,
    value: Option<&str>,
    line: Option<usize>,
) -> Result<(), String> {
    let ctx = |msg: String| match line {
        Some(n) => format!("Baris {n}: {msg}"),
        None => msg,
    };
    let key = normalize_key(key);
    match key.as_str() {
        "host" => {
            let v = value
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ctx("opsi 'host' membutuhkan nilai".into()))?;
            if c.gateway_raw.is_some() {
                c.warn(ctx("Host ganda ditemukan; nilai terakhir dipakai".into()));
            }
            c.gateway_raw = Some(v.to_string());
        }
        "port" => {
            let v = value.ok_or_else(|| ctx("opsi 'port' membutuhkan nilai".into()))?;
            c.port = Some(parse_port(v).map_err(ctx)?);
        }
        "username" | "user" => {
            let v = value.ok_or_else(|| ctx("opsi 'username' membutuhkan nilai".into()))?;
            c.username = Some(unquote(v));
        }
        "password" | "passwd" => {
            if let Some(v) = value {
                let p = unquote(v);
                c.password = if p.is_empty() { None } else { Some(p) };
            }
        }
        "realm" => {
            let v = value.map(str::trim).unwrap_or("");
            if !v.is_empty() {
                c.authgroup = Some(unquote(v));
            }
        }
        "trusted-cert" => {
            let v = value
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ctx("opsi 'trusted-cert' membutuhkan nilai".into()))?;
            let pin = normalize_server_cert(Some(v))
                .map_err(|e| ctx(format!("trusted-cert tidak valid: {e}")))?;
            if c.server_cert.is_some() {
                c.warn(ctx("trusted-cert tambahan diabaikan; hanya sertifikat pertama yang dipakai".into()));
            } else {
                c.server_cert = pin;
            }
        }
        "set-routes" => {
            c.set_routes = Some(parse_bool(value, true).map_err(ctx)?);
        }
        "no-routes" => {
            let no_routes = parse_bool(value, true).map_err(ctx)?;
            c.set_routes = Some(!no_routes);
        }
        "set-dns" | "no-dns" | "pppd-no-peerdns" => {
            // Divalidasi bila bernilai, tetapi NRPT selalu dikelola SplitForti.
            let _ = parse_bool(value, true).map_err(ctx)?;
        }
        "protocol" => {
            let v = value.unwrap_or("fortinet").trim().to_ascii_lowercase();
            if v != "fortinet" {
                c.warn(ctx(format!(
                    "openfortivpn selalu menggunakan Fortinet; nilai protocol '{v}' diabaikan"
                )));
            }
        }
        "mtu" => {
            if let Some(v) = value {
                c.mtu = Some(parse_mtu(v).map_err(ctx)?);
            }
        }
        "routes" | "split-routes" | "subnets" | "allowlist" | "internal-routes" => {
            if let Some(v) = value {
                c.push_split_tokens(v);
            }
        }
        "internal-domains" | "domains" | "split-dns" | "search-domains" => {
            if let Some(v) = value {
                c.push_domain_tokens(v);
            }
        }
        "otp" => {
            c.warn(ctx("opsi 'otp' diabaikan; OTP diminta interaktif saat menghubungkan".into()));
        }
        "ifname" => {
            c.warn(ctx("opsi 'ifname' diabaikan; SplitForti memakai interface SplitFortiVPN".into()));
        }
        _ => {
            if ofvpn_only_key(&key)
                || key.starts_with("pppd-")
                || oc_only_key(&key)
                || key == "use-resolvconf"
            {
                c.warn_ignored(&key, line);
            } else {
                let msg = match line {
                    Some(n) => format!("Baris {n}: kunci '{key}' tidak dikenal dan diabaikan"),
                    None => format!("Opsi '--{key}' tidak dikenal dan diabaikan"),
                };
                c.warn(msg);
            }
        }
    }
    Ok(())
}

fn parse_oc_config(entries: Vec<ConfigEntry>) -> Result<ParsedImport, String> {
    let mut c = Collected::default();
    let mut positional: Vec<(String, usize)> = Vec::new();
    for e in entries {
        if e.key.is_empty() {
            if let Some(v) = e.value {
                positional.push((v, e.line));
            }
            continue;
        }
        if e.value.is_none() && !oc_flag_option(&e.key) && !is_bool_flag_key(&e.key) {
            positional.push((e.key, e.line));
            continue;
        }
        // Kunci OpenConnect ber-value tetapi muncul tanpa nilai (mis. "user")
        // tetap diteruskan agar pesan "membutuhkan nilai" muncul.
        apply_oc_option(&mut c, &e.key, e.value.as_deref(), Some(e.line))?;
    }
    assign_positional_host(&mut c, positional)?;

    // OpenConnect default DTLS aktif, dan default protokol anyconnect.
    finalize_import(FORMAT_OC_CONFIG, c, VpnProtocol::Anyconnect, false)
}

fn assign_positional_host(
    c: &mut Collected,
    positional: Vec<(String, usize)>,
) -> Result<(), String> {
    if positional.is_empty() {
        return Ok(());
    }
    if c.gateway_raw.is_none() {
        let first_line = positional[0].1;
        let _ = first_line;
        c.gateway_raw = Some(positional[0].0.clone());
    } else {
        // Server eksplisit (server= / --server) diutamakan; host posisi diabaikan.
        c.warn(format!(
            "Host posisi '{}' diabaikan karena server sudah ditentukan",
            positional[0].0
        ));
    }
    if positional.len() > 1 {
        c.warn("Terdapat lebih dari satu host posisi; hanya yang pertama dipakai");
    }
    Ok(())
}

fn finalize_import(
    format: &'static str,
    mut c: Collected,
    default_protocol: VpnProtocol,
    default_no_dtls: bool,
) -> Result<ParsedImport, String> {
    let gateway_raw = c.gateway_raw.take().ok_or_else(|| {
        if format.starts_with("openfortivpn") {
            "Konfigurasi openfortivpn tidak memiliki 'host'".to_string()
        } else {
            "Konfigurasi OpenConnect tidak memiliki server/host".to_string()
        }
    })?;
    let gateway = gateway_with_port(&gateway_raw, c.port)?;
    let name = profile_name_from_gateway(&gateway);
    let protocol = c.protocol.unwrap_or(default_protocol);
    let no_dtls = c.no_dtls.unwrap_or(default_no_dtls);
    let mtu = c.mtu.unwrap_or(DEFAULT_MTU);

    let allow_text = c.allow_tokens.join("\n");
    let domain_text = c.domain_tokens.join("\n");
    let combined = format!("{allow_text}\n{domain_text}");
    let parsed = parse_allowlist_text(&combined);
    for err in parsed.errors {
        c.warn(format!("Entri allowlist diabaikan: {err}"));
    }
    let mut routes = parsed.routes;
    let domains = parsed.domains;

    let is_ofvpn = format.starts_with("openfortivpn");
    if routes.is_empty() && domains.is_empty() {
        if is_ofvpn {
            if c.set_routes == Some(false) {
                c.warn(
                    "Daftar halaman internal kosong (rute default dimatikan di konfigurasi asal); tambahkan domain/IP internal sebelum menghubungkan."
                        .to_string(),
                );
            } else {
                routes.push("0.0.0.0/0".to_string());
                c.warn(
                    "Konfigurasi asal tidak membatasi rute (full tunnel); 0.0.0.0/0 ditambahkan agar perilakunya sama. Ganti dengan subnet internal untuk split tunnel."
                        .to_string(),
                );
            }
        } else {
            c.warn(
                "Daftar halaman internal tidak ditemukan di konfigurasi; tambahkan domain/IP internal sebelum menghubungkan."
                    .to_string(),
            );
        }
    }

    let username = c.username.take().unwrap_or_default().trim().to_string();
    if username.is_empty() {
        c.warn("Username belum diisi; lengkapi sebelum menghubungkan.");
    }

    let profile = VpnProfile {
        id: String::new(),
        name,
        protocol,
        gateway,
        username,
        server_cert: c.server_cert.take(),
        authgroup: c.authgroup.take().map(|g| g.trim().to_string()).filter(|g| !g.is_empty()),
        no_dtls,
        mtu,
        split_routes: routes,
        internal_domains: domains,
    };
    let profile = normalize_profile(profile)?;

    let password = c.password.take().filter(|p| !p.is_empty());
    let has_password = password.is_some();
    Ok(ParsedImport {
        preview: ImportPreview {
            format: format.to_string(),
            profile,
            has_password,
            warnings: c.warnings,
        },
        password,
    })
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

fn parse_cli(content: &str, command: &str) -> Result<ParsedImport, String> {
    let prepared = prepare_cli_content(content);
    let tokens = shell_split(&prepared)?;
    if tokens.is_empty() {
        return Err("Perintah kosong".into());
    }
    // Deteksi ulang nama perintah setelah tokenisasi (menangani path & kutip).
    let mut start = 1usize;
    let mut first = tokens[0].as_str();
    if first == "&" && tokens.len() > 1 {
        first = tokens[1].as_str();
        start = 2;
    }
    let name = command_name(first)
        .ok_or_else(|| "Perintah harus diawali 'openconnect' atau 'openfortivpn'".to_string())?;
    debug_assert_eq!(name, command);
    let args = &tokens[start..];

    match name.as_str() {
        "openconnect" => parse_oc_cli(args),
        "openfortivpn" => parse_ofvpn_cli(args),
        _ => unreachable!(),
    }
}

fn prepare_cli_content(content: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut line = line.to_string();
        if line.ends_with('^') || line.ends_with('`') {
            line.pop();
        }
        lines.push(line.trim().to_string());
    }
    lines.join(" ")
}

fn shell_split(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    cur.push(if c == '\n' { ' ' } else { c });
                }
                if !closed {
                    return Err("Tanda kutip tunggal tidak ditutup".into());
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => match chars.peek() {
                            Some('"') | Some('\\') => {
                                cur.push(chars.next().unwrap());
                            }
                            _ => cur.push('\\'),
                        },
                        other => cur.push(other),
                    }
                }
                if !closed {
                    return Err("Tanda kutip ganda tidak ditutup".into());
                }
            }
            '\\' => {
                in_token = true;
                match chars.peek() {
                    Some(&n) if n.is_whitespace() || n == '"' || n == '\'' => {
                        cur.push(chars.next().unwrap());
                    }
                    _ => cur.push('\\'),
                }
            }
            other => {
                in_token = true;
                cur.push(other);
            }
        }
    }
    if in_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn is_long_option(tok: &str) -> bool {
    tok.starts_with("--") && tok.len() > 2
}

fn looks_like_option(tok: &str) -> bool {
    tok.starts_with('-') && tok != "-" && tok.parse::<f64>().is_err()
}

fn oc_short_value(ch: char) -> bool {
    matches!(
        ch,
        'u' | 's'
            | 'i'
            | 'm'
            | 'c'
            | 'k'
            | 'e'
            | 'g'
            | 'p'
            | 'P'
            | 'Q'
            | 'C'
            | 'F'
            | 'x'
            | 'U'
    )
}

fn parse_oc_cli(args: &[String]) -> Result<ParsedImport, String> {
    let mut c = Collected::default();
    let mut positional: Vec<(String, usize)> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let tok = &args[i];
        if tok == "--" {
            for extra in &args[i + 1..] {
                positional.push((extra.clone(), 0));
            }
            break;
        }
        if is_long_option(tok) {
            let body = &tok[2..];
            let (name_raw, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            let name = normalize_key(name_raw);
            if oc_flag_option(&name) {
                apply_oc_option(&mut c, &name, inline.as_deref(), None)?;
                i += 1;
                continue;
            }
            if oc_value_option(&name) {
                let value = if let Some(v) = inline {
                    v
                } else {
                    i += 1;
                    if i >= args.len() {
                        return Err(format!("Opsi --{name} membutuhkan nilai"));
                    }
                    args[i].clone()
                };
                apply_oc_option(&mut c, &name, Some(&value), None)?;
                i += 1;
                continue;
            }
            // Opsi tidak dikenal: jangan menelan host posisi.
            let value = if inline.is_some() {
                inline
            } else if i + 1 < args.len() && !looks_like_option(&args[i + 1]) {
                i += 1;
                Some(args[i].clone())
            } else {
                None
            };
            apply_oc_option(&mut c, &name, value.as_deref(), None)?;
            i += 1;
            continue;
        }
        if looks_like_option(tok) {
            let body = &tok[1..];
            let first = body.chars().next().unwrap();
            if oc_short_value(first) {
                let value = if body.len() > 1 {
                    body[1..].strip_prefix('=').unwrap_or(&body[1..]).to_string()
                } else {
                    i += 1;
                    if i >= args.len() {
                        return Err(format!("Opsi -{first} membutuhkan nilai"));
                    }
                    args[i].clone()
                };
                match first {
                    'u' => apply_oc_option(&mut c, "user", Some(&value), None)?,
                    'm' => apply_oc_option(&mut c, "mtu", Some(&value), None)?,
                    _ => c.warn_ignored(&format!("-{first}"), None),
                }
                i += 1;
                continue;
            }
            // Flag pendek (boleh gabungan, mis. -vv) atau opsi pendek tak dikenal.
            for ch in body.chars() {
                if !matches!(ch, 'v' | 'q' | 'D' | 'd' | 'b' | 'l' | 'S' | 'h' | 'V') {
                    c.warn(format!("Opsi '-{ch}' tidak dikenal dan diabaikan"));
                }
            }
            i += 1;
            continue;
        }
        positional.push((tok.clone(), 0));
        i += 1;
    }
    assign_positional_host(&mut c, positional)?;
    finalize_import(FORMAT_OC_CLI, c, VpnProtocol::Anyconnect, false)
}

fn ofvpn_short_value(ch: char) -> bool {
    matches!(ch, 'u' | 'p' | 'o' | 'c')
}

fn ofvpn_long_value_option(key: &str) -> bool {
    matches!(
        key,
        "host"
            | "port"
            | "username"
            | "user"
            | "password"
            | "passwd"
            | "realm"
            | "trusted-cert"
            | "set-routes"
            | "set-dns"
            | "otp"
            | "otp-prompt"
            | "otp-delay"
            | "pinentry"
            | "user-cert"
            | "user-key"
            | "pem-passphrase"
            | "ca-file"
            | "cipher-list"
            | "min-tls"
            | "pppd-use-peerdns"
            | "pppd-log"
            | "pppd-plugin"
            | "pppd-ipparam"
            | "pppd-ifname"
            | "pppd-call"
            | "pppd-accept-remote"
            | "ppp-system"
            | "use-resolvconf"
            | "persistent"
            | "ifname"
            | "config"
            | "half-internet-routes"
            | "mtu"
            | "protocol"
            | "routes"
            | "split-routes"
            | "subnets"
            | "allowlist"
            | "internal-routes"
            | "internal-domains"
            | "domains"
            | "split-dns"
            | "search-domains"
    )
}

fn ofvpn_flag_option(key: &str) -> bool {
    matches!(
        key,
        "no-routes"
            | "no-dns"
            | "no-ftm-push"
            | "pppd-no-peerdns"
            | "insecure-ssl"
            | "use-syslog"
            | "seclevel-1"
            | "help"
            | "version"
    )
}

fn parse_ofvpn_cli(args: &[String]) -> Result<ParsedImport, String> {
    let mut c = Collected::default();
    let mut positional: Vec<(String, usize)> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let tok = &args[i];
        if tok == "--" {
            for extra in &args[i + 1..] {
                positional.push((extra.clone(), 0));
            }
            break;
        }
        if is_long_option(tok) {
            let body = &tok[2..];
            let (name_raw, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            let name = normalize_key(name_raw);
            if ofvpn_flag_option(&name) {
                apply_ofvpn_option(&mut c, &name, inline.as_deref(), None)?;
                i += 1;
                continue;
            }
            if name == "saml-login" {
                // Argumen opsional hanya dalam bentuk --saml-login=PORT.
                c.warn_ignored("saml-login", None);
                i += 1;
                continue;
            }
            if name == "config" {
                let value = if let Some(v) = inline {
                    Some(v)
                } else if i + 1 < args.len() && !looks_like_option(&args[i + 1]) {
                    i += 1;
                    Some(args[i].clone())
                } else {
                    None
                };
                c.warn(format!(
                    "Opsi --config{} tidak dibaca otomatis; tempel isi berkas konfigurasi atau gunakan opsi CLI",
                    value.map(|v| format!("={v}")).unwrap_or_default()
                ));
                i += 1;
                continue;
            }
            if ofvpn_long_value_option(&name) {
                let value = if let Some(v) = inline {
                    v
                } else {
                    i += 1;
                    if i >= args.len() {
                        return Err(format!("Opsi --{name} membutuhkan nilai"));
                    }
                    args[i].clone()
                };
                apply_ofvpn_option(&mut c, &name, Some(&value), None)?;
                i += 1;
                continue;
            }
            let value = if inline.is_some() {
                inline
            } else if i + 1 < args.len() && !looks_like_option(&args[i + 1]) {
                i += 1;
                Some(args[i].clone())
            } else {
                None
            };
            apply_ofvpn_option(&mut c, &name, value.as_deref(), None)?;
            i += 1;
            continue;
        }
        if looks_like_option(tok) {
            let body = &tok[1..];
            let first = body.chars().next().unwrap();
            if ofvpn_short_value(first) {
                let value = if body.len() > 1 {
                    body[1..].strip_prefix('=').unwrap_or(&body[1..]).to_string()
                } else {
                    i += 1;
                    if i >= args.len() {
                        return Err(format!("Opsi -{first} membutuhkan nilai"));
                    }
                    args[i].clone()
                };
                match first {
                    'u' => apply_ofvpn_option(&mut c, "username", Some(&value), None)?,
                    'p' => apply_ofvpn_option(&mut c, "password", Some(&value), None)?,
                    'o' => c.warn("Opsi '-o' (OTP) diabaikan; OTP diminta interaktif saat menghubungkan"),
                    'c' => c.warn("Opsi '-c' (config) tidak dibaca otomatis; tempel isi berkas konfigurasi"),
                    _ => {}
                }
                i += 1;
                continue;
            }
            for ch in body.chars() {
                if !matches!(ch, 'v' | 'q' | 'h' | 'V') {
                    c.warn(format!("Opsi '-{ch}' tidak dikenal dan diabaikan"));
                }
            }
            i += 1;
            continue;
        }
        positional.push((tok.clone(), 0));
        i += 1;
    }
    assign_positional_host(&mut c, positional)?;
    finalize_import(FORMAT_OFVPN_CLI, c, VpnProtocol::Fortinet, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    const ZERO_PIN: &str = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const SAMPLE_PIN: &str = "pin-sha256:ppHsUo+TLiwraj9NNC9OxcApJ8ksgvQWC1vLMpyIwNg=";

    fn parse(content: &str) -> ParsedImport {
        parse_import(content, None).unwrap()
    }

    #[test]
    fn openfortivpn_config_is_converted_completely() {
        let cfg = format!(
            r#"
# konfigurasi kantor
host = vpn.kantor.co.id
port = 10443
username = alice
password = "s3cr3t #1"
realm = staff
trusted-cert = {ZERO_HEX}
set-routes = 0
set-dns = 0
routes = 10.0.0.0/8, 192.168.15.0/24
internal-domains = .kantor.co.id, gitlab.kantor.co.id
ifname = ppp0
otp = 123456
"#
        );
        let parsed = parse(&cfg);
        let p = &parsed.preview;
        assert_eq!(p.format, FORMAT_OFVPN_CONFIG);
        assert_eq!(p.profile.name, "vpn.kantor.co.id");
        assert_eq!(p.profile.gateway, "vpn.kantor.co.id:10443");
        assert_eq!(p.profile.protocol, VpnProtocol::Fortinet);
        assert_eq!(p.profile.username, "alice");
        assert_eq!(p.profile.server_cert.as_deref(), Some(ZERO_PIN));
        assert_eq!(p.profile.authgroup.as_deref(), Some("staff"));
        assert!(p.profile.no_dtls);
        assert_eq!(p.profile.mtu, 1354);
        assert_eq!(p.profile.split_routes, vec!["10.0.0.0/8", "192.168.15.0/24"]);
        assert_eq!(p.profile.internal_domains, vec![".kantor.co.id", "gitlab.kantor.co.id"]);
        assert!(p.has_password);
        assert_eq!(parsed.password.as_deref(), Some("s3cr3t #1"));
        assert!(p.warnings.iter().any(|w| w.contains("'ifname'")), "{:?}", p.warnings);
        assert!(p.warnings.iter().any(|w| w.contains("'otp'")), "{:?}", p.warnings);

        // Password tidak boleh ikut terserialisasi dalam preview.
        let json = serde_json::to_string(p).unwrap();
        assert!(!json.contains("s3cr3t"), "{json}");
    }

    #[test]
    fn openfortivpn_full_tunnel_gets_default_route_with_warning() {
        let parsed = parse("host = vpn.example.com\nusername = alice\n");
        assert_eq!(parsed.preview.profile.split_routes, vec!["0.0.0.0/0"]);
        assert!(parsed.preview.warnings.iter().any(|w| w.contains("full tunnel")));
    }

    #[test]
    fn openfortivpn_no_routes_without_allowlist_warns_and_stays_empty() {
        let parsed = parse("host = vpn.example.com\nusername = alice\nset-routes = 0\n");
        assert!(parsed.preview.profile.split_routes.is_empty());
        assert!(parsed.preview.profile.internal_domains.is_empty());
        assert!(parsed
            .preview
            .warnings
            .iter()
            .any(|w| w.contains("Daftar halaman internal kosong")));
    }

    #[test]
    fn openfortivpn_no_routes_flag_works_without_value() {
        let parsed = parse("host = vpn.example.com\nusername = alice\nno-routes\nno-dns\n");
        assert!(parsed.preview.profile.split_routes.is_empty());
    }

    #[test]
    fn openfortivpn_host_port_takes_precedence_over_port_key() {
        let parsed = parse("host = vpn.example.com:10500\nport = 443\nusername = alice\nroutes = 10.0.0.0/8\n");
        assert_eq!(parsed.preview.profile.gateway, "vpn.example.com:10500");
    }

    #[test]
    fn openfortivpn_port_key_applies_when_host_has_none() {
        let parsed = parse("host = https://vpn.example.com/remote\nport = 10443\nusername = alice\nroutes = 10.0.0.0/8\n");
        assert_eq!(parsed.preview.profile.gateway, "vpn.example.com:10443");
    }

    #[test]
    fn openfortivpn_without_host_fails() {
        let err = parse_import(&format!("username = alice\ntrusted-cert = {ZERO_HEX}\n"), None).unwrap_err();
        assert!(err.contains("host"), "{err}");
    }

    #[test]
    fn openfortivpn_invalid_cert_fails() {
        let err = parse_import("host = vpn.example.com\ntrusted-cert = xyz\n", None).unwrap_err();
        assert!(err.contains("trusted-cert"), "{err}");
    }

    #[test]
    fn openfortivpn_cli_is_converted() {
        let cmd = format!(
            "openfortivpn vpn.example.com:10443 -u alice -p \"p a s s\" --trusted-cert {ZERO_HEX} --realm staff --no-routes --set-dns 0 --routes 10.0.0.0/8"
        );
        let parsed = parse(&cmd);
        let p = &parsed.preview;
        assert_eq!(p.format, FORMAT_OFVPN_CLI);
        assert_eq!(p.profile.gateway, "vpn.example.com:10443");
        assert_eq!(p.profile.username, "alice");
        assert_eq!(parsed.password.as_deref(), Some("p a s s"));
        assert_eq!(p.profile.server_cert.as_deref(), Some(ZERO_PIN));
        assert_eq!(p.profile.authgroup.as_deref(), Some("staff"));
        assert_eq!(p.profile.split_routes, vec!["10.0.0.0/8"]);
        assert!(p.profile.no_dtls);
    }

    #[test]
    fn openfortivpn_cli_without_routes_warns() {
        let parsed = parse("openfortivpn vpn.example.com -u alice --no-routes");
        assert!(parsed.preview.profile.split_routes.is_empty());
        assert!(parsed.preview.warnings.iter().any(|w| w.contains("kosong")));
    }

    #[test]
    fn openconnect_config_is_converted_completely() {
        let cfg = format!(
            r#"
# OpenConnect config
protocol = fortinet
server = https://vpn.example.com:10443/remote
user = alice
servercert = {SAMPLE_PIN}
authgroup = staff
mtu = 1354
no-dtls
script = C:\vpn\oc-split.js
interface = SplitFortiVPN
verbose
split-routes = 10.10.0.0/16
internal-domains = .example.co.id
"#
        );
        let parsed = parse(&cfg);
        let p = &parsed.preview;
        assert_eq!(p.format, FORMAT_OC_CONFIG);
        assert_eq!(p.profile.name, "vpn.example.com");
        assert_eq!(p.profile.gateway, "vpn.example.com:10443");
        assert_eq!(p.profile.protocol, VpnProtocol::Fortinet);
        assert_eq!(p.profile.username, "alice");
        assert_eq!(p.profile.server_cert.as_deref(), Some(SAMPLE_PIN));
        assert_eq!(p.profile.authgroup.as_deref(), Some("staff"));
        assert!(p.profile.no_dtls);
        assert_eq!(p.profile.mtu, 1354);
        assert_eq!(p.profile.split_routes, vec!["10.10.0.0/16"]);
        assert_eq!(p.profile.internal_domains, vec![".example.co.id"]);
        assert!(p.warnings.iter().any(|w| w.contains("script")), "{:?}", p.warnings);
        assert!(p.warnings.iter().any(|w| w.contains("interface")), "{:?}", p.warnings);
    }

    #[test]
    fn openconnect_config_defaults_match_openconnect() {
        let cfg = "server = vpn.example.com\nuser = alice\n";
        let parsed = parse(cfg);
        assert_eq!(parsed.preview.format, FORMAT_OC_CONFIG);
        assert_eq!(parsed.preview.profile.protocol, VpnProtocol::Anyconnect);
        assert!(!parsed.preview.profile.no_dtls);
        assert_eq!(parsed.preview.profile.mtu, 1354);
        assert!(parsed.preview.profile.split_routes.is_empty());
        assert!(parsed.preview.warnings.iter().any(|w| w.contains("halaman internal")));
    }

    #[test]
    fn openconnect_config_positional_server_and_key_value_space() {
        let cfg = "protocol=fortinet\nuser alice\nno-dtls=0\nvpn.example.com:10443\n";
        let parsed = parse(cfg);
        assert_eq!(parsed.preview.profile.gateway, "vpn.example.com:10443");
        assert_eq!(parsed.preview.profile.username, "alice");
        assert!(!parsed.preview.profile.no_dtls);
    }

    #[test]
    fn openconnect_cli_is_converted() {
        let cmd = format!(
            "openconnect --protocol=fortinet --no-dtls --mtu=1400 --servercert={ZERO_PIN} --user alice --authgroup \"staff\" --script C:\\vpn\\oc-split.js vpn.example.com:10443"
        );
        let parsed = parse(&cmd);
        let p = &parsed.preview;
        assert_eq!(p.format, FORMAT_OC_CLI);
        assert_eq!(p.profile.gateway, "vpn.example.com:10443");
        assert_eq!(p.profile.protocol, VpnProtocol::Fortinet);
        assert!(p.profile.no_dtls);
        assert_eq!(p.profile.mtu, 1400);
        assert_eq!(p.profile.server_cert.as_deref(), Some(ZERO_PIN));
        assert_eq!(p.profile.username, "alice");
        assert_eq!(p.profile.authgroup.as_deref(), Some("staff"));
        assert!(p.warnings.iter().any(|w| w.contains("--script") || w.contains("'script'")));
    }

    #[test]
    fn openconnect_cli_space_values_and_short_user() {
        let cmd = "openconnect -u alice --protocol fortinet --servercert sha256:0000000000000000000000000000000000000000000000000000000000000000 vpn.example.com";
        let parsed = parse(cmd);
        assert_eq!(parsed.preview.profile.username, "alice");
        assert_eq!(parsed.preview.profile.protocol, VpnProtocol::Fortinet);
        assert_eq!(parsed.preview.profile.gateway, "vpn.example.com:443");
        assert_eq!(
            parsed.preview.profile.server_cert.as_deref(),
            Some("sha256:0000000000000000000000000000000000000000000000000000000000000000")
        );
    }

    #[test]
    fn openconnect_cli_quoted_exe_and_ampersand() {
        let cmd = format!(
            "& \"C:\\Program Files\\OpenConnect\\openconnect.exe\" --protocol=fortinet --servercert={ZERO_PIN} -u alice vpn.example.com:10443"
        );
        let parsed = parse(&cmd);
        assert_eq!(parsed.preview.format, FORMAT_OC_CLI);
        assert_eq!(parsed.preview.profile.username, "alice");
        assert_eq!(parsed.preview.profile.gateway, "vpn.example.com:10443");
    }

    #[test]
    fn openconnect_cli_line_continuation_and_comments() {
        let cmd = "openconnect --protocol=fortinet ^\n  --user alice ^\n  # komentar\n  vpn.example.com:443\n";
        let parsed = parse(cmd);
        assert_eq!(parsed.preview.profile.username, "alice");
        assert_eq!(parsed.preview.profile.gateway, "vpn.example.com:443");
    }

    #[test]
    fn openconnect_cli_errors() {
        assert!(parse_import("openconnect --protocol=fortinet", None).is_err());
        assert!(parse_import("openconnect --protocol=bogus vpn.example.com", None).is_err());
        assert!(parse_import("openconnect --user alice --mtu abc vpn.example.com", None).is_err());
        assert!(parse_import("openconnect --servercert=abc vpn.example.com", None).is_err());
        assert!(parse_import("openconnect --user \"alice vpn.example.com", None)
            .unwrap_err()
            .contains("kutip"));
        assert!(parse_import("openconnect --protocol", None)
            .unwrap_err()
            .contains("membutuhkan nilai"));
    }

    #[test]
    fn empty_and_unrecognized_content_fails() {
        assert!(parse_import("   \n# hanya komentar\n", None).is_err());
        let err = parse_import("foo = bar\nbaz = qux\n", None).unwrap_err();
        assert!(err.contains("tidak dikenali"), "{err}");
    }

    #[test]
    fn invalid_extension_allowlist_becomes_warning() {
        let cfg = "host = vpn.example.com\nusername = alice\nroutes = 10.0.0.0/8, 2001:db8::1, bad_thing\n";
        let parsed = parse(cfg);
        assert_eq!(parsed.preview.profile.split_routes, vec!["10.0.0.0/8"]);
        assert!(parsed.preview.warnings.iter().any(|w| w.contains("allowlist")), "{:?}", parsed.preview.warnings);
    }

    #[test]
    fn missing_username_warns() {
        let parsed = parse("host = vpn.example.com\nroutes = 10.0.0.0/8\n");
        assert!(parsed.preview.profile.username.is_empty());
        assert!(parsed.preview.warnings.iter().any(|w| w.contains("Username")));
    }

    #[test]
    fn mixed_config_with_both_markers_prefers_strong_marker() {
        let cfg = format!("host = vpn.example.com\nserver = vpn.example.com\nprotocol = fortinet\nservercert = {ZERO_PIN}\n");
        let parsed = parse(&cfg);
        assert_eq!(parsed.preview.format, FORMAT_OC_CONFIG);
        assert_eq!(parsed.preview.profile.protocol, VpnProtocol::Fortinet);
    }

    #[test]
    fn openfortivpn_hint_breaks_mixed_tie() {
        let cfg = "host = vpn.example.com\nprotocol = fortinet\n";
        let parsed = parse_import(cfg, Some("openfortivpn.conf")).unwrap();
        assert_eq!(parsed.preview.format, FORMAT_OFVPN_CONFIG);
    }

    #[test]
    fn password_can_come_from_openconnect_cli_extension() {
        let parsed = parse("openconnect --user alice --password \"secret\" --routes 10.0.0.0/8 vpn.example.com");
        assert_eq!(parsed.password.as_deref(), Some("secret"));
        assert!(parsed.preview.has_password);
        assert!(!serde_json::to_string(&parsed.preview).unwrap().contains("secret"));
    }
}
