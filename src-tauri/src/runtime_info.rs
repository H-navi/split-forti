//! Parser berkas info sesi (`active.info`) yang ditulis wrapper JScript.
//!
//! Format: satu `key=value` per baris. Field yang tidak dikenal diabaikan agar
//! wrapper dapat ditambah field baru tanpa memutus backend versi lama.

use std::net::Ipv4Addr;

use crate::models::DEFAULT_INTERFACE;

pub const RUNTIME_INFO_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeInfo {
    pub version: u32,
    pub reason: String,
    pub tundev: String,
    pub tunidx: Option<u32>,
    pub vpngateway: Option<String>,
    pub internal_ip4_address: Option<String>,
    pub internal_ip4_netmask: Option<String>,
    /// DNS server IPv4 yang dipakai (sudah divalidasi, unik, urutan dipertahankan).
    pub internal_ip4_dns: Vec<String>,
    pub internal_ip4_mtu: Option<u16>,
    /// Jumlah rute efektif sebelum dummy route (rute pengguna + rute DNS).
    pub route_count: usize,
    /// `true` bila wrapper terpaksa memasang rute dummy `192.0.2.1/32`.
    pub dummy_route: bool,
    /// Pesan kesalahan dari wrapper (mis. `routes_file_missing`), bila ada.
    pub error: Option<String>,
}

impl RuntimeInfo {
    /// Parse isi berkas info. Gagal pada baris rusak, versi tak dikenal, atau
    /// nilai IPv4/angka yang tidak valid.
    pub fn parse(content: &str) -> Result<Self, String> {
        let content = content.strip_prefix('\u{feff}').unwrap_or(content);
        let mut version: Option<u32> = None;
        let mut reason: Option<String> = None;
        let mut tundev: Option<String> = None;
        let mut tunidx: Option<u32> = None;
        let mut vpngateway: Option<String> = None;
        let mut address: Option<String> = None;
        let mut netmask: Option<String> = None;
        let mut dns_raw: Option<String> = None;
        let mut mtu: Option<u16> = None;
        let mut route_count: Option<usize> = None;
        let mut dummy_route = false;
        let mut error: Option<String> = None;

        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key_raw, value_raw)) = line.split_once('=') else {
                return Err(format!(
                    "Baris {line_no}: format info sesi harus key=value"
                ));
            };
            let key = key_raw.trim().to_ascii_lowercase();
            let value = value_raw.trim();
            match key.as_str() {
                "version" => {
                    let v: u32 = value
                        .parse()
                        .map_err(|_| format!("Baris {line_no}: version '{value}' tidak valid"))?;
                    version = Some(v);
                }
                "reason" => {
                    if value.is_empty() {
                        return Err(format!("Baris {line_no}: reason kosong"));
                    }
                    reason = Some(value.to_string());
                }
                "tundev" => {
                    if !value.is_empty() {
                        tundev = Some(value.to_string());
                    }
                }
                "tunidx" => {
                    if !value.is_empty() {
                        let v: u32 = value
                            .parse()
                            .map_err(|_| format!("Baris {line_no}: tunidx '{value}' tidak valid"))?;
                        tunidx = Some(v);
                    }
                }
                "vpngateway" => {
                    if !value.is_empty() {
                        vpngateway = Some(value.to_string());
                    }
                }
                "internal_ip4_address" => {
                    if !value.is_empty() {
                        let ip: Ipv4Addr = value.parse().map_err(|_| {
                            format!("Baris {line_no}: internal_ip4_address '{value}' tidak valid")
                        })?;
                        address = Some(ip.to_string());
                    }
                }
                "internal_ip4_netmask" => {
                    if !value.is_empty() {
                        let ip: Ipv4Addr = value.parse().map_err(|_| {
                            format!("Baris {line_no}: internal_ip4_netmask '{value}' tidak valid")
                        })?;
                        netmask = Some(ip.to_string());
                    }
                }
                "internal_ip4_dns" => {
                    dns_raw = Some(value.to_string());
                }
                "internal_ip4_mtu" => {
                    if !value.is_empty() {
                        let v: u16 = value
                            .parse()
                            .map_err(|_| format!("Baris {line_no}: internal_ip4_mtu '{value}' tidak valid"))?;
                        mtu = Some(v);
                    }
                }
                "route_count" => {
                    let v: usize = value
                        .parse()
                        .map_err(|_| format!("Baris {line_no}: route_count '{value}' tidak valid"))?;
                    route_count = Some(v);
                }
                "dummy_route" => {
                    dummy_route = parse_flag(value)
                        .ok_or_else(|| format!("Baris {line_no}: dummy_route '{value}' tidak valid"))?;
                }
                "error" => {
                    if !value.is_empty() {
                        error = Some(value.to_string());
                    }
                }
                _ => {
                    // Field masa depan / tambahan: abaikan.
                }
            }
        }

        let version = version.unwrap_or(RUNTIME_INFO_VERSION);
        if version != RUNTIME_INFO_VERSION {
            return Err(format!(
                "Versi info sesi {version} tidak didukung (didukung: {RUNTIME_INFO_VERSION})"
            ));
        }
        let reason = reason.ok_or_else(|| "Info sesi tidak memiliki 'reason'".to_string())?;

        let mut dns_servers: Vec<String> = Vec::new();
        if let Some(raw) = dns_raw {
            for token in raw.split_whitespace() {
                let ip: Ipv4Addr = token.parse().map_err(|_| {
                    format!("DNS internal '{token}' bukan alamat IPv4 yang valid")
                })?;
                let s = ip.to_string();
                if !dns_servers.contains(&s) {
                    dns_servers.push(s);
                }
            }
        }

        Ok(Self {
            version,
            reason,
            tundev: tundev.unwrap_or_else(|| DEFAULT_INTERFACE.to_string()),
            tunidx,
            vpngateway,
            internal_ip4_address: address,
            internal_ip4_netmask: netmask,
            internal_ip4_dns: dns_servers,
            internal_ip4_mtu: mtu,
            route_count: route_count.unwrap_or(0),
            dummy_route,
            error,
        })
    }

    pub fn is_connect(&self) -> bool {
        self.reason.eq_ignore_ascii_case("connect")
    }

    /// Sesi siap dianggap terhubung: alasan `connect`, ada IP, ada rute efektif.
    pub fn is_usable(&self) -> bool {
        self.is_connect()
            && self.internal_ip4_address.is_some()
            && self.route_count > 0
            && !self.dummy_route
    }

    pub fn gateway_ipv4(&self) -> Option<Ipv4Addr> {
        self.vpngateway.as_deref()?.trim().parse().ok()
    }
}

fn parse_flag(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
version=1
reason=connect
tundev=SplitFortiVPN
tunidx=27
vpngateway=103.229.164.113
internal_ip4_address=10.250.10.25
internal_ip4_netmask=255.255.255.255
internal_ip4_dns=10.1.8.28 10.1.8.29 10.1.8.28
internal_ip4_mtu=1354
route_count=3
dummy_route=0
";

    #[test]
    fn parses_valid_info_and_dedupes_dns() {
        let info = RuntimeInfo::parse(SAMPLE).unwrap();
        assert_eq!(info.version, 1);
        assert_eq!(info.reason, "connect");
        assert_eq!(info.tundev, "SplitFortiVPN");
        assert_eq!(info.tunidx, Some(27));
        assert_eq!(info.vpngateway.as_deref(), Some("103.229.164.113"));
        assert_eq!(info.gateway_ipv4(), Some(Ipv4Addr::new(103, 229, 164, 113)));
        assert_eq!(info.internal_ip4_address.as_deref(), Some("10.250.10.25"));
        assert_eq!(info.internal_ip4_netmask.as_deref(), Some("255.255.255.255"));
        assert_eq!(info.internal_ip4_dns, vec!["10.1.8.28", "10.1.8.29"]);
        assert_eq!(info.internal_ip4_mtu, Some(1354));
        assert_eq!(info.route_count, 3);
        assert!(!info.dummy_route);
        assert!(info.is_connect());
        assert!(info.is_usable());
    }

    #[test]
    fn handles_crlf_bom_and_unknown_fields() {
        let content = format!("\u{feff}{}", SAMPLE.replace('\n', "\r\n")) + "future_field=abc\r\n\r\n";
        let info = RuntimeInfo::parse(&content).unwrap();
        assert!(info.is_usable());
    }

    #[test]
    fn accepts_dns_separated_by_tabs_and_commas_as_error() {
        let info = RuntimeInfo::parse(
            "reason=connect\ninternal_ip4_address=10.0.0.2\ninternal_ip4_dns=10.0.0.53\t10.0.0.54\nroute_count=1\n",
        )
        .unwrap();
        assert_eq!(info.internal_ip4_dns, vec!["10.0.0.53", "10.0.0.54"]);

        let err = RuntimeInfo::parse(
            "reason=connect\ninternal_ip4_address=10.0.0.2\ninternal_ip4_dns=10.0.0.53,10.0.0.54\n",
        )
        .unwrap_err();
        assert!(err.contains("DNS internal"), "{err}");
    }

    #[test]
    fn zero_routes_or_dummy_is_not_usable() {
        let zero = RuntimeInfo::parse(
            "reason=connect\ninternal_ip4_address=10.0.0.2\nroute_count=0\ndummy_route=1\n",
        )
        .unwrap();
        assert!(!zero.is_usable());
        assert!(zero.dummy_route);
        assert_eq!(zero.route_count, 0);

        // Field hilang: default route_count=0, IP None → tidak usable.
        let sparse = RuntimeInfo::parse("reason=connect\n").unwrap();
        assert_eq!(sparse.tundev, DEFAULT_INTERFACE);
        assert_eq!(sparse.internal_ip4_address, None);
        assert!(!sparse.is_usable());
    }

    #[test]
    fn disconnect_reason_is_not_usable() {
        let info = RuntimeInfo::parse(
            "reason=disconnect\ninternal_ip4_address=10.0.0.2\nroute_count=2\n",
        )
        .unwrap();
        assert!(!info.is_connect());
        assert!(!info.is_usable());
    }

    #[test]
    fn rejects_bad_values() {
        assert!(RuntimeInfo::parse("internal_ip4_address=10.0.0.2\n").is_err()); // tanpa reason
        assert!(RuntimeInfo::parse("reason=connect\ninternal_ip4_address=999.1.1.1\n").is_err());
        assert!(RuntimeInfo::parse("reason=connect\ninternal_ip4_netmask=abc\n").is_err());
        assert!(RuntimeInfo::parse("reason=connect\ninternal_ip4_dns=10.0.0.53 bad\n").is_err());
        assert!(RuntimeInfo::parse("reason=connect\ntunidx=x\n").is_err());
        assert!(RuntimeInfo::parse("reason=connect\nroute_count=-1\n").is_err());
        assert!(RuntimeInfo::parse("reason=connect\ndummy_route=maybe\n").is_err());
        assert!(RuntimeInfo::parse("reason=connect\nversion=2\n").is_err());
        assert!(RuntimeInfo::parse("reason=connect\nbaris_tanpa_sama_dengan\n").is_err());
        assert!(RuntimeInfo::parse("reason=\n").is_err());
    }

    #[test]
    fn flags_accept_words() {
        for flag in ["1", "true", "YES", "on"] {
            let info = RuntimeInfo::parse(&format!(
                "reason=connect\ninternal_ip4_address=10.0.0.2\nroute_count=1\ndummy_route={flag}\n"
            ))
            .unwrap();
            assert!(info.dummy_route);
            assert!(!info.is_usable());
        }
        for flag in ["0", "false", "no", "off"] {
            let info = RuntimeInfo::parse(&format!(
                "reason=connect\ninternal_ip4_address=10.0.0.2\nroute_count=1\ndummy_route={flag}\n"
            ))
            .unwrap();
            assert!(!info.dummy_route);
        }
    }
}
