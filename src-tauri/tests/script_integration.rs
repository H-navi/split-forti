//! Pengujian integrasi skrip JScript `splitforti-script.js` dengan `cscript.exe`
//! dan skrip dasar palsu. Tidak membutuhkan VPN dan tidak mengubah jaringan.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use splitforti_lib::runtime_info::RuntimeInfo;
use tempfile::tempdir;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn wrapper_script() -> PathBuf {
    manifest_dir().join("resources").join("scripts").join("splitforti-script.js")
}

fn fake_base_script() -> PathBuf {
    manifest_dir().join("tests").join("fixtures").join("fake-base-script.js")
}

fn parse_kv_file(path: &Path) -> HashMap<String, String> {
    let content = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("gagal membaca '{}': {e}", path.display()));
    content
        .lines()
        .filter_map(|line| {
            let line = line.trim_end_matches('\r');
            line.split_once('=').map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect()
}

struct RunOutput {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

impl RunOutput {
    fn assert_success(&self) {
        assert!(
            self.status.success(),
            "cscript gagal: {:?}\nstdout: {}\nstderr: {}",
            self.status,
            self.stdout,
            self.stderr
        );
    }
}

fn run_cscript(script: &Path, reason: &str, configure: impl FnOnce(&mut Command)) -> RunOutput {
    let mut cmd = Command::new("cscript.exe");
    cmd.args(["//nologo", &script.to_string_lossy(), reason]);
    configure(&mut cmd);
    let output = cmd.output().expect("cscript.exe harus tersedia");
    RunOutput {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

struct Scenario {
    _dir: tempfile::TempDir,
    routes_file: PathBuf,
    info_file: PathBuf,
    base_out: PathBuf,
    wrapper: PathBuf,
    fake_base: PathBuf,
}

impl Scenario {
    fn new(routes_content: Option<&str>) -> Self {
        let dir = tempdir().unwrap();
        let routes_file = dir.path().join("active-routes.txt");
        if let Some(content) = routes_content {
            fs::write(&routes_file, content).unwrap();
        }
        let info_file = dir.path().join("active.info");
        let base_out = dir.path().join("base-out.txt");
        Self {
            _dir: dir,
            routes_file,
            info_file,
            base_out,
            wrapper: wrapper_script(),
            fake_base: fake_base_script(),
        }
    }

    fn run_connect(&self, reason: &str, configure: impl FnOnce(&mut Command)) -> RunOutput {
        let info_file = self.info_file.clone();
        let base_out = self.base_out.clone();
        let routes_file = self.routes_file.clone();
        let fake_base = self.fake_base.clone();
        run_cscript(&self.wrapper, reason, move |cmd| {
            // Nilai default koneksi OpenConnect.
            cmd.env("reason", reason)
                .env("SPLITFORTI_ROUTES_FILE", &routes_file)
                .env("SPLITFORTI_INFO_FILE", &info_file)
                .env("SPLITFORTI_BASE_SCRIPT", &fake_base)
                .env("SPLITFORTI_MTU", "1354")
                .env("FAKE_BASE_OUT", &base_out)
                .env("TUNDEV", "SplitFortiVPN")
                .env("TUNIDX", "27")
                .env("VPNGATEWAY", "103.229.164.113")
                .env("INTERNAL_IP4_ADDRESS", "10.250.10.25")
                .env("INTERNAL_IP4_NETMASK", "255.255.255.255")
                .env("INTERNAL_IP4_DNS", "10.1.8.28 10.1.8.29 10.1.8.28 bad-dns 2001:db8::53")
                .env("INTERNAL_IP4_MTU", "1437")
                .env("INTERNAL_IP6_ADDRESS", "2001:db8::25/64")
                .env("INTERNAL_IP6_DNS", "2001:4860:4860::8888")
                .env("CISCO_SPLIT_INC", "2")
                .env("CISCO_SPLIT_INC_0_ADDR", "172.16.0.0")
                .env("CISCO_SPLIT_INC_0_MASK", "255.240.0.0")
                .env("CISCO_SPLIT_INC_0_MASKLEN", "12")
                .env("CISCO_SPLIT_INC_1_ADDR", "8.8.8.0")
                .env("CISCO_SPLIT_INC_1_MASK", "255.255.255.0")
                .env("CISCO_SPLIT_INC_1_MASKLEN", "24")
                .env("CISCO_SPLIT_EXC", "1")
                .env("CISCO_SPLIT_EXC_0_ADDR", "10.250.0.0")
                .env("CISCO_SPLIT_EXC_0_MASK", "255.255.0.0")
                .env("CISCO_SPLIT_EXC_0_MASKLEN", "16")
                .env("CISCO_IPV6_SPLIT_INC", "1")
                .env("CISCO_IPV6_SPLIT_INC_0_ADDR", "2001:db8:1::")
                .env("CISCO_IPV6_SPLIT_INC_0_MASKLEN", "64");
            cmd.env_remove("SPLITFORTI_KEEP_DNS");
            cmd.env_remove("FAKE_BASE_QUIT");
            configure(cmd);
        })
    }

    fn info(&self) -> RuntimeInfo {
        let content = fs::read_to_string(&self.info_file).expect("berkas info harus ditulis");
        RuntimeInfo::parse(&content).unwrap_or_else(|e| panic!("info tidak valid: {e}\n{content}"))
    }

    fn base_out(&self) -> HashMap<String, String> {
        parse_kv_file(&self.base_out)
    }
}

#[test]
fn connect_overrides_routes_dns_mtu_and_writes_info() {
    let s = Scenario::new(Some(
        "# komentar\n10.0.0.0/8\n192.168.15.0/24\n\n10.0.0.0/8\nbaris tidak valid\n",
    ));
    let out = s.run_connect("connect", |_| {});
    out.assert_success();

    let info = s.info();
    assert_eq!(info.reason, "connect");
    assert_eq!(info.tundev, "SplitFortiVPN");
    assert_eq!(info.tunidx, Some(27));
    assert_eq!(info.vpngateway.as_deref(), Some("103.229.164.113"));
    assert_eq!(info.internal_ip4_address.as_deref(), Some("10.250.10.25"));
    assert_eq!(info.internal_ip4_dns, vec!["10.1.8.28", "10.1.8.29"]);
    assert_eq!(info.internal_ip4_mtu, Some(1354));
    assert_eq!(info.route_count, 4); // 2 rute pengguna + 2 rute DNS /32
    assert!(!info.dummy_route);
    assert_eq!(info.error, None);
    assert!(info.is_usable());

    let b = s.base_out();
    assert_eq!(b.get("CISCO_SPLIT_INC").map(String::as_str), Some("4"));
    assert_eq!(
        b.get("ROUTE_0").map(String::as_str),
        Some("10.0.0.0/8/255.0.0.0")
    );
    assert_eq!(
        b.get("ROUTE_1").map(String::as_str),
        Some("192.168.15.0/24/255.255.255.0")
    );
    assert_eq!(
        b.get("ROUTE_2").map(String::as_str),
        Some("10.1.8.28/32/255.255.255.255")
    );
    assert_eq!(
        b.get("ROUTE_3").map(String::as_str),
        Some("10.1.8.29/32/255.255.255.255")
    );
    assert!(!b.contains_key("ROUTE_4"));

    // Server full-tunnel diabaikan; IPv6 dihapus; DNS global VPN dilepas.
    assert_eq!(b.get("CISCO_SPLIT_INC_0_ADDR").map(String::as_str), Some("10.0.0.0"));
    assert_eq!(b.get("CISCO_SPLIT_EXC").map(String::as_str), Some(""));
    assert_eq!(b.get("CISCO_SPLIT_EXC_0_ADDR").map(String::as_str), Some(""));
    assert_eq!(b.get("CISCO_IPV6_SPLIT_INC").map(String::as_str), Some(""));
    assert_eq!(b.get("INTERNAL_IP6_ADDRESS").map(String::as_str), Some(""));
    assert_eq!(b.get("INTERNAL_IP6_DNS").map(String::as_str), Some(""));
    assert_eq!(b.get("INTERNAL_IP4_DNS").map(String::as_str), Some(""));
    assert_eq!(b.get("INTERNAL_IP4_MTU").map(String::as_str), Some("1354"));
    assert_eq!(b.get("TUNDEV").map(String::as_str), Some("SplitFortiVPN"));
    assert_eq!(b.get("TUNIDX").map(String::as_str), Some("27"));
    assert_eq!(b.get("VPNGATEWAY").map(String::as_str), Some("103.229.164.113"));
    assert_eq!(b.get("INTERNAL_IP4_ADDRESS").map(String::as_str), Some("10.250.10.25"));
}

#[test]
fn mtu_is_capped_at_limit_and_respects_smaller_server_value() {
    // Batas 1354 vs server 1437 → 1354 (sudah dicek di tes lain).
    // Batas 1400 vs server 1300 → 1300.
    let s = Scenario::new(Some("10.0.0.0/8\n"));
    let out = s.run_connect("connect", |cmd| {
        cmd.env("SPLITFORTI_MTU", "1400").env("INTERNAL_IP4_MTU", "1300");
    });
    out.assert_success();
    assert_eq!(s.info().internal_ip4_mtu, Some(1300));
    assert_eq!(s.base_out().get("INTERNAL_IP4_MTU").map(String::as_str), Some("1300"));

    // Server tidak mengirim MTU → pakai batas.
    let s = Scenario::new(Some("10.0.0.0/8\n"));
    let out = s.run_connect("connect", |cmd| {
        cmd.env("SPLITFORTI_MTU", "1400").env_remove("INTERNAL_IP4_MTU");
    });
    out.assert_success();
    assert_eq!(s.info().internal_ip4_mtu, Some(1400));

    // SPLITFORTI_MTU tidak valid → default 1354.
    let s = Scenario::new(Some("10.0.0.0/8\n"));
    let out = s.run_connect("connect", |cmd| {
        cmd.env("SPLITFORTI_MTU", "99999");
    });
    out.assert_success();
    assert_eq!(s.info().internal_ip4_mtu, Some(1354));
}

#[test]
fn empty_routes_install_dummy_and_mark_zero_routes() {
    let s = Scenario::new(Some("# hanya komentar\n\n"));
    let out = s.run_connect("connect", |cmd| {
        cmd.env_remove("INTERNAL_IP4_DNS");
    });
    out.assert_success();

    let info = s.info();
    assert_eq!(info.route_count, 0);
    assert!(info.dummy_route);
    assert!(info.internal_ip4_dns.is_empty());
    assert!(!info.is_usable());

    let b = s.base_out();
    assert_eq!(b.get("CISCO_SPLIT_INC").map(String::as_str), Some("1"));
    assert_eq!(
        b.get("ROUTE_0").map(String::as_str),
        Some("192.0.2.1/32/255.255.255.255")
    );
    assert!(!b.contains_key("ROUTE_1"));
}

#[test]
fn missing_routes_file_fails_and_writes_error_info() {
    let s = Scenario::new(None);
    let out = s.run_connect("connect", |_| {});
    assert!(
        !out.status.success(),
        "harus keluar non-zero: {:?}\nstdout: {}\nstderr: {}",
        out.status,
        out.stdout,
        out.stderr
    );

    let info = s.info();
    assert_eq!(info.route_count, 0);
    assert!(info.dummy_route);
    assert_eq!(info.error.as_deref(), Some("routes_file_missing"));
    assert!(!info.is_usable());

    // Skrip dasar tidak dijalankan bila berkas rute hilang.
    assert!(!s.base_out.exists());
}

#[test]
fn dns_only_profile_gets_host_routes_and_keep_dns_preserves_env() {
    let s = Scenario::new(Some("# domain-only profile\n"));
    let out = s.run_connect("connect", |cmd| {
        cmd.env("INTERNAL_IP4_DNS", "10.1.8.28 10.1.8.29")
            .env("SPLITFORTI_KEEP_DNS", "1");
    });
    out.assert_success();

    let info = s.info();
    assert_eq!(info.route_count, 2);
    assert!(!info.dummy_route);
    assert!(info.is_usable());
    assert_eq!(info.internal_ip4_dns, vec!["10.1.8.28", "10.1.8.29"]);

    let b = s.base_out();
    assert_eq!(b.get("CISCO_SPLIT_INC").map(String::as_str), Some("2"));
    assert_eq!(
        b.get("ROUTE_0").map(String::as_str),
        Some("10.1.8.28/32/255.255.255.255")
    );
    assert_eq!(
        b.get("ROUTE_1").map(String::as_str),
        Some("10.1.8.29/32/255.255.255.255")
    );
    assert_eq!(
        b.get("INTERNAL_IP4_DNS").map(String::as_str),
        Some("10.1.8.28 10.1.8.29")
    );
}

#[test]
fn dns_route_is_not_duplicated_when_already_listed() {
    let s = Scenario::new(Some("10.1.8.28/32\n"));
    let out = s.run_connect("connect", |cmd| {
        cmd.env("INTERNAL_IP4_DNS", "10.1.8.28");
    });
    out.assert_success();
    let info = s.info();
    assert_eq!(info.route_count, 1);
    assert_eq!(info.internal_ip4_dns, vec!["10.1.8.28"]);
    let b = s.base_out();
    assert_eq!(b.get("CISCO_SPLIT_INC").map(String::as_str), Some("1"));
    assert_eq!(
        b.get("ROUTE_0").map(String::as_str),
        Some("10.1.8.28/32/255.255.255.255")
    );
    assert!(!b.contains_key("ROUTE_1"));
}

#[test]
fn non_connect_reason_passes_environment_through() {
    let s = Scenario::new(None);
    let out = s.run_connect("disconnect", |cmd| {
        cmd.env("FAKE_BASE_QUIT", "0");
    });
    out.assert_success();

    // Wrapper tidak menulis info untuk reason non-connect.
    assert!(!s.info_file.exists());
    let b = s.base_out();
    assert_eq!(b.get("reason").map(String::as_str), Some("disconnect"));
    // Environment asli tidak ditimpa.
    assert_eq!(b.get("CISCO_SPLIT_INC").map(String::as_str), Some("2"));
    assert_eq!(b.get("CISCO_SPLIT_EXC").map(String::as_str), Some("1"));
    assert_eq!(
        b.get("INTERNAL_IP6_ADDRESS").map(String::as_str),
        Some("2001:db8::25/64")
    );
    assert_eq!(
        b.get("INTERNAL_IP4_DNS").map(String::as_str),
        Some("10.1.8.28 10.1.8.29 10.1.8.28 bad-dns 2001:db8::53")
    );
}

#[test]
fn base_script_exit_code_is_propagated() {
    let s = Scenario::new(Some("10.0.0.0/8\n"));
    let out = s.run_connect("connect", |cmd| {
        cmd.env("FAKE_BASE_QUIT", "7");
    });
    assert_eq!(out.status.code(), Some(7), "stderr: {}", out.stderr);
    // Info tetap ditulis sebelum skrip dasar keluar.
    assert!(s.info().is_usable());
}
