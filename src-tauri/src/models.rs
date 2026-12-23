//! Model data publik SplitForti.
//!
//! Modul ini sengaja tidak bergantung pada Tauri agar dapat dipakai oleh
//! pengujian, importer, penyimpanan profil, dan engine.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub const DEFAULT_MTU: u16 = 1354;
pub const MIN_MTU: u16 = 576;
pub const MAX_MTU: u16 = 1500;
pub const DEFAULT_INTERFACE: &str = "SplitFortiVPN";
pub const DEFAULT_TOTP_DIGITS: u8 = 6;
pub const DEFAULT_TOTP_PERIOD: u64 = 30;

fn default_true() -> bool {
    true
}

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

/// Protokol yang didukung `openconnect --protocol=...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum VpnProtocol {
    #[default]
    Fortinet,
    Anyconnect,
    Nc,
    Gp,
    Pulse,
    F5,
    Array,
}

impl VpnProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            VpnProtocol::Fortinet => "fortinet",
            VpnProtocol::Anyconnect => "anyconnect",
            VpnProtocol::Nc => "nc",
            VpnProtocol::Gp => "gp",
            VpnProtocol::Pulse => "pulse",
            VpnProtocol::F5 => "f5",
            VpnProtocol::Array => "array",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "fortinet" => Ok(VpnProtocol::Fortinet),
            "anyconnect" => Ok(VpnProtocol::Anyconnect),
            "nc" => Ok(VpnProtocol::Nc),
            "gp" => Ok(VpnProtocol::Gp),
            "pulse" => Ok(VpnProtocol::Pulse),
            "f5" => Ok(VpnProtocol::F5),
            "array" => Ok(VpnProtocol::Array),
            other => Err(format!(
                "Protokol VPN '{other}' tidak didukung (pilih: fortinet, anyconnect, nc, gp, pulse, f5, array)"
            )),
        }
    }

    pub const ALL: [VpnProtocol; 7] = [
        VpnProtocol::Fortinet,
        VpnProtocol::Anyconnect,
        VpnProtocol::Nc,
        VpnProtocol::Gp,
        VpnProtocol::Pulse,
        VpnProtocol::F5,
        VpnProtocol::Array,
    ];
}

impl fmt::Display for VpnProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for VpnProtocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        VpnProtocol::parse(s)
    }
}

/// Metadata TOTP opsional per profil. Secret TIDAK pernah disimpan di sini;
/// secret disimpan terpisah di Windows Credential Manager dengan kunci berbeda
/// dari password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TotpConfig {
    /// Nama penerbit/issuer (opsional, hanya metadata tampilan).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Nama akun (opsional, hanya metadata tampilan).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Jumlah digit kode (default 6; didukung 6-8).
    pub digits: u8,
    /// Periode langkah waktu dalam detik (default 30).
    pub period: u64,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            issuer: None,
            account: None,
            digits: DEFAULT_TOTP_DIGITS,
            period: DEFAULT_TOTP_PERIOD,
        }
    }
}

/// Kode TOTP yang dihasilkan saat ini untuk ditampilkan ke pengguna.
/// Kode bersifat sementara dan tidak pernah disimpan/log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpCode {
    pub code: String,
    pub digits: u8,
    pub period: u64,
    pub remaining_seconds: u64,
    pub generated_at_ms: u64,
}

/// Profil VPN yang disimpan ke `profiles.json`. Tidak pernah memuat password
/// maupun secret TOTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnProfile {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub protocol: VpnProtocol,
    #[serde(default)]
    pub gateway: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub server_cert: Option<String>,
    #[serde(default)]
    pub authgroup: Option<String>,
    #[serde(default = "default_true")]
    pub no_dtls: bool,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Allowlist hasil impor (pratinjau). Allowlist aktif kini global di
    /// [`Bootstrap::allowlist`]; field ini hanya diisi pada pratinjau impor dan
    /// dibaca dari `profiles.json` lama saat migrasi.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split_routes: Vec<String>,
    /// Domain NRPT hasil impor / data lama (lihat catatan `split_routes`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub internal_domains: Vec<String>,
    /// Grup opsional untuk mengelompokkan profil (mis. "Kantor Pusat").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Tag bebas untuk filter profil (tanpa membedakan huruf besar/kecil).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Urutan tampilan profil (1 = paling atas). 0 berarti otomatis di akhir.
    #[serde(default)]
    pub order: i64,
    /// Waktu terakhir profil berhasil dipakai untuk koneksi (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
    /// Konfigurasi TOTP opsional (metadata saja; secret ada di Credential Manager).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<TotpConfig>,
}

impl Default for VpnProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            protocol: VpnProtocol::Fortinet,
            gateway: String::new(),
            username: String::new(),
            server_cert: None,
            authgroup: None,
            no_dtls: true,
            mtu: DEFAULT_MTU,
            split_routes: Vec::new(),
            internal_domains: Vec::new(),
            group: None,
            tags: Vec::new(),
            order: 0,
            last_used_at: None,
            totp: None,
        }
    }
}

/// Hasil parsing teks allowlist untuk pratinjau UI dan penyimpanan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AllowlistPreview {
    pub routes: Vec<String>,
    pub domains: Vec<String>,
    pub errors: Vec<String>,
}

impl AllowlistPreview {
    /// Allowlist kanonik tanpa error (mis. dibaca dari penyimpanan).
    pub fn from_lists(routes: Vec<String>, domains: Vec<String>) -> Self {
        Self {
            routes,
            domains,
            errors: Vec::new(),
        }
    }
}

/// Fase koneksi engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionPhase {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
}

/// Tahap nyata di dalam proses menghubungkan, dikirim ke UI sebagai
/// keterangan langkah. `Idle` dipakai saat tidak ada sesi/percobaan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStep {
    #[default]
    Idle,
    Starting,
    Authenticating,
    Tunnel,
    ApplyingRoutes,
    Ready,
    Disconnecting,
}

/// Jenis prompt interaktif dari `openconnect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PromptKind {
    Otp,
    Prompt,
}

/// Prompt yang menunggu jawaban pengguna.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPrompt {
    pub kind: PromptKind,
    pub message: String,
}

/// Status auto-reconnect yang terlihat di UI dan tray.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconnectPhase {
    Waiting,
    Trying,
    Failed,
}

/// Ringkasan upaya reconnect otomatis sesi VPN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconnectStatus {
    pub phase: ReconnectPhase,
    /// Nomor percobaan reconnect yang sedang menunggu/dicoba/terakhir gagal.
    pub attempt: u32,
    pub max_attempts: u32,
    /// Perkiraan jeda sebelum percobaan berikutnya (fase `waiting`).
    #[serde(default)]
    pub delay_seconds: Option<u64>,
    /// Detail kesalahan terakhir bila ada.
    #[serde(default)]
    pub message: Option<String>,
}

/// Status koneksi yang dikirim ke UI lewat event `vpn-status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct VpnStatus {
    pub phase: ConnectionPhase,
    /// Tahap nyata yang sedang berjalan (lihat [`ConnectionStep`]).
    #[serde(default)]
    pub step: ConnectionStep,
    /// Keterangan singkat untuk tahap saat ini, berasal dari kejadian nyata
    /// di engine (bukan timer).
    #[serde(default)]
    pub step_detail: Option<String>,
    pub active_profile_id: Option<String>,
    pub active_profile_name: Option<String>,
    pub assigned_ip: Option<String>,
    pub interface: Option<String>,
    pub dns_servers: Vec<String>,
    pub routes: Vec<String>,
    pub domains: Vec<String>,
    pub prompt: Option<AuthPrompt>,
    pub last_error: Option<String>,
    pub warnings: Vec<String>,
    /// Status auto-reconnect (menunggu/mencoba/gagal) bila sedang aktif.
    #[serde(default)]
    pub reconnect: Option<ReconnectStatus>,
}

impl VpnStatus {
    pub fn connecting(profile: &VpnProfile) -> Self {
        Self {
            phase: ConnectionPhase::Connecting,
            step: ConnectionStep::Starting,
            step_detail: Some(
                "Menjalankan proses openconnect dan menyiapkan kanal input/output.".into(),
            ),
            active_profile_id: Some(profile.id.clone()),
            active_profile_name: Some(profile.name.clone()),
            ..Self::default()
        }
    }
}

/// Satu baris log dari `openconnect` atau aplikasi.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp_ms: u64,
    /// `app`, `stdout`, atau `stderr`.
    pub stream: String,
    pub line: String,
}

/// Profil yang dikirim ke UI beserta status ada/tidaknya password dan
/// secret TOTP tersimpan. Secret-nya sendiri tidak pernah ikut dikirim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileListItem {
    pub profile: VpnProfile,
    pub has_saved_password: bool,
    #[serde(default)]
    pub has_saved_totp_secret: bool,
}

/// Pilihan koneksi saat satu berkas impor memuat beberapa profil VPN
/// (mis. ekspor XML FortiClient dengan banyak koneksi SSL-VPN).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportOption {
    /// Indeks koneksi yang dipakai sebagai `connection` saat pratinjau/impor.
    pub index: usize,
    pub name: String,
    pub gateway: String,
    pub username: String,
}

/// Hasil pratinjau impor. Password tidak pernah dimasukkan ke struct ini.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportPreview {
    /// `openfortivpn-config`, `openfortivpn-cli`, `openconnect-config`, `openconnect-cli`, `forticlient-xml`.
    pub format: String,
    pub profile: VpnProfile,
    pub has_password: bool,
    pub warnings: Vec<String>,
    /// Daftar koneksi yang dapat dipilih (kosong untuk format satu profil).
    #[serde(default)]
    pub options: Vec<ImportOption>,
    /// Indeks koneksi terpilih di [`ImportPreview::options`] (jika ada).
    #[serde(default)]
    pub selected_option: Option<usize>,
}

/// Hasil penyimpanan hasil impor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportCommitResult {
    pub item: ProfileListItem,
    pub format: String,
    pub warnings: Vec<String>,
    pub has_password_imported: bool,
}

/// Hasil impor semua koneksi sekaligus (mis. seluruh koneksi SSL-VPN FortiClient).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportAllResult {
    pub format: String,
    pub items: Vec<ProfileListItem>,
    pub warnings: Vec<String>,
    pub passwords_imported: usize,
}

/// Informasi aplikasi untuk UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInfo {
    pub version: String,
    pub is_elevated: bool,
    pub resources_ready: bool,
    pub resources_dir: String,
    pub openconnect_path: String,
    pub openconnect_version: Option<String>,
    pub config_dir: String,
    pub runtime_dir: String,
    pub credential_backend: String,
}

/// Hasil pemeriksaan pembaruan aplikasi.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current_version: String,
    /// Versi terbaru yang diumumkan `latest.json` (bila ada pembaruan).
    pub latest_version: Option<String>,
    pub has_update: bool,
    /// Tanggal rilis RFC 3339 bila tersedia.
    pub date: Option<String>,
    /// Catatan rilis dari `latest.json`.
    pub notes: Option<String>,
    /// `installer` (NSIS) atau `portable` (satu executable).
    pub mode: String,
}

/// Progres unduh dan pemasangan pembaruan yang dikirim lewat event
/// `update-progress`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateProgress {
    /// `downloading`, `verifying`, `installing`, atau `restarting`.
    pub phase: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: Option<f64>,
}

/// Preferensi aplikasi yang disimpan di `%APPDATA%\SplitForti\settings.json`.
///
/// Semua field memiliki nilai default sehingga berkas lama atau field yang
/// belum ada tetap dapat dimuat dengan aman.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    /// Bahasa aktif (`en` atau `id`). `None` berarti pengguna belum memilih
    /// bahasa di backend; UI memakai preferensi lokal/peramban lalu
    /// menyinkronkannya ke backend.
    pub language: Option<String>,
    /// Daftarkan SplitForti di `HKCU\...\Run` agar start bersama Windows.
    pub start_with_windows: bool,
    /// Mulai dalam keadaan tersembunyi ke tray (dipakai oleh `--minimized`
    /// dan opsi autostart).
    pub start_minimized: bool,
    /// Periksa pembaruan secara otomatis saat aplikasi dibuka.
    pub auto_check_updates: bool,
    /// Tombol tutup jendela menyembunyikan aplikasi ke tray (bukan keluar).
    pub close_to_tray: bool,
    /// Preferensi notifikasi desktop (dipakai fitur notifikasi tray).
    pub notifications_enabled: bool,
    /// Hubungkan ulang otomatis saat koneksi terputus tanpa sengaja.
    pub auto_reconnect: bool,
    /// Hubungkan otomatis ke profil terakhir saat aplikasi mulai.
    pub auto_connect: bool,
    /// ID profil terakhir yang berhasil memulai sesi (dipakai auto-connect).
    pub last_profile_id: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: None,
            start_with_windows: false,
            start_minimized: false,
            auto_check_updates: true,
            close_to_tray: true,
            notifications_enabled: true,
            auto_reconnect: false,
            auto_connect: false,
            last_profile_id: None,
        }
    }
}

/// Data awal yang dikirim saat UI dimuat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bootstrap {
    pub profiles: Vec<ProfileListItem>,
    pub status: VpnStatus,
    pub logs: Vec<LogEntry>,
    pub app_info: AppInfo,
    /// Allowlist global yang berlaku untuk semua profil.
    #[serde(default)]
    pub allowlist: AllowlistPreview,
    /// Preferensi aplikasi yang tersimpan di `settings.json`.
    #[serde(default)]
    pub settings: AppSettings,
}
