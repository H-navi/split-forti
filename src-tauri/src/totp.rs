//! Generator dan verifikasi TOTP (RFC 6238, HMAC-SHA1) untuk 2FA bawaan.
//!
//! Secret tidak pernah disimpan di [`crate::models::VpnProfile`]; modul ini
//! hanya menerima secret dalam memori saat membuat/memverifikasi kode. Pesan
//! kesalahan tidak pernah menggemakan isi secret.

use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::models::TotpConfig;

type HmacSha1 = Hmac<Sha1>;

/// Toleransi pergeseran jam kecil: satu langkah sebelum/sesudah langkah saat ini.
pub const DEFAULT_SKEW_STEPS: i64 = 1;

/// Jumlah digit TOTP yang didukung profil.
pub const MIN_DIGITS: u8 = 6;
pub const MAX_DIGITS: u8 = 8;
/// Periode TOTP yang didukung profil (detik).
pub const MIN_PERIOD_SECONDS: u64 = 15;
pub const MAX_PERIOD_SECONDS: u64 = 300;
/// Batas panjang secret (karakter Base32 setelah dibersihkan).
pub const MAX_SECRET_CHARS: usize = 256;

/// Dekode secret Base32 (RFC 4648) tanpa menggemakan isi secret pada error.
///
/// Spasi, tab, newline, dan tanda hubung diabaikan; huruf besar/kecil
/// diterima; padding `=` di akhir opsional.
pub fn decode_secret(secret: &str) -> Result<Vec<u8>, String> {
    let mut cleaned = String::with_capacity(secret.len());
    for ch in secret.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        cleaned.push(ch.to_ascii_uppercase());
    }
    if cleaned.is_empty() {
        return Err("Secret TOTP wajib diisi".into());
    }
    let unpadded = cleaned.trim_end_matches('=');
    if unpadded.len() > MAX_SECRET_CHARS {
        return Err(format!(
            "Secret TOTP terlalu panjang (maksimal {MAX_SECRET_CHARS} karakter Base32)"
        ));
    }
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(unpadded.len() * 5 / 8);
    for ch in unpadded.chars() {
        let value = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            '2'..='7' => ch as u32 - '2' as u32 + 26,
            _ => {
                return Err(
                    "Secret TOTP tidak valid; gunakan secret Base32 (huruf A-Z dan angka 2-7)"
                        .into(),
                )
            }
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    if out.is_empty() {
        return Err("Secret TOTP terlalu pendek untuk Base32".into());
    }
    Ok(out)
}

/// Validasi secret tanpa mengembalikan byte-nya.
pub fn validate_secret(secret: &str) -> Result<(), String> {
    decode_secret(secret).map(|_| ())
}

/// Validasi batas digit dan periode.
pub fn validate_digits_period(digits: u8, period: u64) -> Result<(), String> {
    if !(MIN_DIGITS..=MAX_DIGITS).contains(&digits) {
        return Err(format!(
            "Jumlah digit TOTP harus {MIN_DIGITS} sampai {MAX_DIGITS} (saat ini {digits})"
        ));
    }
    if !(MIN_PERIOD_SECONDS..=MAX_PERIOD_SECONDS).contains(&period) {
        return Err(format!(
            "Periode TOTP harus {MIN_PERIOD_SECONDS} sampai {MAX_PERIOD_SECONDS} detik (saat ini {period})"
        ));
    }
    Ok(())
}

/// Normalisasi metadata TOTP profil (issuer/account dipangkas, digit/periode divalidasi).
pub fn normalize_config(mut config: TotpConfig) -> Result<TotpConfig, String> {
    validate_digits_period(config.digits, config.period)?;
    config.issuer = config
        .issuer
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    if let Some(issuer) = &config.issuer {
        if issuer.chars().count() > 80 {
            return Err("Issuer TOTP maksimal 80 karakter".into());
        }
        if issuer.chars().any(|c| c.is_control()) {
            return Err("Issuer TOTP mengandung karakter kontrol".into());
        }
    }
    config.account = config
        .account
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    if let Some(account) = &config.account {
        if account.chars().count() > 120 {
            return Err("Akun TOTP maksimal 120 karakter".into());
        }
        if account.chars().any(|c| c.is_control()) {
            return Err("Akun TOTP mengandung karakter kontrol".into());
        }
    }
    Ok(config)
}

/// Counter langkah waktu untuk timestamp Unix (detik).
pub fn time_step(timestamp_secs: u64, period: u64) -> Result<u64, String> {
    if period == 0 {
        return Err("Periode TOTP tidak boleh nol".into());
    }
    Ok(timestamp_secs / period)
}

/// Sisa detik kode saat ini sebelum langkah waktu berikutnya.
pub fn remaining_seconds(timestamp_secs: u64, period: u64) -> Result<u64, String> {
    if period == 0 {
        return Err("Periode TOTP tidak boleh nol".into());
    }
    Ok(period - (timestamp_secs % period))
}

fn code_for_step(secret: &[u8], counter: u64, digits: u8) -> String {
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC-SHA1 menerima panjang kunci apa pun");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (((digest[offset] as u32) & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let modulus = 10u64.pow(digits as u32);
    format!("{:0width$}", (binary as u64) % modulus, width = digits as usize)
}

/// Buat kode TOTP untuk timestamp Unix (detik).
pub fn generate_code(
    secret: &str,
    timestamp_secs: u64,
    digits: u8,
    period: u64,
) -> Result<String, String> {
    validate_digits_period(digits, period)?;
    let key = decode_secret(secret)?;
    let counter = time_step(timestamp_secs, period)?;
    Ok(code_for_step(&key, counter, digits))
}

/// Verifikasi kode TOTP dengan toleransi pergeseran jam `skew_steps` langkah.
///
/// `Ok(false)` untuk kode salah/format salah; `Err` hanya untuk secret atau
/// konfigurasi tidak valid.
pub fn verify_code(
    secret: &str,
    code: &str,
    timestamp_secs: u64,
    digits: u8,
    period: u64,
    skew_steps: i64,
) -> Result<bool, String> {
    validate_digits_period(digits, period)?;
    let key = decode_secret(secret)?;
    let candidate = code.trim();
    if candidate.len() != digits as usize || !candidate.chars().all(|c| c.is_ascii_digit()) {
        return Ok(false);
    }
    let current = time_step(timestamp_secs, period)? as i128;
    let skew = skew_steps.unsigned_abs() as i128;
    for delta in -skew..=skew {
        let counter = current + delta;
        if counter < 0 || counter > u64::MAX as i128 {
            continue;
        }
        let expected = code_for_step(&key, counter as u64, digits);
        if constant_time_eq(candidate.as_bytes(), expected.as_bytes()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Lampiran B, SHA-1, secret ASCII "12345678901234567890".
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_sha1_8_digit_vectors() {
        let vectors = [
            (59u64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ];
        for (time, expected) in vectors {
            let code = generate_code(RFC_SECRET, time, 8, 30).unwrap();
            assert_eq!(code, expected, "timestamp {time}");
        }
    }

    #[test]
    fn rfc4226_hotp_vectors_default_6_digits() {
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, code) in expected.into_iter().enumerate() {
            let timestamp = counter as u64 * 30;
            assert_eq!(
                generate_code(RFC_SECRET, timestamp, 6, 30).unwrap(),
                code,
                "counter {counter}"
            );
        }
    }

    #[test]
    fn secret_accepts_lowercase_spaces_and_padding() {
        let with_noise = "gezd gnbv gy3t qojq gezd gnbv gy3t qojq";
        let padded = "MFRGGZDFMZTWQ2LK";
        assert_eq!(
            generate_code(with_noise, 59, 8, 30).unwrap(),
            "94287082"
        );
        assert_eq!(
            generate_code("mfrg-gzdf-mztw-q2lk", 59, 6, 30).unwrap(),
            generate_code(padded, 59, 6, 30).unwrap()
        );
        assert_eq!(decode_secret("MFRGG===").unwrap(), b"abc");
    }

    #[test]
    fn invalid_secret_errors_without_echoing_secret() {
        let bad = "JBSWY3DPEHPK3PXP!RAHASIA";
        let err = generate_code(bad, 0, 6, 30).unwrap_err();
        assert!(err.contains("Base32"), "{err}");
        assert!(!err.contains("RAHASIA"), "{err}");
        assert!(!err.contains("JBSWY3DP"), "{err}");
        assert!(decode_secret("   ").is_err());
        assert!(decode_secret("A").is_err());
        assert!(validate_secret("not base32!").is_err());
        assert!(validate_secret("JBSWY3DPEHPK3PXP").is_ok());
    }

    #[test]
    fn validates_digits_period_and_remaining_seconds() {
        assert!(validate_digits_period(6, 30).is_ok());
        assert!(validate_digits_period(8, 60).is_ok());
        assert!(validate_digits_period(4, 30).is_err());
        assert!(validate_digits_period(9, 30).is_err());
        assert!(validate_digits_period(6, 0).is_err());
        assert!(validate_digits_period(6, 5).is_err());
        assert!(validate_digits_period(6, 3600).is_err());
        assert_eq!(remaining_seconds(0, 30).unwrap(), 30);
        assert_eq!(remaining_seconds(1, 30).unwrap(), 29);
        assert_eq!(remaining_seconds(29, 30).unwrap(), 1);
        assert_eq!(remaining_seconds(30, 30).unwrap(), 30);
        assert!(remaining_seconds(0, 0).is_err());
    }

    #[test]
    fn verify_accepts_small_clock_skew_and_rejects_wrong_or_distant_codes() {
        let now = 1_111_111_109u64;
        let code = generate_code(RFC_SECRET, now, 8, 30).unwrap();
        assert!(verify_code(RFC_SECRET, &code, now, 8, 30, DEFAULT_SKEW_STEPS).unwrap());
        // Satu langkah sebelum/sesudah masih diterima.
        let prev = generate_code(RFC_SECRET, now - 30, 8, 30).unwrap();
        let next = generate_code(RFC_SECRET, now + 30, 8, 30).unwrap();
        assert!(verify_code(RFC_SECRET, &prev, now, 8, 30, DEFAULT_SKEW_STEPS).unwrap());
        assert!(verify_code(RFC_SECRET, &next, now, 8, 30, DEFAULT_SKEW_STEPS).unwrap());
        // Dua langkah di luar toleransi ditolak.
        let far = generate_code(RFC_SECRET, now + 60, 8, 30).unwrap();
        assert!(!verify_code(RFC_SECRET, &far, now, 8, 30, DEFAULT_SKEW_STEPS).unwrap());
        // Kode salah/format salah ditolak tanpa error.
        assert!(!verify_code(RFC_SECRET, "00000000", now, 8, 30, DEFAULT_SKEW_STEPS).unwrap());
        assert!(!verify_code(RFC_SECRET, "abcdefgh", now, 8, 30, DEFAULT_SKEW_STEPS).unwrap());
        assert!(!verify_code(RFC_SECRET, "1234", now, 8, 30, DEFAULT_SKEW_STEPS).unwrap());
        // Tanpa toleransi, kode langkah sebelah ditolak.
        assert!(!verify_code(RFC_SECRET, &prev, now, 8, 30, 0).unwrap());
        // Secret tidak valid menghasilkan error.
        assert!(verify_code("invalid!", &code, now, 8, 30, 1).is_err());
    }

    #[test]
    fn normalize_config_trims_optional_fields_and_validates_bounds() {
        let normalized = normalize_config(TotpConfig {
            issuer: Some("  Kantor Pusat  ".into()),
            account: Some("  budi@example.com ".into()),
            digits: 6,
            period: 30,
        })
        .unwrap();
        assert_eq!(normalized.issuer.as_deref(), Some("Kantor Pusat"));
        assert_eq!(normalized.account.as_deref(), Some("budi@example.com"));
        let empty = normalize_config(TotpConfig {
            issuer: Some("   ".into()),
            account: Some("".into()),
            digits: 8,
            period: 60,
        })
        .unwrap();
        assert_eq!(empty.issuer, None);
        assert_eq!(empty.account, None);
        assert!(normalize_config(TotpConfig {
            digits: 5,
            ..TotpConfig::default()
        })
        .is_err());
        assert!(normalize_config(TotpConfig {
            period: 0,
            ..TotpConfig::default()
        })
        .is_err());
        assert!(normalize_config(TotpConfig {
            issuer: Some("x".repeat(81)),
            ..TotpConfig::default()
        })
        .is_err());
    }
}
