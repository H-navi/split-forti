//! Parser stream stdout/stderr `openconnect` dan deteksi prompt interaktif.
//!
//! `openconnect` menulis log dan prompt ke stderr. Prompt seperti `Token:`
//! sering dikirim **tanpa newline**, sehingga parser tidak boleh menunggu baris
//! lengkap. `StreamParser` menyimpan buffer parsial per stream, memecah baris
//! pada `\n`, lalu memeriksa sisa buffer sebagai kandidat prompt.

use std::net::Ipv4Addr;
use std::sync::LazyLock;

use regex::Regex;

use crate::models::{AuthPrompt, PromptKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    Line(String),
    Prompt(AuthPrompt),
}

static PROMPT_AUTH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(token|otp|one.?time|passcode|password|verification|verify|2fa|mfa|challenge|code)")
        .expect("regex prompt auth valid")
});

static OTP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(token|otp|one.?time|passcode|verification|verify|2fa|mfa|second password|challenge|code)")
        .expect("regex otp valid")
});

static CONNECTED_AS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bconnected as\s+(\d{1,3}(?:\.\d{1,3}){3})")
        .expect("regex connected as valid")
});

/// Parser untuk satu stream (stdout atau stderr).
#[derive(Debug, Default)]
pub struct StreamParser {
    buf: String,
    /// Prompt terakhir yang sudah di-emit untuk sisa buffer saat ini. Di-reset
    /// ketika newline encountered sehingga prompt yang sama dapat muncul lagi.
    last_prompt: Option<String>,
}

impl StreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Beri potongan teks baru; kembalikan event baris/prompt yang terdeteksi.
    pub fn feed(&mut self, chunk: &str) -> Vec<StreamEvent> {
        let mut events = Vec::new();
        if chunk.is_empty() {
            // Tetap periksa sisa buffer (mis. prompt yang sudah lengkap sebelumnya).
            self.emit_tail_prompt(&mut events);
            return events;
        }
        self.buf.push_str(chunk);

        while let Some(pos) = self.buf.find('\n') {
            let mut line: String = self.buf.drain(..=pos).collect();
            if line.ends_with('\n') {
                line.pop();
            }
            if line.ends_with('\r') {
                line.pop();
            }
            let line = line.trim().to_string();
            // Baris lengkap menutup prompt sebelumnya; prompt yang sama boleh
            // muncul lagi setelah ini.
            self.last_prompt = None;
            if !line.is_empty() {
                events.push(StreamEvent::Line(line));
            }
        }

        self.emit_tail_prompt(&mut events);
        events
    }

    /// Panggil saat stream EOF. Sisa buffer tanpa newline dikembalikan sebagai
    /// baris (atau prompt bila belum di-emit). Prompt yang sudah di-emit tidak
    /// diduplikasi.
    pub fn finish(&mut self) -> Vec<StreamEvent> {
        let mut events = Vec::new();
        let tail = self.buf.trim().to_string();
        self.buf.clear();
        if tail.is_empty() {
            self.last_prompt = None;
            return events;
        }
        if let Some(prompt) = detect_prompt(&tail) {
            if self.last_prompt.as_deref() != Some(prompt.message.as_str()) {
                events.push(StreamEvent::Prompt(prompt));
            }
        } else {
            events.push(StreamEvent::Line(tail));
        }
        self.last_prompt = None;
        events
    }

    fn emit_tail_prompt(&mut self, events: &mut Vec<StreamEvent>) {
        let tail = self.buf.trim();
        if tail.is_empty() {
            return;
        }
        let Some(prompt) = detect_prompt(tail) else {
            return;
        };
        match self.last_prompt.as_deref() {
            Some(prev) if prev == prompt.message => {}
            // Prompt yang tumbuh karena chunk terpecah (mis. "Token" → "Token:")
            // tidak di-emit ulang; cukup perbarui penanda.
            Some(prev) if prompt.message.starts_with(prev) => {
                self.last_prompt = Some(prompt.message);
            }
            _ => {
                self.last_prompt = Some(prompt.message.clone());
                events.push(StreamEvent::Prompt(prompt));
            }
        }
    }
}

/// Deteksi apakah teks (sisa buffer tanpa newline) adalah prompt interaktif.
pub fn detect_prompt(text: &str) -> Option<AuthPrompt> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let char_count = trimmed.chars().count();
    if char_count > 1000 {
        return None;
    }
    let looks_like_question = (trimmed.ends_with(':') || trimmed.ends_with('?'))
        && (3..=300).contains(&char_count);
    if !looks_like_question && !PROMPT_AUTH_RE.is_match(trimmed) {
        return None;
    }
    let kind = if OTP_RE.is_match(trimmed) {
        PromptKind::Otp
    } else {
        PromptKind::Prompt
    };
    Some(AuthPrompt {
        kind,
        message: trimmed.to_string(),
    })
}

/// Ambil IPv4 dari baris `Connected as 10.x.x.x` (informasi awal dari
/// openconnect). Bukan sumber kebenaran status `Connected`; engine tetap
/// menunggu berkas info sesi.
pub fn extract_connected_ip(line: &str) -> Option<String> {
    let caps = CONNECTED_AS_RE.captures(line)?;
    let ip: Ipv4Addr = caps.get(1)?.as_str().parse().ok()?;
    Some(ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(events: &[StreamEvent]) -> Vec<&str> {
        events
            .iter()
            .filter_map(|e| match e {
                StreamEvent::Line(l) => Some(l.as_str()),
                _ => None,
            })
            .collect()
    }

    fn prompts(events: &[StreamEvent]) -> Vec<&AuthPrompt> {
        events
            .iter()
            .filter_map(|e| match e {
                StreamEvent::Prompt(p) => Some(p),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn splits_lines_on_lf_and_crlf() {
        let mut p = StreamParser::new();
        let events = p.feed("baris satu\r\nbaris dua\n\n  baris tiga  \r\n");
        assert_eq!(lines(&events), vec!["baris satu", "baris dua", "baris tiga"]);
        assert!(prompts(&events).is_empty());
    }

    #[test]
    fn detects_token_prompt_without_newline() {
        let mut p = StreamParser::new();
        let events = p.feed("Connected as 10.250.10.25, using SSL\nToken:");
        assert_eq!(lines(&events), vec!["Connected as 10.250.10.25, using SSL"]);
        let pr = prompts(&events);
        assert_eq!(pr.len(), 1);
        assert_eq!(pr[0].kind, PromptKind::Otp);
        assert_eq!(pr[0].message, "Token:");
    }

    #[test]
    fn does_not_reemit_same_prompt_until_newline() {
        let mut p = StreamParser::new();
        let e1 = p.feed("Token:");
        assert_eq!(prompts(&e1).len(), 1);
        let e2 = p.feed(" ");
        assert!(e2.is_empty(), "{e2:?}");
        let e3 = p.feed(" ");
        assert!(e3.is_empty(), "{e3:?}");

        // Newline menutup prompt; prompt yang sama kemudian boleh muncul lagi.
        let e4 = p.feed("\n");
        assert_eq!(lines(&e4), vec!["Token:"]);
        let e5 = p.feed("Token:");
        assert_eq!(prompts(&e5).len(), 1);

        // Prompt berbeda setelah newline juga di-emit.
        let e6 = p.feed("\nPassword:");
        assert_eq!(prompts(&e6).len(), 1);
        assert_eq!(prompts(&e6)[0].kind, PromptKind::Prompt);
    }

    #[test]
    fn prompt_growing_across_chunks_is_not_duplicated() {
        let mut p = StreamParser::new();
        let e1 = p.feed("Token");
        assert_eq!(prompts(&e1).len(), 1);
        assert_eq!(prompts(&e1)[0].message, "Token");
        let e2 = p.feed(":");
        assert!(e2.is_empty(), "{e2:?}");
        let e3 = p.feed(" ");
        assert!(e3.is_empty(), "{e3:?}");
    }

    #[test]
    fn text_split_across_chunks_forms_one_line() {
        let mut p = StreamParser::new();
        assert!(p.feed("SSL negotiation with ").is_empty());
        let events = p.feed("vpn.example.com\n");
        assert_eq!(lines(&events), vec!["SSL negotiation with vpn.example.com"]);
    }

    #[test]
    fn generic_prompt_question_mark_and_auth_word() {
        let mut p = StreamParser::new();
        let e1 = p.feed("Please enter your passcode");
        let pr = prompts(&e1);
        assert_eq!(pr.len(), 1);
        assert_eq!(pr[0].kind, PromptKind::Otp);

        let mut p = StreamParser::new();
        let e2 = p.feed("Apakah Anda yakin?");
        let pr = prompts(&e2);
        assert_eq!(pr.len(), 1);
        assert_eq!(pr[0].kind, PromptKind::Prompt);

        // Terlalu pendek untuk dianggap prompt meski berakhir ':'.
        let mut p = StreamParser::new();
        assert!(p.feed("a:").is_empty());
    }

    #[test]
    fn ordinary_log_fragment_is_not_prompt() {
        let mut p = StreamParser::new();
        let e = p.feed("Attempting to connect to server");
        assert!(lines(&e).is_empty());
        assert!(prompts(&e).is_empty());
        // Setelah newline menjadi baris biasa.
        let e = p.feed("\n");
        assert_eq!(lines(&e), vec!["Attempting to connect to server"]);
    }

    #[test]
    fn finish_flushes_trailing_line_and_does_not_duplicate_prompt() {
        let mut p = StreamParser::new();
        let e = p.feed("last line without newline");
        assert!(e.is_empty());
        let f = p.finish();
        assert_eq!(lines(&f), vec!["last line without newline"]);
        assert!(p.finish().is_empty());

        let mut p = StreamParser::new();
        assert_eq!(prompts(&p.feed("Password:")).len(), 1);
        assert!(p.finish().is_empty());
    }

    #[test]
    fn extracts_connected_ip() {
        assert_eq!(
            extract_connected_ip("Connected as 10.250.10.25, using SSL").as_deref(),
            Some("10.250.10.25")
        );
        assert_eq!(
            extract_connected_ip("connected as 10.0.0.7 using dtls").as_deref(),
            Some("10.0.0.7")
        );
        assert_eq!(extract_connected_ip("Connected as 999.0.0.1"), None);
        assert_eq!(extract_connected_ip("Connected to vpn"), None);
    }

    #[test]
    fn prompt_followed_by_newline_then_prompt_in_same_chunk() {
        let mut p = StreamParser::new();
        let e = p.feed("Token:\nPassword:");
        assert_eq!(lines(&e), vec!["Token:"]);
        let pr = prompts(&e);
        assert_eq!(pr.len(), 1);
        assert_eq!(pr[0].message, "Password:");
        assert_eq!(pr[0].kind, PromptKind::Prompt);
    }

    #[test]
    fn line_ending_in_colon_is_line_when_newline_present() {
        let mut p = StreamParser::new();
        let e = p.feed("Token:\n");
        assert_eq!(lines(&e), vec!["Token:"]);
        assert!(prompts(&e).is_empty());
    }
}
