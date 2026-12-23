//! Logika auto-reconnect: backoff, batas percobaan, dan penghormatan
//! disconnect manual.
//!
//! Mesin status ini murni (tanpa I/O/timer) agar seluruh skenario (putus
//! mendadak, gagal berulang, batas percobaan habis, disconnect manual,
//! sleep/resume, dan perubahan jaringan) dapat diuji secara deterministik.
//! `AppState` yang menjalankan timer Tokio dan memanggil engine.

use std::time::Duration;

use crate::models::{ReconnectPhase, ReconnectStatus};

pub const DEFAULT_MAX_ATTEMPTS: u32 = 5;
pub const DEFAULT_BASE_DELAY: Duration = Duration::from_secs(3);
pub const DEFAULT_MAX_DELAY: Duration = Duration::from_secs(60);

/// Kebijakan interval/backoff reconnect otomatis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            base_delay: DEFAULT_BASE_DELAY,
            max_delay: DEFAULT_MAX_DELAY,
        }
    }
}

impl ReconnectPolicy {
    pub fn new(max_attempts: u32, base_delay: Duration, max_delay: Duration) -> Self {
        let max_delay = if max_delay.is_zero() {
            base_delay
        } else {
            max_delay
        };
        Self {
            max_attempts: max_attempts.max(1),
            base_delay,
            max_delay,
        }
    }

    /// Backoff eksponensial: `base * 2^(attempt-1)` dibatasi `max_delay`.
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let shift = attempt.max(1).saturating_sub(1).min(16);
        let factor = 1u32 << shift;
        self.base_delay.saturating_mul(factor).min(self.max_delay)
    }

    pub fn delay_seconds(&self, attempt: u32) -> u64 {
        let delay = self.delay_for_attempt(attempt);
        let secs = delay.as_secs();
        if delay.subsec_nanos() > 0 || delay.is_zero() {
            if delay.is_zero() {
                0
            } else {
                secs + 1
            }
        } else {
            secs
        }
    }
}

/// Hasil transisi yang perlu ditindaklanjuti `AppState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconnectOutcome {
    None,
    Cleared,
    Schedule {
        generation: u64,
        attempt: u32,
        delay: Duration,
    },
    Failed {
        attempt: u32,
    },
}

/// Hasil pemicu reconnect segera (sleep/resume atau perubahan jaringan).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerOutcome {
    Ignore,
    /// Sesi masih aktif: putuskan dulu, lalu reconnect segera setelah
    /// engine melaporkan `Disconnected`.
    DisconnectThenReconnect,
    /// Sesi sudah terputus dan sedang menunggu: jadwalkan percobaan segera.
    ScheduleImmediate {
        generation: u64,
        attempt: u32,
    },
}

/// Mesin status auto-reconnect.
#[derive(Debug, Clone)]
pub struct AutoReconnect {
    policy: ReconnectPolicy,
    /// Auto-reconnect diizinkan setelah sesi dimulai (sampai disconnect manual).
    armed: bool,
    /// Pengguna menekan Disconnect VPN; auto-reconnect berhenti sampai connect lagi.
    manual_stop: bool,
    /// Sebuah sesi/percobaan sudah dimulai dan belum dilaporkan `Disconnected`.
    in_session: bool,
    target_profile: Option<String>,
    /// Nomor percobaan yang sedang/terakhir dijalankan (0 = belum ada).
    attempt: u32,
    generation: u64,
    status: Option<ReconnectStatus>,
    immediate_on_disconnect: bool,
}

impl AutoReconnect {
    pub fn new(policy: ReconnectPolicy) -> Self {
        Self {
            policy,
            armed: false,
            manual_stop: false,
            in_session: false,
            target_profile: None,
            attempt: 0,
            generation: 0,
            status: None,
            immediate_on_disconnect: false,
        }
    }

    pub fn policy(&self) -> &ReconnectPolicy {
        &self.policy
    }

    pub fn set_policy(&mut self, policy: ReconnectPolicy) {
        self.policy = policy;
    }

    pub fn status(&self) -> Option<&ReconnectStatus> {
        self.status.as_ref()
    }

    pub fn target_profile(&self) -> Option<&str> {
        self.target_profile.as_deref()
    }

    pub fn is_armed(&self) -> bool {
        self.armed
    }

    pub fn is_manual_stopped(&self) -> bool {
        self.manual_stop
    }

    pub fn in_session(&self) -> bool {
        self.in_session
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn next_generation(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.generation
    }

    fn waiting_status(&self, attempt: u32, delay: Duration, message: Option<String>) -> ReconnectStatus {
        ReconnectStatus {
            phase: ReconnectPhase::Waiting,
            attempt,
            max_attempts: self.policy.max_attempts,
            delay_seconds: Some(delay.as_secs()
                + if delay.subsec_nanos() > 0 { 1 } else { 0 }),
            message,
        }
    }

    fn failed_status(&self, attempt: u32, message: Option<String>) -> ReconnectStatus {
        ReconnectStatus {
            phase: ReconnectPhase::Failed,
            attempt: attempt.max(1),
            max_attempts: self.policy.max_attempts,
            delay_seconds: None,
            message,
        }
    }

    /// Reset state sebelum connect manual atau auto-connect startup. Membatalkan
    /// timer pending (generation berubah). Mengembalikan `true` bila sebelumnya
    /// ada status reconnect yang perlu dihapus dari UI.
    pub fn reset_for_connect(&mut self) -> bool {
        let had_status = self.status.is_some();
        self.next_generation();
        self.armed = false;
        self.manual_stop = false;
        self.in_session = false;
        self.target_profile = None;
        self.attempt = 0;
        self.status = None;
        self.immediate_on_disconnect = false;
        had_status
    }

    /// Tandai sesi mulai dijalankan setelah seluruh preflight lolos.
    pub fn begin_session(&mut self, profile_id: &str, reconnecting: bool) {
        self.armed = true;
        self.manual_stop = false;
        self.in_session = true;
        self.target_profile = Some(profile_id.to_string());
        self.immediate_on_disconnect = false;
        if !reconnecting {
            self.attempt = 0;
            self.status = None;
        }
    }

    /// Batalkan penanda sesi bila `engine.begin` gagal. Untuk reconnect, status
    /// `trying` dipertahankan agar pemanggil dapat mencatat kegagalan percobaan.
    pub fn rollback_session(&mut self, reconnecting: bool) {
        self.in_session = false;
        if !reconnecting {
            self.armed = false;
            self.manual_stop = false;
            self.target_profile = None;
            self.attempt = 0;
            self.status = None;
            self.immediate_on_disconnect = false;
        }
    }

    /// Sesi berhasil terhubung: reset hitungan percobaan dan hapus status reconnect.
    pub fn on_connected(&mut self) {
        self.in_session = true;
        self.attempt = 0;
        self.status = None;
        self.manual_stop = false;
        self.immediate_on_disconnect = false;
    }

    /// Engine melaporkan `Disconnected`. Menentukan apakah perlu menjadwalkan
    /// reconnect atau berhenti.
    pub fn on_engine_disconnected(
        &mut self,
        error: Option<&str>,
        auto_reconnect_enabled: bool,
    ) -> ReconnectOutcome {
        if !self.in_session {
            return ReconnectOutcome::None;
        }
        self.in_session = false;
        if self.manual_stop || !self.armed {
            return ReconnectOutcome::None;
        }
        if !auto_reconnect_enabled {
            self.armed = false;
            self.attempt = 0;
            self.status = None;
            self.immediate_on_disconnect = false;
            self.next_generation();
            return ReconnectOutcome::Cleared;
        }
        if self.immediate_on_disconnect {
            self.immediate_on_disconnect = false;
            self.attempt = 0;
            let generation = self.next_generation();
            self.status = Some(self.waiting_status(1, Duration::ZERO, None));
            return ReconnectOutcome::Schedule {
                generation,
                attempt: 1,
                delay: Duration::ZERO,
            };
        }
        self.fail_attempt(error)
    }

    fn fail_attempt(&mut self, error: Option<&str>) -> ReconnectOutcome {
        let next = self.attempt.saturating_add(1);
        let message = error.map(str::to_string);
        let generation = self.next_generation();
        if next > self.policy.max_attempts {
            let failed_attempt = self.attempt.max(1);
            self.status = Some(self.failed_status(failed_attempt, message));
            return ReconnectOutcome::Failed {
                attempt: failed_attempt,
            };
        }
        let delay = self.policy.delay_for_attempt(next);
        self.status = Some(self.waiting_status(next, delay, message));
        ReconnectOutcome::Schedule {
            generation,
            attempt: next,
            delay,
        }
    }

    /// Timer reconnect dengan `generation` ini tiba. Mengembalikan nomor
    /// percobaan bila token masih valid.
    pub fn on_attempt_started(&mut self, generation: u64) -> Option<u32> {
        if generation != self.generation || !self.armed || self.manual_stop {
            return None;
        }
        let waiting = self.status.as_ref()?;
        if waiting.phase != ReconnectPhase::Waiting {
            return None;
        }
        let attempt = waiting.attempt;
        self.attempt = attempt;
        self.status = Some(ReconnectStatus {
            phase: ReconnectPhase::Trying,
            attempt,
            max_attempts: self.policy.max_attempts,
            delay_seconds: None,
            message: None,
        });
        Some(attempt)
    }

    /// Percobaan reconnect gagal sebelum sesi engine dimulai (preflight).
    pub fn on_attempt_preflight_failed(
        &mut self,
        generation: u64,
        error: &str,
    ) -> ReconnectOutcome {
        if generation != self.generation || !self.armed || self.manual_stop {
            return ReconnectOutcome::None;
        }
        match self.status.as_ref().map(|status| status.phase) {
            Some(ReconnectPhase::Trying) => self.fail_attempt(Some(error)),
            _ => ReconnectOutcome::None,
        }
    }

    /// Pengguna menekan Disconnect VPN. Menghentikan auto-reconnect sampai
    /// connect berikutnya dan membatalkan timer yang menunggu. Mengembalikan
    /// `true` bila ada status reconnect yang perlu dibersihkan dari UI.
    pub fn on_manual_disconnect(&mut self) -> bool {
        let had_status = self.status.is_some();
        self.next_generation();
        self.armed = false;
        self.manual_stop = true;
        self.in_session = false;
        self.target_profile = None;
        self.attempt = 0;
        self.status = None;
        self.immediate_on_disconnect = false;
        had_status
    }

    /// Hentikan seluruh timer dan auto-reconnect saat aplikasi keluar.
    pub fn cancel_for_shutdown(&mut self) {
        self.next_generation();
        self.armed = false;
        self.manual_stop = true;
        self.in_session = false;
        self.attempt = 0;
        self.status = None;
        self.immediate_on_disconnect = false;
    }

    /// Preferensi `auto_reconnect` dimatikan: batalkan timer dan hapus status.
    /// Mengembalikan `true` bila UI perlu disinkronkan.
    pub fn set_enabled(&mut self, enabled: bool) -> bool {
        if enabled {
            return false;
        }
        let had_status = self.status.is_some();
        self.next_generation();
        self.status = None;
        self.immediate_on_disconnect = false;
        if !self.in_session {
            self.armed = false;
            self.attempt = 0;
        }
        had_status
    }

    /// Sleep/resume atau perubahan jaringan. Reconnect hanya dipicu bila
    /// auto-reconnect diaktifkan, sesi sudah di-arm, dan pengguna tidak
    /// melakukan disconnect manual.
    pub fn trigger_now(&mut self, enabled: bool, engine_active: bool) -> TriggerOutcome {
        if !enabled || !self.armed || self.manual_stop {
            return TriggerOutcome::Ignore;
        }
        if engine_active {
            self.next_generation();
            self.immediate_on_disconnect = true;
            return TriggerOutcome::DisconnectThenReconnect;
        }
        let Some(status) = self.status.as_ref() else {
            return TriggerOutcome::Ignore;
        };
        if status.phase != ReconnectPhase::Waiting {
            return TriggerOutcome::Ignore;
        }
        self.next_generation();
        self.attempt = 0;
        self.status = Some(self.waiting_status(1, Duration::ZERO, None));
        TriggerOutcome::ScheduleImmediate {
            generation: self.generation,
            attempt: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_policy(max: u32) -> ReconnectPolicy {
        ReconnectPolicy::new(max, Duration::from_millis(100), Duration::from_millis(1000))
    }

    fn started(policy: ReconnectPolicy, profile: &str) -> AutoReconnect {
        let mut machine = AutoReconnect::new(policy);
        machine.reset_for_connect();
        machine.begin_session(profile, false);
        machine
    }

    #[test]
    fn backoff_is_exponential_and_capped() {
        let policy = ReconnectPolicy::new(6, Duration::from_secs(2), Duration::from_secs(10));
        assert_eq!(policy.delay_for_attempt(1), Duration::from_secs(2));
        assert_eq!(policy.delay_for_attempt(2), Duration::from_secs(4));
        assert_eq!(policy.delay_for_attempt(3), Duration::from_secs(8));
        assert_eq!(policy.delay_for_attempt(4), Duration::from_secs(10));
        assert_eq!(policy.delay_for_attempt(20), Duration::from_secs(10));
        assert_eq!(policy.delay_seconds(1), 2);
        assert_eq!(fast_policy(3).delay_seconds(1), 1);
    }

    #[test]
    fn unexpected_drop_waits_with_backoff_then_connected_resets() {
        let mut machine = started(ReconnectPolicy::default(), "profile-1");
        let outcome = machine.on_engine_disconnected(Some("putus mendadak"), true);
        let ReconnectOutcome::Schedule {
            generation,
            attempt,
            delay,
        } = outcome
        else {
            panic!("harus dijadwalkan: {outcome:?}");
        };
        assert_eq!(attempt, 1);
        assert_eq!(delay, DEFAULT_BASE_DELAY);
        let status = machine.status().unwrap();
        assert_eq!(status.phase, ReconnectPhase::Waiting);
        assert_eq!(status.attempt, 1);
        assert_eq!(status.max_attempts, DEFAULT_MAX_ATTEMPTS);
        assert_eq!(status.delay_seconds, Some(3));
        assert_eq!(status.message.as_deref(), Some("putus mendadak"));

        // Timer palsu dengan generation salah diabaikan.
        assert_eq!(machine.on_attempt_started(generation + 1), None);
        assert_eq!(machine.on_attempt_started(generation), Some(1));
        assert_eq!(machine.status().unwrap().phase, ReconnectPhase::Trying);
        assert_eq!(machine.status().unwrap().attempt, 1);

        machine.begin_session("profile-1", true);
        machine.on_connected();
        assert_eq!(machine.status(), None);
        assert_eq!(machine.attempt(), 0);
        assert!(machine.is_armed());
    }

    #[test]
    fn repeated_failures_exhaust_max_attempts() {
        let policy = fast_policy(3);
        let mut machine = started(policy, "profile-1");
        let mut outcome = machine.on_engine_disconnected(Some("gagal"), true);
        let mut seen_attempts = Vec::new();
        let mut tries = 0;
        loop {
            match outcome {
                ReconnectOutcome::Schedule {
                    generation,
                    attempt,
                    delay,
                } => {
                    seen_attempts.push(attempt);
                    assert!(tries < 10, "loop tak berujung");
                    tries += 1;
                    assert_eq!(machine.on_attempt_started(generation), Some(attempt));
                    machine.begin_session("profile-1", true);
                    outcome = machine.on_engine_disconnected(Some("masih gagal"), true);
                    assert!(delay <= policy.max_delay);
                }
                ReconnectOutcome::Failed { attempt } => {
                    assert_eq!(attempt, 3);
                    break;
                }
                other => panic!("hasil tak terduga: {other:?}"),
            }
        }
        assert_eq!(seen_attempts, vec![1, 2, 3]);
        let status = machine.status().unwrap();
        assert_eq!(status.phase, ReconnectPhase::Failed);
        assert_eq!(status.attempt, 3);
        assert_eq!(status.max_attempts, 3);
        assert_eq!(status.message.as_deref(), Some("masih gagal"));
    }

    #[test]
    fn preflight_failure_on_timer_counts_toward_limit() {
        let mut machine = started(fast_policy(2), "profile-1");
        let ReconnectOutcome::Schedule { generation, .. } =
            machine.on_engine_disconnected(Some("putus"), true)
        else {
            panic!("harus dijadwalkan");
        };
        assert_eq!(machine.on_attempt_started(generation), Some(1));
        let ReconnectOutcome::Schedule {
            generation: gen2,
            attempt,
            ..
        } = machine.on_attempt_preflight_failed(generation, "password hilang")
        else {
            panic!("harus dijadwalkan ulang");
        };
        assert_eq!(attempt, 2);
        assert_eq!(machine.status().unwrap().message.as_deref(), Some("password hilang"));
        assert_eq!(machine.on_attempt_started(gen2), Some(2));
        let outcome = machine.on_attempt_preflight_failed(gen2, "masih gagal");
        assert_eq!(outcome, ReconnectOutcome::Failed { attempt: 2 });
        assert_eq!(machine.status().unwrap().phase, ReconnectPhase::Failed);
    }

    #[test]
    fn manual_disconnect_stops_reconnect_and_ignores_stale_timer() {
        let mut machine = started(fast_policy(5), "profile-1");
        let ReconnectOutcome::Schedule { generation, .. } =
            machine.on_engine_disconnected(Some("putus"), true)
        else {
            panic!("harus dijadwalkan");
        };
        assert!(machine.on_manual_disconnect());
        assert!(machine.is_manual_stopped());
        assert!(!machine.is_armed());
        assert_eq!(machine.status(), None);
        // Timer lama tidak boleh memulai percobaan.
        assert_eq!(machine.on_attempt_started(generation), None);
        // Status disconnected lanjutan tidak menjadwalkan apa pun.
        assert_eq!(
            machine.on_engine_disconnected(None, true),
            ReconnectOutcome::None
        );
        // Sleep/resume tidak menghidupkan lagi reconnect setelah disconnect manual.
        assert_eq!(machine.trigger_now(true, false), TriggerOutcome::Ignore);
        assert_eq!(machine.trigger_now(true, true), TriggerOutcome::Ignore);

        // Connect manual berikutnya mengaktifkan kembali.
        machine.reset_for_connect();
        machine.begin_session("profile-1", false);
        assert!(matches!(
            machine.on_engine_disconnected(Some("putus lagi"), true),
            ReconnectOutcome::Schedule { attempt: 1, .. }
        ));
    }

    #[test]
    fn disabled_setting_clears_pending_and_later_drop_does_not_schedule() {
        let mut machine = started(fast_policy(5), "profile-1");
        let ReconnectOutcome::Schedule { generation, .. } =
            machine.on_engine_disconnected(Some("putus"), true)
        else {
            panic!("harus dijadwalkan");
        };
        assert!(machine.set_enabled(false));
        assert_eq!(machine.status(), None);
        assert_eq!(machine.on_attempt_started(generation), None);

        let mut second = started(fast_policy(5), "profile-1");
        assert_eq!(
            second.on_engine_disconnected(Some("putus"), false),
            ReconnectOutcome::Cleared
        );
        assert_eq!(second.status(), None);
        assert!(!second.is_armed());
    }

    #[test]
    fn resume_while_active_disconnects_then_reconnects_immediately() {
        let mut machine = started(fast_policy(5), "profile-1");
        machine.on_connected();
        assert_eq!(
            machine.trigger_now(true, true),
            TriggerOutcome::DisconnectThenReconnect
        );
        // Engine selesai memutus sesi: langsung dijadwalkan percobaan 1 tanpa jeda.
        let outcome = machine.on_engine_disconnected(None, true);
        let ReconnectOutcome::Schedule {
            generation,
            attempt,
            delay,
        } = outcome
        else {
            panic!("harus dijadwalkan segera: {outcome:?}");
        };
        assert_eq!(attempt, 1);
        assert_eq!(delay, Duration::ZERO);
        assert_eq!(machine.status().unwrap().phase, ReconnectPhase::Waiting);
        assert_eq!(machine.status().unwrap().delay_seconds, Some(0));
        assert_eq!(machine.on_attempt_started(generation), Some(1));
    }

    #[test]
    fn resume_while_waiting_retries_immediately_but_not_when_exhausted() {
        let mut machine = started(fast_policy(1), "profile-1");
        let ReconnectOutcome::Schedule { generation, .. } =
            machine.on_engine_disconnected(Some("putus"), true)
        else {
            panic!("harus dijadwalkan");
        };
        assert_eq!(
            machine.trigger_now(true, false),
            TriggerOutcome::ScheduleImmediate {
                generation: generation + 1,
                attempt: 1
            }
        );
        // Token lama tidak valid, token baru langsung memulai percobaan 1.
        assert_eq!(machine.on_attempt_started(generation), None);
        let new_generation = machine.generation();
        assert_eq!(machine.on_attempt_started(new_generation), Some(1));
        machine.begin_session("profile-1", true);
        let outcome = machine.on_engine_disconnected(Some("gagal"), true);
        assert_eq!(outcome, ReconnectOutcome::Failed { attempt: 1 });
        // Setelah batas habis, resume tidak menghidupkan loop baru.
        assert_eq!(machine.trigger_now(true, false), TriggerOutcome::Ignore);
    }

    #[test]
    fn trigger_ignored_when_not_armed_or_setting_disabled() {
        let mut machine = AutoReconnect::new(fast_policy(5));
        assert_eq!(machine.trigger_now(true, true), TriggerOutcome::Ignore);
        machine.reset_for_connect();
        machine.begin_session("profile-1", false);
        assert_eq!(machine.trigger_now(false, true), TriggerOutcome::Ignore);
        assert_eq!(machine.trigger_now(false, false), TriggerOutcome::Ignore);
    }
}
