//! Notifikasi native (Windows toast) untuk kejadian penting VPN.
//!
//! Modul ini murni (tanpa I/O/Tauri) agar keputusan kapan notifikasi dikirim,
//! deduplikasi, pemilihan bahasa, dan isi pesan dapat diuji deterministik.
//! `lib.rs` yang menampilkan toast lewat plugin notifikasi dan menangani klik.

use crate::models::{
    AppSettings, ConnectionPhase, PromptKind, ReconnectPhase, ReconnectStatus, VpnStatus,
};

pub const NOTIFICATION_EXTRA_ACTION: &str = "splitforti_action";

/// Bahasa aktif untuk teks tray/notifikasi backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiLanguage {
    En,
    Id,
}

impl UiLanguage {
    /// `language` pada pengaturan (`en`/`id`); default Indonesia agar konsisten
    /// dengan pesan backend lain saat preferensi belum dipilih.
    pub fn from_settings(settings: &AppSettings) -> Self {
        match settings.language.as_deref() {
            Some("en") => UiLanguage::En,
            _ => UiLanguage::Id,
        }
    }
}

/// Jenis notifikasi untuk logika deduplikasi/pengujian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationKind {
    Connected,
    Disconnected,
    Failed,
    PromptOtp,
    PromptVerify,
    ReconnectWaiting,
    ReconnectFailed,
    UpdateAvailable,
}

/// Aksi yang dijalankan saat notifikasi diklik.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationAction {
    OpenPrompt,
    OpenUpdate,
    OpenDashboard,
}

impl NotificationAction {
    /// Nilai yang disimpan di payload `extra` notifikasi dan event UI.
    pub fn event_kind(self) -> &'static str {
        match self {
            NotificationAction::OpenPrompt => "prompt",
            NotificationAction::OpenUpdate => "update",
            NotificationAction::OpenDashboard => "dashboard",
        }
    }

    pub fn from_event_kind(value: &str) -> Option<Self> {
        match value {
            "prompt" => Some(NotificationAction::OpenPrompt),
            "update" => Some(NotificationAction::OpenUpdate),
            "dashboard" => Some(NotificationAction::OpenDashboard),
            _ => None,
        }
    }
}

/// Isi satu notifikasi native yang siap ditampilkan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppNotification {
    pub kind: NotificationKind,
    pub title: String,
    pub body: String,
    pub action: NotificationAction,
}

/// Pelacak transisi status untuk menghindari notifikasi ganda.
#[derive(Debug, Default)]
pub struct NotificationTracker {
    last_phase: Option<ConnectionPhase>,
    active_profile_name: Option<String>,
    had_connected_session: bool,
    last_prompt_key: Option<String>,
    reconnect_waiting_notified: bool,
    reconnect_failed_notified: bool,
    last_failure_key: Option<String>,
    notified_update_version: Option<String>,
}

impl NotificationTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Kembalikan notifikasi baru untuk status ini. State internal tetap
    /// diperbarui saat notifikasi dimatikan agar mengaktifkannya kembali tidak
    /// memicu notifikasi basi.
    pub fn on_status(
        &mut self,
        status: &VpnStatus,
        settings: &AppSettings,
    ) -> Vec<AppNotification> {
        let lang = UiLanguage::from_settings(settings);
        let enabled = settings.notifications_enabled;

        if let Some(name) = status
            .active_profile_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            self.active_profile_name = Some(name.to_string());
        }
        let profile_name = self
            .active_profile_name
            .clone()
            .unwrap_or_else(|| "VPN".to_string());

        let mut notifications = Vec::new();

        // Prompt OTP/verifikasi: satu notifikasi per prompt unik; isi prompt
        // server sengaja tidak dimasukkan ke toast.
        match &status.prompt {
            Some(prompt) => {
                let key = format!("{:?}\u{1f}{}", prompt.kind, prompt.message);
                if self.last_prompt_key.as_deref() != Some(key.as_str()) {
                    self.last_prompt_key = Some(key);
                    notifications.push(prompt_notification(prompt.kind, &profile_name, lang));
                }
            }
            None => self.last_prompt_key = None,
        }

        // Reconnect: notifikasi saat loop dimulai (waiting pertama) dan saat
        // semua percobaan habis (failed); percobaan berulang tidak diulang.
        let reconnect = status.reconnect.as_ref();
        if let Some(reconnect) = reconnect {
            match reconnect.phase {
                ReconnectPhase::Waiting => {
                    if !self.reconnect_waiting_notified {
                        self.reconnect_waiting_notified = true;
                        self.reconnect_failed_notified = false;
                        notifications.push(reconnect_waiting_notification(reconnect, lang));
                    }
                }
                ReconnectPhase::Trying => {}
                ReconnectPhase::Failed => {
                    if !self.reconnect_failed_notified {
                        self.reconnect_failed_notified = true;
                        notifications.push(reconnect_failed_notification(reconnect, lang));
                    }
                }
            }
        } else {
            self.reconnect_waiting_notified = false;
            self.reconnect_failed_notified = false;
        }

        let previous_phase = self.last_phase;
        match status.phase {
            ConnectionPhase::Connected => {
                if previous_phase != Some(ConnectionPhase::Connected) {
                    self.had_connected_session = true;
                    self.last_failure_key = None;
                    notifications.push(connected_notification(&profile_name, lang));
                }
            }
            ConnectionPhase::Connecting => {
                self.last_failure_key = None;
            }
            ConnectionPhase::Disconnecting => {}
            ConnectionPhase::Disconnected => {
                if reconnect.is_some() {
                    // Transisi putus ditangani notifikasi reconnect di atas.
                    self.had_connected_session = false;
                    if let Some(error) = &status.last_error {
                        self.last_failure_key = Some(error.clone());
                    }
                } else if previous_phase != Some(ConnectionPhase::Disconnected) {
                    if let Some(error) = &status.last_error {
                        if self.last_failure_key.as_deref() != Some(error.as_str()) {
                            self.last_failure_key = Some(error.clone());
                            notifications.push(failed_notification(&profile_name, lang));
                        }
                    } else if self.had_connected_session {
                        self.had_connected_session = false;
                        notifications.push(disconnected_notification(&profile_name, lang));
                    }
                } else if status.last_error.is_none() {
                    self.had_connected_session = false;
                }
            }
        }
        self.last_phase = Some(status.phase);

        if enabled {
            notifications
        } else {
            Vec::new()
        }
    }

    /// Notifikasi pembaruan tersedia; dikirim sekali per versi.
    pub fn on_update_available(
        &mut self,
        version: &str,
        settings: &AppSettings,
    ) -> Option<AppNotification> {
        let version = version.trim();
        if version.is_empty() || !settings.notifications_enabled {
            return None;
        }
        if self.notified_update_version.as_deref() == Some(version) {
            return None;
        }
        self.notified_update_version = Some(version.to_string());
        let lang = UiLanguage::from_settings(settings);
        Some(update_notification(version, lang))
    }
}

fn connected_notification(profile: &str, lang: UiLanguage) -> AppNotification {
    let (title, body) = match lang {
        UiLanguage::En => (
            "VPN connected".to_string(),
            format!("Connected to {profile}."),
        ),
        UiLanguage::Id => (
            "VPN terhubung".to_string(),
            format!("Terhubung ke {profile}."),
        ),
    };
    AppNotification {
        kind: NotificationKind::Connected,
        title,
        body,
        action: NotificationAction::OpenDashboard,
    }
}

fn disconnected_notification(profile: &str, lang: UiLanguage) -> AppNotification {
    let (title, body) = match lang {
        UiLanguage::En => (
            "VPN disconnected".to_string(),
            format!("Disconnected from {profile}."),
        ),
        UiLanguage::Id => (
            "VPN terputus".to_string(),
            format!("Terputus dari {profile}."),
        ),
    };
    AppNotification {
        kind: NotificationKind::Disconnected,
        title,
        body,
        action: NotificationAction::OpenDashboard,
    }
}

fn failed_notification(profile: &str, lang: UiLanguage) -> AppNotification {
    let (title, body) = match lang {
        UiLanguage::En => (
            "VPN connection failed".to_string(),
            format!("Could not connect to {profile}. Open SplitForti for details."),
        ),
        UiLanguage::Id => (
            "Koneksi VPN gagal".to_string(),
            format!("Tidak dapat terhubung ke {profile}. Buka SplitForti untuk detail."),
        ),
    };
    AppNotification {
        kind: NotificationKind::Failed,
        title,
        body,
        action: NotificationAction::OpenDashboard,
    }
}

fn prompt_notification(kind: PromptKind, profile: &str, lang: UiLanguage) -> AppNotification {
    let (kind_tag, title, body) = match (kind, lang) {
        (PromptKind::Otp, UiLanguage::En) => (
            NotificationKind::PromptOtp,
            "Verification required".to_string(),
            format!("Enter the OTP code for {profile} to continue connecting."),
        ),
        (PromptKind::Otp, UiLanguage::Id) => (
            NotificationKind::PromptOtp,
            "Verifikasi diperlukan".to_string(),
            format!("Masukkan kode OTP untuk {profile} agar dapat melanjutkan koneksi."),
        ),
        (PromptKind::Prompt, UiLanguage::En) => (
            NotificationKind::PromptVerify,
            "Verification required".to_string(),
            format!("Enter the verification answer for {profile} to continue connecting."),
        ),
        (PromptKind::Prompt, UiLanguage::Id) => (
            NotificationKind::PromptVerify,
            "Verifikasi diperlukan".to_string(),
            format!("Masukkan jawaban verifikasi untuk {profile} agar dapat melanjutkan koneksi."),
        ),
    };
    AppNotification {
        kind: kind_tag,
        title,
        body,
        action: NotificationAction::OpenPrompt,
    }
}

fn reconnect_waiting_notification(
    reconnect: &ReconnectStatus,
    lang: UiLanguage,
) -> AppNotification {
    let (title, body) = match lang {
        UiLanguage::En => (
            "VPN connection lost".to_string(),
            format!(
                "Reconnecting automatically (attempt {} of {})...",
                reconnect.attempt, reconnect.max_attempts
            ),
        ),
        UiLanguage::Id => (
            "Koneksi VPN terputus".to_string(),
            format!(
                "Mencoba menghubungkan ulang otomatis (percobaan {} dari {})...",
                reconnect.attempt, reconnect.max_attempts
            ),
        ),
    };
    AppNotification {
        kind: NotificationKind::ReconnectWaiting,
        title,
        body,
        action: NotificationAction::OpenDashboard,
    }
}

fn reconnect_failed_notification(
    reconnect: &ReconnectStatus,
    lang: UiLanguage,
) -> AppNotification {
    let (title, body) = match lang {
        UiLanguage::En => (
            "Auto-reconnect failed".to_string(),
            format!(
                "Stopped after {} of {} attempts. Reconnect manually to try again.",
                reconnect.attempt, reconnect.max_attempts
            ),
        ),
        UiLanguage::Id => (
            "Reconnect otomatis gagal".to_string(),
            format!(
                "Berhenti setelah {} dari {} percobaan. Hubungkan ulang secara manual untuk mencoba lagi.",
                reconnect.attempt, reconnect.max_attempts
            ),
        ),
    };
    AppNotification {
        kind: NotificationKind::ReconnectFailed,
        title,
        body,
        action: NotificationAction::OpenDashboard,
    }
}

fn update_notification(version: &str, lang: UiLanguage) -> AppNotification {
    let (title, body) = match lang {
        UiLanguage::En => (
            "SplitForti update available".to_string(),
            format!("Version {version} is available to download."),
        ),
        UiLanguage::Id => (
            "Pembaruan SplitForti tersedia".to_string(),
            format!("Versi {version} tersedia untuk diunduh."),
        ),
    };
    AppNotification {
        kind: NotificationKind::UpdateAvailable,
        title,
        body,
        action: NotificationAction::OpenUpdate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AuthPrompt, ReconnectStatus};

    fn settings(language: &str, enabled: bool) -> AppSettings {
        AppSettings {
            language: Some(language.to_string()),
            notifications_enabled: enabled,
            ..AppSettings::default()
        }
    }

    fn status(phase: ConnectionPhase) -> VpnStatus {
        VpnStatus {
            phase,
            active_profile_name: Some("Kantor".into()),
            ..VpnStatus::default()
        }
    }

    fn reconnect(phase: ReconnectPhase, attempt: u32, max: u32) -> ReconnectStatus {
        ReconnectStatus {
            phase,
            attempt,
            max_attempts: max,
            delay_seconds: Some(3),
            message: Some("password=rahasia".into()),
        }
    }

    #[test]
    fn connected_and_disconnected_notifications_follow_language() {
        let mut tracker = NotificationTracker::new();
        let en = settings("en", true);
        let phases = [
            status(ConnectionPhase::Connecting),
            status(ConnectionPhase::Connected),
            status(ConnectionPhase::Disconnecting),
            VpnStatus {
                phase: ConnectionPhase::Disconnected,
                ..VpnStatus::default()
            },
        ];
        let mut out = Vec::new();
        for item in &phases {
            out.extend(tracker.on_status(item, &en));
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].kind, NotificationKind::Connected);
        assert_eq!(out[0].title, "VPN connected");
        assert_eq!(out[0].body, "Connected to Kantor.");
        assert_eq!(out[1].kind, NotificationKind::Disconnected);
        assert_eq!(out[1].title, "VPN disconnected");
        assert_eq!(out[1].body, "Disconnected from Kantor.");

        let mut id_tracker = NotificationTracker::new();
        let id = settings("id", true);
        let mut id_out = Vec::new();
        for item in &phases {
            id_out.extend(id_tracker.on_status(item, &id));
        }
        assert_eq!(id_out[0].title, "VPN terhubung");
        assert_eq!(id_out[0].body, "Terhubung ke Kantor.");
        assert_eq!(id_out[1].title, "VPN terputus");
        assert_eq!(id_out[1].body, "Terputus dari Kantor.");
    }

    #[test]
    fn disabled_notifications_emit_nothing_and_do_not_emit_stale_events_later() {
        let mut tracker = NotificationTracker::new();
        let disabled = settings("en", false);
        let enabled = settings("en", true);
        let mut out = Vec::new();
        for phase in [
            ConnectionPhase::Connecting,
            ConnectionPhase::Connected,
            ConnectionPhase::Disconnected,
        ] {
            out.extend(tracker.on_status(&status(phase), &disabled));
        }
        assert!(out.is_empty());
        // Mengaktifkan kembali saat sudah terputus tidak memicu notifikasi basi.
        assert!(tracker
            .on_status(&status(ConnectionPhase::Disconnected), &enabled)
            .is_empty());
        assert!(tracker
            .on_update_available("0.3.0", &disabled)
            .is_none());
        assert!(tracker.on_update_available("0.3.0", &enabled).is_some());
    }

    #[test]
    fn prompt_notification_deduplicates_and_never_leaks_prompt_text() {
        let mut tracker = NotificationTracker::new();
        let en = settings("en", true);
        let mut item = status(ConnectionPhase::Connecting);
        item.prompt = Some(AuthPrompt {
            kind: PromptKind::Otp,
            message: "OTP 123456 required".into(),
        });
        let out = tracker.on_status(&item, &en);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, NotificationKind::PromptOtp);
        assert_eq!(out[0].action, NotificationAction::OpenPrompt);
        assert!(!out[0].body.contains("123456"));
        assert!(!out[0].body.contains("OTP 123456"));
        assert!(tracker.on_status(&item, &en).is_empty());

        item.prompt = None;
        assert!(tracker.on_status(&item, &en).is_empty());
        item.prompt = Some(AuthPrompt {
            kind: PromptKind::Prompt,
            message: "Challenge: jawaban rahasia".into(),
        });
        let out = tracker.on_status(&item, &en);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, NotificationKind::PromptVerify);
        assert!(!out[0].body.contains("rahasia"));
    }

    #[test]
    fn reconnect_notifies_once_at_start_and_once_on_failure() {
        let mut tracker = NotificationTracker::new();
        let en = settings("en", true);
        let mut dropped = status(ConnectionPhase::Disconnected);
        dropped.active_profile_name = None;
        dropped.last_error = Some("password=supersecret".into());
        dropped.reconnect = Some(reconnect(ReconnectPhase::Waiting, 1, 5));
        let out = tracker.on_status(&dropped, &en);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, NotificationKind::ReconnectWaiting);
        assert_eq!(out[0].title, "VPN connection lost");
        assert_eq!(out[0].action, NotificationAction::OpenDashboard);
        assert!(!out[0].body.contains("supersecret"));

        for attempt in 2..=4 {
            dropped.reconnect = Some(reconnect(ReconnectPhase::Waiting, attempt, 5));
            assert!(tracker.on_status(&dropped, &en).is_empty());
        }
        dropped.reconnect = Some(reconnect(ReconnectPhase::Trying, 5, 5));
        assert!(tracker.on_status(&dropped, &en).is_empty());

        dropped.reconnect = Some(ReconnectStatus {
            delay_seconds: None,
            ..reconnect(ReconnectPhase::Failed, 5, 5)
        });
        let out = tracker.on_status(&dropped, &en);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, NotificationKind::ReconnectFailed);
        assert_eq!(out[0].title, "Auto-reconnect failed");
        assert!(!out[0].body.contains("supersecret"));
        assert!(tracker.on_status(&dropped, &en).is_empty());

        // Menutup overlay reconnect (mis. Cancel Reconnect) tidak memicu
        // notifikasi kegagalan ganda.
        dropped.reconnect = None;
        assert!(tracker.on_status(&dropped, &en).is_empty());
    }

    #[test]
    fn connection_failure_notifies_once_without_error_details() {
        let mut tracker = NotificationTracker::new();
        let en = settings("en", true);
        assert!(tracker
            .on_status(&status(ConnectionPhase::Connecting), &en)
            .is_empty());
        let mut failed = status(ConnectionPhase::Disconnected);
        failed.active_profile_name = None;
        failed.last_error = Some("openconnect: password salah 987654".into());
        let out = tracker.on_status(&failed, &en);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, NotificationKind::Failed);
        assert_eq!(out[0].title, "VPN connection failed");
        assert!(!out[0].body.contains("987654"));
        assert!(!out[0].body.contains("password"));
        assert!(tracker.on_status(&failed, &en).is_empty());
    }

    #[test]
    fn update_available_notification_is_sent_once_per_version() {
        let mut tracker = NotificationTracker::new();
        let id = settings("id", true);
        let first = tracker.on_update_available("0.3.0", &id).unwrap();
        assert_eq!(first.kind, NotificationKind::UpdateAvailable);
        assert_eq!(first.title, "Pembaruan SplitForti tersedia");
        assert_eq!(first.body, "Versi 0.3.0 tersedia untuk diunduh.");
        assert_eq!(first.action, NotificationAction::OpenUpdate);
        assert!(tracker.on_update_available("0.3.0", &id).is_none());
        assert!(tracker.on_update_available("0.4.0", &id).is_some());
    }

    #[test]
    fn language_defaults_to_indonesian_when_unset() {
        let settings = AppSettings::default();
        assert_eq!(UiLanguage::from_settings(&settings), UiLanguage::Id);
        assert_eq!(
            UiLanguage::from_settings(&AppSettings {
                language: Some("en".into()),
                ..AppSettings::default()
            }),
            UiLanguage::En
        );
        assert_eq!(
            UiLanguage::from_settings(&AppSettings {
                language: Some("id".into()),
                ..AppSettings::default()
            }),
            UiLanguage::Id
        );
    }
}
