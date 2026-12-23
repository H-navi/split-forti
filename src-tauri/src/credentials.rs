//! Penyimpanan password profil di Windows Credential Manager (via `keyring`)
//! dengan abstraksi untuk pengujian.

use std::collections::HashMap;
use std::sync::Mutex;

pub const KEYRING_SERVICE: &str = "com.splitforti.app";

/// Abstraksi penyimpanan kredensial per profil. Password dan secret TOTP
/// memakai kunci berbeda di Credential Manager.
pub trait CredentialStore: Send + Sync {
    fn set_password(&self, profile_id: &str, password: &str) -> Result<(), String>;
    /// `Ok(None)` bila entri tidak ada.
    fn get_password(&self, profile_id: &str) -> Result<Option<String>, String>;
    /// Hapus password; tidak gagal bila entri memang belum ada.
    fn delete_password(&self, profile_id: &str) -> Result<(), String>;

    fn set_totp_secret(&self, profile_id: &str, secret: &str) -> Result<(), String>;
    /// `Ok(None)` bila entri TOTP tidak ada.
    fn get_totp_secret(&self, profile_id: &str) -> Result<Option<String>, String>;
    /// Hapus secret TOTP; tidak gagal bila entri memang belum ada.
    fn delete_totp_secret(&self, profile_id: &str) -> Result<(), String>;
}

/// Akun Credential Manager terpisah untuk secret TOTP profil.
pub fn totp_credential_account(profile_id: &str) -> String {
    format!("{}#totp", profile_id.trim())
}

/// Implementasi nyata memakai Windows Credential Manager.
#[derive(Debug, Clone)]
pub struct KeyringCredentialStore {
    service: String,
}

impl KeyringCredentialStore {
    pub fn new() -> Self {
        Self {
            service: KEYRING_SERVICE.to_string(),
        }
    }

    fn entry(&self, profile_id: &str) -> Result<keyring::Entry, String> {
        let id = profile_id.trim();
        if id.is_empty() {
            return Err("ID profil kosong; tidak dapat mengakses Credential Manager".into());
        }
        keyring::Entry::new(&self.service, id)
            .map_err(|e| format!("Gagal membuka Credential Manager: {e}"))
    }

    fn totp_entry(&self, profile_id: &str) -> Result<keyring::Entry, String> {
        let id = profile_id.trim();
        if id.is_empty() {
            return Err("ID profil kosong; tidak dapat mengakses Credential Manager".into());
        }
        let account = totp_credential_account(id);
        keyring::Entry::new(&self.service, &account)
            .map_err(|e| format!("Gagal membuka Credential Manager untuk TOTP: {e}"))
    }
}

impl Default for KeyringCredentialStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialStore for KeyringCredentialStore {
    fn set_password(&self, profile_id: &str, password: &str) -> Result<(), String> {
        let entry = self.entry(profile_id)?;
        entry
            .set_password(password)
            .map_err(|e| format!("Gagal menyimpan password ke Credential Manager: {e}"))
    }

    fn get_password(&self, profile_id: &str) -> Result<Option<String>, String> {
        let entry = self.entry(profile_id)?;
        match entry.get_password() {
            Ok(password) => Ok(Some(password)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("Gagal membaca password dari Credential Manager: {e}")),
        }
    }

    fn delete_password(&self, profile_id: &str) -> Result<(), String> {
        let entry = self.entry(profile_id)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(format!("Gagal menghapus password dari Credential Manager: {e}")),
        }
    }

    fn set_totp_secret(&self, profile_id: &str, secret: &str) -> Result<(), String> {
        let entry = self.totp_entry(profile_id)?;
        entry
            .set_password(secret)
            .map_err(|e| format!("Gagal menyimpan secret TOTP ke Credential Manager: {e}"))
    }

    fn get_totp_secret(&self, profile_id: &str) -> Result<Option<String>, String> {
        let entry = self.totp_entry(profile_id)?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!(
                "Gagal membaca secret TOTP dari Credential Manager: {e}"
            )),
        }
    }

    fn delete_totp_secret(&self, profile_id: &str) -> Result<(), String> {
        let entry = self.totp_entry(profile_id)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(format!(
                "Gagal menghapus secret TOTP dari Credential Manager: {e}"
            )),
        }
    }
}

/// Penyimpanan di memori untuk pengujian dan fallback.
#[derive(Debug, Default)]
pub struct MemoryCredentialStore {
    inner: Mutex<HashMap<String, String>>,
}

impl MemoryCredentialStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn set_password(&self, profile_id: &str, password: &str) -> Result<(), String> {
        let mut map = self
            .inner
            .lock()
            .map_err(|_| "Penyimpanan kredensial memori terkunci".to_string())?;
        map.insert(profile_id.to_string(), password.to_string());
        Ok(())
    }

    fn get_password(&self, profile_id: &str) -> Result<Option<String>, String> {
        let map = self
            .inner
            .lock()
            .map_err(|_| "Penyimpanan kredensial memori terkunci".to_string())?;
        Ok(map.get(profile_id).cloned())
    }

    fn delete_password(&self, profile_id: &str) -> Result<(), String> {
        let mut map = self
            .inner
            .lock()
            .map_err(|_| "Penyimpanan kredensial memori terkunci".to_string())?;
        map.remove(profile_id);
        Ok(())
    }

    fn set_totp_secret(&self, profile_id: &str, secret: &str) -> Result<(), String> {
        let mut map = self
            .inner
            .lock()
            .map_err(|_| "Penyimpanan kredensial memori terkunci".to_string())?;
        map.insert(totp_credential_account(profile_id), secret.to_string());
        Ok(())
    }

    fn get_totp_secret(&self, profile_id: &str) -> Result<Option<String>, String> {
        let map = self
            .inner
            .lock()
            .map_err(|_| "Penyimpanan kredensial memori terkunci".to_string())?;
        Ok(map.get(&totp_credential_account(profile_id)).cloned())
    }

    fn delete_totp_secret(&self, profile_id: &str) -> Result<(), String> {
        let mut map = self
            .inner
            .lock()
            .map_err(|_| "Penyimpanan kredensial memori terkunci".to_string())?;
        map.remove(&totp_credential_account(profile_id));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_round_trip() {
        let store = MemoryCredentialStore::new();
        assert_eq!(store.get_password("p1").unwrap(), None);
        store.set_password("p1", "rahasia").unwrap();
        assert_eq!(store.get_password("p1").unwrap().as_deref(), Some("rahasia"));
        store.set_password("p1", "baru").unwrap();
        assert_eq!(store.get_password("p1").unwrap().as_deref(), Some("baru"));
        store.set_password("p2", "dua").unwrap();
        store.delete_password("p1").unwrap();
        assert_eq!(store.get_password("p1").unwrap(), None);
        assert_eq!(store.get_password("p2").unwrap().as_deref(), Some("dua"));
        // Menghapus entri yang tidak ada bukan error.
        store.delete_password("tidak-ada").unwrap();
    }

    #[test]
    fn empty_profile_id_is_rejected_by_keyring_entry() {
        let store = KeyringCredentialStore::new();
        assert!(store.entry("  ").is_err());
        assert!(store.totp_entry("  ").is_err());
        assert_eq!(store.service, KEYRING_SERVICE);
        assert_eq!(totp_credential_account("p1"), "p1#totp");
    }

    #[test]
    fn memory_store_keeps_totp_secret_separate_from_password() {
        let store = MemoryCredentialStore::new();
        assert_eq!(store.get_totp_secret("p1").unwrap(), None);
        store.set_password("p1", "pw").unwrap();
        store.set_totp_secret("p1", "MFRGGZDFMZTWQ2LK").unwrap();
        assert_eq!(store.get_password("p1").unwrap().as_deref(), Some("pw"));
        assert_eq!(
            store.get_totp_secret("p1").unwrap().as_deref(),
            Some("MFRGGZDFMZTWQ2LK")
        );
        // Mengganti password tidak menyentuh secret TOTP dan sebaliknya.
        store.set_password("p1", "pw-baru").unwrap();
        assert_eq!(
            store.get_totp_secret("p1").unwrap().as_deref(),
            Some("MFRGGZDFMZTWQ2LK")
        );
        store.set_totp_secret("p1", "JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(store.get_password("p1").unwrap().as_deref(), Some("pw-baru"));
        store.delete_password("p1").unwrap();
        assert_eq!(store.get_password("p1").unwrap(), None);
        assert_eq!(
            store.get_totp_secret("p1").unwrap().as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
        store.delete_totp_secret("p1").unwrap();
        assert_eq!(store.get_totp_secret("p1").unwrap(), None);
        store.delete_totp_secret("p1").unwrap();
    }
}
