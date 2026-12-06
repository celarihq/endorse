//! Certum sessions kept between runs (`session = "cache"`), in the
//! operating system's keystore and nowhere else:
//!
//! - Windows: Credential Manager, with "session" persistence, so Windows
//!   deletes it at logoff and it never roams with the profile.
//! - macOS: the login keychain.
//! - Linux: the kernel's session keyring. The token stays in kernel memory,
//!   never on disk, and the kernel deletes it when the token expires.
//!
//! Elsewhere there's no cache, and every run logs in.
//!
//! An entry holds the token, its expiry and the card number. Expired
//! entries are deleted when seen; `endorse logout` deletes one at once.

use endorse_core::DigestAlgorithm;
use endorse_core::backend::{CryptoBackend, RustCrypto};
use endorse_core::certum::SavedSession;
use zeroize::Zeroizing;

/// The entry's name for one account at one service with one client.
pub fn entry_name(endpoint: &str, email: &str, client_id: &str) -> String {
    let id = format!("{endpoint}\n{email}\n{client_id}");
    let digest = RustCrypto::digest(DigestAlgorithm::Sha256, id.as_bytes());
    let short: String = digest.as_bytes()[..12]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("certum-{short}")
}

/// Where sessions are kept here, or `None` without a keystore.
pub fn store_name() -> Option<&'static str> {
    os::NAME
}

/// The saved session, if there is one that hasn't expired. An expired or
/// unreadable one is deleted.
pub fn load(name: &str) -> Result<Option<SavedSession>, String> {
    let Some(text) = os::read(name)? else {
        return Ok(None);
    };
    match decode(&text) {
        Some(session) if session.expires_at > now() => Ok(Some(session)),
        _ => {
            os::delete(name)?;
            Ok(None)
        }
    }
}

/// Saves `session` until it expires.
pub fn save(name: &str, session: &SavedSession) -> Result<(), String> {
    let left = session.expires_at.saturating_sub(now());
    if left == 0 {
        return Ok(());
    }
    os::write(name, &encode(session), left)
}

/// Deletes the saved session; `true` if there was one.
pub fn delete(name: &str) -> Result<bool, String> {
    os::delete(name)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn encode(session: &SavedSession) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "endorse-session-1\t{}\t{}\t{}",
        session.expires_at,
        session.card,
        session.token.as_str()
    ))
}

fn decode(text: &str) -> Option<SavedSession> {
    let mut parts = text.splitn(4, '\t');
    if parts.next()? != "endorse-session-1" {
        return None;
    }
    let expires_at = parts.next()?.parse().ok()?;
    let card = parts.next()?.to_string();
    let token = parts.next()?;
    if token.is_empty() || card.is_empty() {
        return None;
    }
    Some(SavedSession {
        token: Zeroizing::new(token.to_string()),
        expires_at,
        card,
    })
}

/// Windows Credential Manager and the macOS keychain, through keyring-core.
#[cfg(any(windows, target_os = "macos"))]
mod os {
    use std::collections::HashMap;
    use std::sync::Arc;

    use keyring_core::{CredentialStore, Entry, Error};
    use zeroize::Zeroizing;

    const SERVICE: &str = "endorse";

    #[cfg(windows)]
    pub const NAME: Option<&str> = Some("Windows Credential Manager");
    #[cfg(target_os = "macos")]
    pub const NAME: Option<&str> = Some("the macOS keychain");

    fn entry(name: &str) -> Result<Entry, String> {
        #[cfg(windows)]
        let (store, modifiers): (Arc<CredentialStore>, _) = (
            windows_native_keyring_store::Store::new().map_err(|e| e.to_string())?,
            // Deleted at logoff, never roamed.
            HashMap::from([("persistence", "Session")]),
        );
        #[cfg(target_os = "macos")]
        let (store, modifiers): (Arc<CredentialStore>, HashMap<&str, &str>) = (
            apple_native_keyring_store::keychain::Store::new().map_err(|e| e.to_string())?,
            HashMap::new(),
        );
        Entry::new_in_store_with_modifiers(&store, SERVICE, name, &modifiers)
            .map_err(|e| e.to_string())
    }

    pub fn read(name: &str) -> Result<Option<Zeroizing<String>>, String> {
        match entry(name)?.get_password() {
            Ok(text) => Ok(Some(Zeroizing::new(text))),
            Err(Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    /// The keystore keeps it until deleted; `load` deletes it once
    /// expired, and Windows at logoff.
    pub fn write(name: &str, text: &str, _seconds: u64) -> Result<(), String> {
        entry(name)?.set_password(text).map_err(|e| e.to_string())
    }

    pub fn delete(name: &str) -> Result<bool, String> {
        match entry(name)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(Error::NoEntry) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// The kernel's session keyring, with the kernel deleting the key when the
/// token expires.
#[cfg(target_os = "linux")]
mod os {
    use linux_keyutils::{KeyError, KeyRing, KeyRingIdentifier};
    use zeroize::Zeroizing;

    pub const NAME: Option<&str> = Some("the kernel session keyring");

    fn ring() -> Result<KeyRing, String> {
        KeyRing::from_special_id(KeyRingIdentifier::Session, false)
            .map_err(|e| format!("the session keyring: {e:?}"))
    }

    fn description(name: &str) -> String {
        format!("endorse:{name}")
    }

    pub fn read(name: &str) -> Result<Option<Zeroizing<String>>, String> {
        match ring()?.search(&description(name)) {
            Ok(key) => {
                let bytes = Zeroizing::new(key.read_to_vec().map_err(|e| format!("{e:?}"))?);
                Ok(std::str::from_utf8(&bytes)
                    .ok()
                    .map(|s| Zeroizing::new(s.to_string())))
            }
            Err(KeyError::KeyDoesNotExist | KeyError::KeyExpired | KeyError::KeyRevoked) => {
                Ok(None)
            }
            Err(e) => Err(format!("{e:?}")),
        }
    }

    pub fn write(name: &str, text: &str, seconds: u64) -> Result<(), String> {
        let key = ring()?
            .add_key(&description(name), text.as_bytes())
            .map_err(|e| format!("{e:?}"))?;
        key.set_timeout(usize::try_from(seconds).unwrap_or(usize::MAX))
            .map_err(|e| format!("{e:?}"))
    }

    pub fn delete(name: &str) -> Result<bool, String> {
        match ring()?.search(&description(name)) {
            Ok(key) => key
                .invalidate()
                .map(|()| true)
                .map_err(|e| format!("{e:?}")),
            Err(KeyError::KeyDoesNotExist | KeyError::KeyExpired | KeyError::KeyRevoked) => {
                Ok(false)
            }
            Err(e) => Err(format!("{e:?}")),
        }
    }
}

/// No keystore: nothing is kept.
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod os {
    use zeroize::Zeroizing;

    pub const NAME: Option<&str> = None;

    pub fn read(_: &str) -> Result<Option<Zeroizing<String>>, String> {
        Ok(None)
    }

    pub fn write(_: &str, _: &str, _: u64) -> Result<(), String> {
        Err("there's no keystore on this system".into())
    }

    pub fn delete(_: &str) -> Result<bool, String> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_round_trip_and_reject_damage() {
        let session = SavedSession {
            token: Zeroizing::new("AT-1\twith tab".into()),
            expires_at: 1_900_000_000,
            card: "1001".into(),
        };
        let back = decode(&encode(&session)).unwrap();
        assert_eq!(back.token.as_str(), "AT-1\twith tab");
        assert_eq!(back.expires_at, 1_900_000_000);
        assert_eq!(back.card, "1001");
        for bad in [
            "",
            "v0\t1\t1001\tAT",
            "endorse-session-1\tx\t1001\tAT",
            "endorse-session-1\t1\t\tAT",
        ] {
            assert!(decode(bad).is_none(), "{bad:?}");
        }
    }

    /// A name no real entry uses, so tests never touch a real session.
    fn test_name(tag: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        format!("test-{tag}-{}-{nanos}", std::process::id())
    }

    #[test]
    fn the_keystore_keeps_loads_and_forgets() {
        let Some(store) = store_name() else { return };
        let name = test_name("round-trip");
        let session = SavedSession {
            token: Zeroizing::new("AT-test".into()),
            expires_at: now() + 120,
            card: "1001".into(),
        };
        save(&name, &session).unwrap_or_else(|e| panic!("saving in {store}: {e}"));
        let back = load(&name).unwrap().expect("saved");
        assert_eq!(back.token.as_str(), "AT-test");
        assert_eq!(back.card, "1001");
        assert!(delete(&name).unwrap(), "there was one to delete");
        assert!(load(&name).unwrap().is_none(), "gone");
        assert!(!delete(&name).unwrap(), "nothing left to delete");
    }

    #[test]
    fn an_expired_entry_is_deleted_when_read() {
        if store_name().is_none() {
            return;
        }
        let name = test_name("expired");
        let stale = SavedSession {
            token: Zeroizing::new("AT-old".into()),
            expires_at: now() - 10,
            card: "1001".into(),
        };
        // Written directly: `save` won't keep what has already expired.
        os::write(&name, &encode(&stale), 60).unwrap();
        assert!(load(&name).unwrap().is_none(), "expired, so not used");
        assert!(!delete(&name).unwrap(), "and already deleted");
    }

    #[test]
    fn names_differ_by_account_and_hide_it() {
        let a = entry_name("https://x", "a@example.com", "id");
        assert_ne!(a, entry_name("https://x", "b@example.com", "id"));
        assert_ne!(a, entry_name("https://x", "a@example.com", "other"));
        assert!(a.starts_with("certum-") && a.len() == "certum-".len() + 24);
        assert!(!a.contains("example"));
    }
}
