//! Keys on PKCS#11 tokens: smart cards, YubiKey, Nitrokey, SafeNet,
//! Certum cards, HSMs. The vendor's module is loaded at runtime, so
//! endorse needs no build-time link to it.
//!
//! The file is hashed here; the token only signs the hash, wrapped in a
//! PKCS#1 DigestInfo (`CKM_RSA_PKCS`), which every RSA token supports.
//!
//! Choosing the token, the key and the certificate is plain logic over
//! what the token lists, kept apart from the `cryptoki` calls so it can be
//! tested without a token.

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as CkError, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{
    Attribute, AttributeType, CertificateType, KeyType, ObjectClass, ObjectHandle,
};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use der::{Decode, Encode};
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use x509_cert::Certificate;
use zeroize::Zeroizing;

use crate::asn1::{OCTET_STRING, algorithm, sequence, tlv};
use crate::backend::{CryptoBackend, RustCrypto};
use crate::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, Scheme};

/// Which token to use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum TokenSelector {
    /// The only token present.
    #[default]
    Only,
    /// The token with this label (trailing spaces ignored).
    Label(String),
    /// The token with this serial number.
    Serial(String),
    /// The token in this slot.
    Slot(u64),
}

/// Which key on the token. Empty means the only signing key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeySelector {
    /// The key's label, or its certificate's label (YubiKey labels them
    /// differently: "Private key for Digital Signature" and "X.509
    /// Certificate for Digital Signature").
    pub label: Option<String>,
    /// The key's CKA_ID.
    pub id: Option<Vec<u8>>,
}

/// Everything needed to open a key on a token.
#[derive(Debug, Clone)]
pub struct Pkcs11Options {
    pub module: PathBuf,
    pub token: TokenSelector,
    pub key: KeySelector,
    /// The user PIN. Not needed for tokens with their own PIN pad.
    pub pin: Option<Zeroizing<String>>,
    /// Certificates to add to what the token holds: intermediates, or the
    /// signing certificate when the token has none.
    pub extra_certificates: Vec<Certificate>,
}

/// A token as listed, for choosing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TokenEntry {
    pub slot: u64,
    pub label: String,
    pub serial: String,
}

/// A signing key as listed, for choosing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyEntry {
    pub label: String,
    pub id: Vec<u8>,
    /// RSA, P-256 or P-384; `None` for key types we can't use.
    pub algorithm: Option<KeyAlgorithm>,
    /// The public key as the token shows it, for matching certificates:
    /// the RSA modulus without leading zeros, or the EC point.
    pub public: Option<Vec<u8>>,
}

/// A certificate on the token.
#[derive(Debug, Clone)]
pub(crate) struct CertEntry {
    pub label: String,
    pub id: Vec<u8>,
    pub cert: Certificate,
}

fn key_err(msg: impl Into<String>) -> Error {
    Error::Key(msg.into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Picks a token. Errors list what's there.
pub(crate) fn choose_token(tokens: &[TokenEntry], sel: &TokenSelector) -> Result<usize, Error> {
    let list = || {
        tokens
            .iter()
            .map(|t| format!("\"{}\" (serial {}, slot {})", t.label, t.serial, t.slot))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let found: Vec<usize> = (0..tokens.len())
        .filter(|&i| match sel {
            TokenSelector::Only => true,
            TokenSelector::Label(l) => tokens[i].label.trim_end() == l.trim_end(),
            TokenSelector::Serial(s) => tokens[i].serial.trim() == s.trim(),
            TokenSelector::Slot(s) => tokens[i].slot == *s,
        })
        .collect();
    match (found.as_slice(), sel) {
        ([], _) if tokens.is_empty() => Err(key_err("no token found: is it plugged in?")),
        ([], _) => Err(key_err(format!(
            "no token matches {sel:?}; present: {}",
            list()
        ))),
        ([one], _) => Ok(*one),
        (_, TokenSelector::Only) => Err(key_err(format!(
            "several tokens present; choose one with `token` or `slot`: {}",
            list()
        ))),
        _ => Err(key_err(format!("several tokens match {sel:?}: {}", list()))),
    }
}

/// Picks a signing key. A label may name the key or its certificate.
pub(crate) fn choose_key(
    keys: &[KeyEntry],
    certs: &[CertEntry],
    sel: &KeySelector,
) -> Result<usize, Error> {
    let cert_label = |k: &KeyEntry| {
        certs
            .iter()
            .find(|c| !k.id.is_empty() && c.id == k.id)
            .map(|c| c.label.as_str())
    };
    let found: Vec<usize> = (0..keys.len())
        .filter(|&i| {
            let k = &keys[i];
            sel.id.as_ref().is_none_or(|id| *id == k.id)
                && sel
                    .label
                    .as_ref()
                    .is_none_or(|l| *l == k.label || cert_label(k) == Some(l.as_str()))
        })
        .collect();
    let list = || {
        keys.iter()
            .map(|k| format!("\"{}\" (id {})", k.label, hex(&k.id)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match found.as_slice() {
        [] if keys.is_empty() => Err(key_err("the token has no signing keys (is the PIN right?)")),
        [] => Err(key_err(format!("no key matches; on the token: {}", list()))),
        [one] if keys[*one].algorithm.is_none() => Err(key_err(format!(
            "key \"{}\" isn't RSA, P-256 or P-384",
            keys[*one].label
        ))),
        [one] => Ok(*one),
        _ => Err(key_err(format!(
            "several keys match; choose one with `key` (label or id): {}",
            list()
        ))),
    }
}

/// A certificate's public key in the form tokens show it: the RSA modulus
/// without leading zeros, or the uncompressed EC point.
fn public_material(cert: &Certificate) -> Option<Vec<u8>> {
    let info = cert.tbs_certificate().subject_public_key_info();
    let spki = info.to_der().ok()?;
    match KeyAlgorithm::of_spki(&spki)? {
        KeyAlgorithm::Rsa => {
            let key = rsa::PublicKey::from_public_key_der(&spki).ok()?;
            Some(strip_zeros(&key.n().to_be_bytes()))
        }
        KeyAlgorithm::EcP256 | KeyAlgorithm::EcP384 => {
            info.subject_public_key.as_bytes().map(<[u8]>::to_vec)
        }
        KeyAlgorithm::Ed25519 => None,
    }
}

/// CKA_EC_POINT is meant to be a DER OCTET STRING holding the point, but
/// some tokens give the bare point. Either way, return the bare point.
fn bare_ec_point(value: &[u8]) -> Vec<u8> {
    match crate::asn1::read_single(value) {
        Ok(t) if t.tag == OCTET_STRING && t.content.first() == Some(&0x04) => t.content.to_vec(),
        _ => value.to_vec(),
    }
}

fn strip_zeros(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.iter().take_while(|b| **b == 0).count();
    bytes[start..].to_vec()
}

/// Finds the key's certificate: the token's certificate with the same
/// CKA_ID, or any certificate (token or extra) with the same public key.
pub(crate) fn find_certificate(
    key: &KeyEntry,
    token_certs: &[CertEntry],
    extra: &[Certificate],
) -> Result<Certificate, Error> {
    if !key.id.is_empty()
        && let Some(c) = token_certs.iter().find(|c| c.id == key.id)
    {
        return Ok(c.cert.clone());
    }
    if let Some(public) = &key.public {
        let all = token_certs.iter().map(|c| &c.cert).chain(extra);
        if let Some(c) = all
            .into_iter()
            .find(|c| public_material(c).as_ref() == Some(public))
        {
            return Ok(c.clone());
        }
    }
    Err(key_err(format!(
        "no certificate for key \"{}\" on the token; give it with `cert`",
        key.label
    )))
}

/// The signing chain: the key's certificate first, then issuers found
/// among the token's certificates and the extra ones.
pub(crate) fn build_chain(
    leaf: Certificate,
    token_certs: &[CertEntry],
    extra: &[Certificate],
) -> Vec<Certificate> {
    let mut all = vec![leaf];
    for c in token_certs.iter().map(|c| &c.cert).chain(extra) {
        if !all.contains(c) {
            all.push(c.clone());
        }
    }
    crate::chain::order_chain(all, 0)
}

/// DigestInfo for PKCS#1 v1.5, which `CKM_RSA_PKCS` signs as given.
fn digest_info(algorithm_: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(sequence(&[
        &algorithm(algorithm_.oid())?,
        &tlv(OCTET_STRING, digest),
    ]))
}

fn ck(context: &str) -> impl Fn(CkError) -> Error + '_ {
    move |e| match e {
        CkError::Pkcs11(RvError::PinIncorrect, _) => key_err("wrong PIN"),
        CkError::Pkcs11(RvError::PinLocked, _) => key_err("the token's PIN is locked"),
        CkError::Pkcs11(RvError::PinExpired, _) => key_err("the token's PIN has expired"),
        other => Error::Provider(format!("{context}: {other}")),
    }
}

fn label_of(attrs: &[Attribute]) -> String {
    attrs
        .iter()
        .find_map(|a| match a {
            Attribute::Label(l) => Some(String::from_utf8_lossy(l).trim_end().to_string()),
            _ => None,
        })
        .unwrap_or_default()
}

fn id_of(attrs: &[Attribute]) -> Vec<u8> {
    attrs
        .iter()
        .find_map(|a| match a {
            Attribute::Id(id) => Some(id.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

/// A signing key on a PKCS#11 token, with its certificate chain.
pub struct Pkcs11Key {
    // Finalized when the key is dropped, after its session is closed.
    module: Pkcs11,
    // `None` only while being dropped.
    session: Mutex<Option<Session>>,
    key: ObjectHandle,
    algorithm: KeyAlgorithm,
    /// The signing certificate's DER SubjectPublicKeyInfo.
    public: Vec<u8>,
    chain: Vec<Certificate>,
    /// The key wants the PIN for every signature. Set from the token's
    /// CKA_ALWAYS_AUTHENTICATE, or once a signature is refused for want of
    /// it: a YubiKey 4's module doesn't report a PIN policy set at import.
    always_authenticate: AtomicBool,
    pin: Option<AuthPin>,
}

impl std::fmt::Debug for Pkcs11Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Key")
            .field("certificates", &self.chain.len())
            .field(
                "always_authenticate",
                &self.always_authenticate.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Pkcs11Key {
    /// Loads the module, logs in to the token and finds the key and its
    /// certificate.
    pub fn open(options: &Pkcs11Options) -> Result<Self, Error> {
        let module = Pkcs11::new(&options.module).map_err(|e| {
            let hint = if !options.module.is_file() {
                " (there's no such file)"
            } else if cfg!(windows) {
                " (a DLL it needs may be missing, or it may be 32-bit)"
            } else {
                ""
            };
            key_err(format!("loading the PKCS#11 module: {e}{hint}"))
        })?;
        match module.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            Ok(()) | Err(CkError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
            Err(e) => return Err(ck("initializing the PKCS#11 module")(e)),
        }
        // On failure the session (if any) is already closed by the time we
        // get here; finalize so the module doesn't stay initialized.
        Self::open_initialized(module.clone(), options).inspect_err(|_| {
            let _ = module.finalize();
        })
    }

    fn open_initialized(module: Pkcs11, options: &Pkcs11Options) -> Result<Self, Error> {
        let slots = module
            .get_slots_with_token()
            .map_err(ck("listing tokens"))?;
        let mut tokens = Vec::with_capacity(slots.len());
        for slot in &slots {
            let info = module
                .get_token_info(*slot)
                .map_err(ck("reading a token"))?;
            tokens.push(TokenEntry {
                slot: slot.id(),
                label: info.label().trim_end().to_string(),
                serial: info.serial_number().trim().to_string(),
            });
        }
        let slot = slots[choose_token(&tokens, &options.token)?];
        let info = module
            .get_token_info(slot)
            .map_err(ck("reading the token"))?;

        let session = module
            .open_ro_session(slot)
            .map_err(ck("opening a session"))?;
        let pin = options
            .pin
            .as_ref()
            .map(|p| AuthPin::from(p.as_str().to_string()));
        let login = match &pin {
            Some(p) => session.login(UserType::User, Some(p)),
            // A PIN pad or biometric reader asks on the device itself.
            None if info.protected_authentication_path() => session.login(UserType::User, None),
            None if info.login_required() => {
                return Err(key_err(format!(
                    "token \"{}\" needs a PIN",
                    info.label().trim_end()
                )));
            }
            None => Ok(()),
        };
        match login {
            Ok(()) | Err(CkError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
            Err(e) => return Err(ck("logging in")(e)),
        }

        let key_handles = session
            .find_objects(&[
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::Sign(true),
            ])
            .map_err(ck("listing keys"))?;
        let mut keys = Vec::with_capacity(key_handles.len());
        let mut always = Vec::with_capacity(key_handles.len());
        for handle in &key_handles {
            let attrs = session
                .get_attributes(
                    *handle,
                    &[
                        AttributeType::Label,
                        AttributeType::Id,
                        AttributeType::KeyType,
                        AttributeType::AlwaysAuthenticate,
                        AttributeType::Modulus,
                        AttributeType::EcParams,
                    ],
                )
                .map_err(ck("reading a key"))?;
            let mut entry = KeyEntry {
                label: label_of(&attrs),
                id: id_of(&attrs),
                algorithm: None,
                public: None,
            };
            let mut always_auth = false;
            let mut key_type = None;
            let mut curve = None;
            for a in &attrs {
                match a {
                    Attribute::KeyType(t) => key_type = Some(*t),
                    Attribute::AlwaysAuthenticate(b) => always_auth = *b,
                    Attribute::Modulus(m) => entry.public = Some(strip_zeros(m)),
                    Attribute::EcParams(p) => {
                        curve = crate::asn1::read_single(p)
                            .ok()
                            .filter(|t| t.tag == crate::asn1::OID)
                            .and_then(|t| crate::asn1::parse_oid(t.content).ok());
                    }
                    _ => {}
                }
            }
            entry.algorithm = match key_type {
                Some(KeyType::RSA) => Some(KeyAlgorithm::Rsa),
                Some(KeyType::EC) => curve.and_then(KeyAlgorithm::of_curve),
                _ => None,
            };
            keys.push(entry);
            always.push(always_auth);
        }

        // EC private keys rarely show their point; the public key object
        // with the same ID does.
        let public_handles = session
            .find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY)])
            .map_err(ck("listing public keys"))?;
        for handle in &public_handles {
            let attrs = session
                .get_attributes(*handle, &[AttributeType::Id, AttributeType::EcPoint])
                .map_err(ck("reading a public key"))?;
            let id = id_of(&attrs);
            let point = attrs.iter().find_map(|a| match a {
                Attribute::EcPoint(p) => Some(bare_ec_point(p)),
                _ => None,
            });
            if let Some(point) = point
                && !id.is_empty()
            {
                for k in keys.iter_mut().filter(|k| k.id == id && k.public.is_none()) {
                    k.public = Some(point.clone());
                }
            }
        }

        let cert_handles = session
            .find_objects(&[
                Attribute::Class(ObjectClass::CERTIFICATE),
                Attribute::CertificateType(CertificateType::X_509),
            ])
            .map_err(ck("listing certificates"))?;
        let mut certs = Vec::new();
        for handle in &cert_handles {
            let attrs = session
                .get_attributes(
                    *handle,
                    &[
                        AttributeType::Label,
                        AttributeType::Id,
                        AttributeType::Value,
                    ],
                )
                .map_err(ck("reading a certificate"))?;
            let value = attrs.iter().find_map(|a| match a {
                Attribute::Value(v) => Some(v),
                _ => None,
            });
            // Certificates we can't parse can't be ours; skip them.
            if let Some(cert) = value.and_then(|v| Certificate::from_der(v).ok()) {
                certs.push(CertEntry {
                    label: label_of(&attrs),
                    id: id_of(&attrs),
                    cert,
                });
            }
        }

        let index = choose_key(&keys, &certs, &options.key)?;
        let leaf = find_certificate(&keys[index], &certs, &options.extra_certificates)?;
        let public = leaf
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(|e| key_err(format!("encoding the certificate's public key: {e}")))?;
        let chain = build_chain(leaf, &certs, &options.extra_certificates);
        let algorithm = keys[index].algorithm.expect("checked by choose_key");
        Ok(Self {
            module,
            session: Mutex::new(Some(session)),
            key: key_handles[index],
            algorithm,
            public,
            chain,
            always_authenticate: AtomicBool::new(always[index]),
            pin,
        })
    }
}

impl Drop for Pkcs11Key {
    /// Logs out by closing the session, then finalizes the module.
    /// cryptoki doesn't finalize on its own, and a module left initialized
    /// keeps its state (SoftHSM: its configuration and token folder) for
    /// the next key opened in this process. A second key open on the same
    /// module at the same time would lose its session; endorse opens one.
    fn drop(&mut self) {
        if let Ok(mut session) = self.session.lock() {
            drop(session.take());
        }
        let _ = self.module.clone().finalize();
    }
}

impl KeySource for Pkcs11Key {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn key_algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    fn certificates(&self) -> &[Certificate] {
        &self.chain
    }

    fn sign(&self, scheme: Scheme, message: &[u8]) -> Result<Vec<u8>, Error> {
        if !scheme.fits(self.algorithm) {
            return Err(scheme.unfit(self.algorithm));
        }
        // Token keys are RSA or ECDSA, whose schemes hash the message first.
        let Some(algorithm) = scheme.digest() else {
            return Err(scheme.unfit(self.algorithm));
        };
        // The token signs the digest, hashed here.
        let digest = RustCrypto::digest(algorithm, message);
        let digest = digest.as_bytes();
        // RSA signs a DigestInfo; ECDSA signs the bare digest.
        let (mechanism, data) = match self.algorithm {
            KeyAlgorithm::Rsa => (Mechanism::RsaPkcs, digest_info(algorithm, digest)?),
            KeyAlgorithm::EcP256 | KeyAlgorithm::EcP384 => (Mechanism::Ecdsa, digest.to_vec()),
            KeyAlgorithm::Ed25519 => return Err(scheme.unfit(self.algorithm)),
        };
        let guard = self
            .session
            .lock()
            .map_err(|_| Error::Provider("the token session is unusable".into()))?;
        let session = guard
            .as_ref()
            .ok_or_else(|| Error::Provider("the token session is closed".into()))?;
        // Keys that want the PIN for every signature: the login has to
        // come between starting and finishing the signature, which cryptoki
        // only allows through its multi-part calls.
        let with_pin_each_time = |pin: &AuthPin| -> Result<Vec<u8>, Error> {
            session
                .sign_init(&mechanism, self.key)
                .map_err(ck("starting a signature"))?;
            session
                .login(UserType::ContextSpecific, Some(pin))
                .map_err(ck("giving the PIN for this signature"))?;
            session
                .sign_update(&data)
                .map_err(ck("signing on the token"))?;
            session.sign_final().map_err(ck("signing on the token"))
        };
        let raw = if self.always_authenticate.load(Ordering::Relaxed) {
            let pin = self.pin.as_ref().ok_or_else(|| {
                key_err("this key needs the PIN for every signature; give the PIN")
            })?;
            with_pin_each_time(pin)?
        } else {
            match session.sign(&mechanism, self.key, &data) {
                Ok(raw) => raw,
                // The token didn't say so, but the key wants the PIN again
                // (a YubiKey 4 slot imported with PIN policy "always"):
                // give it for this signature and from now on.
                Err(CkError::Pkcs11(RvError::UserNotLoggedIn, _)) if self.pin.is_some() => {
                    self.always_authenticate.store(true, Ordering::Relaxed);
                    with_pin_each_time(self.pin.as_ref().expect("checked"))?
                }
                Err(e) => return Err(ck("signing on the token")(e)),
            }
        };
        ecdsa_to_der(self.algorithm, raw)
    }
}

/// Tokens return ECDSA signatures as r||s; CMS wants DER. RSA passes through.
fn ecdsa_to_der(algorithm: KeyAlgorithm, raw: Vec<u8>) -> Result<Vec<u8>, Error> {
    let bad = |e: p256::ecdsa::Error| Error::Provider(format!("the token's ECDSA signature: {e}"));
    match algorithm {
        KeyAlgorithm::Rsa | KeyAlgorithm::Ed25519 => Ok(raw),
        KeyAlgorithm::EcP256 => Ok(p256::ecdsa::Signature::from_slice(&raw)
            .map_err(bad)?
            .to_der()
            .as_bytes()
            .to_vec()),
        KeyAlgorithm::EcP384 => Ok(p384::ecdsa::Signature::from_slice(&raw)
            .map_err(bad)?
            .to_der()
            .as_bytes()
            .to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

    fn cert(name: &str) -> Certificate {
        let pem = std::fs::read_to_string(format!("{FIXTURES}/{name}")).unwrap();
        Certificate::from_der(&der::pem::decode_vec(pem.trim().as_bytes()).unwrap().1).unwrap()
    }

    fn token(slot: u64, label: &str, serial: &str) -> TokenEntry {
        TokenEntry {
            slot,
            label: label.into(),
            serial: serial.into(),
        }
    }

    fn key(label: &str, id: &[u8]) -> KeyEntry {
        KeyEntry {
            label: label.into(),
            id: id.to_vec(),
            algorithm: Some(KeyAlgorithm::Rsa),
            public: None,
        }
    }

    #[test]
    fn choosing_a_token() {
        let one = [token(0, "YubiKey PIV #123", "123")];
        assert_eq!(choose_token(&one, &TokenSelector::Only).unwrap(), 0);
        let two = [
            token(0, "YubiKey PIV #123", "123"),
            token(3, "pico-hsm", "ABC"),
        ];
        let err = choose_token(&two, &TokenSelector::Only)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("several tokens") && err.contains("pico-hsm"),
            "{err}"
        );
        assert_eq!(
            choose_token(&two, &TokenSelector::Label("pico-hsm  ".into())).unwrap(),
            1
        );
        assert_eq!(
            choose_token(&two, &TokenSelector::Serial("123".into())).unwrap(),
            0
        );
        assert_eq!(choose_token(&two, &TokenSelector::Slot(3)).unwrap(), 1);
        assert!(
            choose_token(&two, &TokenSelector::Slot(9))
                .unwrap_err()
                .to_string()
                .contains("present:")
        );
        assert!(
            choose_token(&[], &TokenSelector::Only)
                .unwrap_err()
                .to_string()
                .contains("plugged in")
        );
    }

    #[test]
    fn choosing_a_key_by_its_own_or_its_certificates_label() {
        let keys = [
            key("Private key for Digital Signature", &[2]),
            key("Private key for PIV Authentication", &[1]),
        ];
        let certs = [CertEntry {
            label: "X.509 Certificate for Digital Signature".into(),
            id: vec![2],
            cert: cert("leaf.pem"),
        }];
        let by = |label: Option<&str>, id: Option<&[u8]>| {
            choose_key(
                &keys,
                &certs,
                &KeySelector {
                    label: label.map(Into::into),
                    id: id.map(<[u8]>::to_vec),
                },
            )
        };
        assert_eq!(
            by(Some("X.509 Certificate for Digital Signature"), None).unwrap(),
            0
        );
        assert_eq!(
            by(Some("Private key for PIV Authentication"), None).unwrap(),
            1
        );
        assert_eq!(by(None, Some(&[1])).unwrap(), 1);
        let err = by(None, None).unwrap_err().to_string();
        assert!(
            err.contains("several keys") && err.contains("id 02"),
            "{err}"
        );
        assert!(
            by(Some("nope"), None)
                .unwrap_err()
                .to_string()
                .contains("on the token:")
        );
    }

    #[test]
    fn unsupported_key_types_are_refused() {
        let mut k = key("Ed25519 key", &[1]);
        k.algorithm = None;
        let err = choose_key(&[k], &[], &KeySelector::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("isn't RSA, P-256 or P-384"), "{err}");
    }

    #[test]
    fn certificate_by_id_or_public_key() {
        let leaf = cert("leaf.pem");
        let by_id = CertEntry {
            label: "c".into(),
            id: vec![7],
            cert: leaf.clone(),
        };
        assert_eq!(
            find_certificate(&key("k", &[7]), &[by_id], &[]).unwrap(),
            leaf
        );

        // No matching id (or none at all), but the same public key, from
        // the extra certificates given in the profile.
        let mut k = key("k", &[]);
        k.public = public_material(&leaf);
        let extra = [cert("intermediate.pem"), leaf.clone()];
        assert_eq!(find_certificate(&k, &[], &extra).unwrap(), leaf);

        let err = find_certificate(&key("k", &[9]), &[], &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("give it with `cert`"), "{err}");
    }

    #[test]
    fn chain_is_ordered() {
        let chain = build_chain(
            cert("leaf.pem"),
            &[],
            &[cert("root.pem"), cert("intermediate.pem")],
        );
        assert_eq!(
            chain.len(),
            2,
            "leaf and intermediate; the root is left out"
        );
        assert_eq!(chain[1], cert("intermediate.pem"));
        // What the certificate may be used for is Authenticode's check.
        let tls = build_chain(cert("tls.pem"), &[], &[]);
        assert_eq!(tls, [cert("tls.pem")]);
        assert!(crate::authenticode::check_certificate(&tls[0]).is_err());
    }

    #[test]
    fn ec_certificate_by_public_key_point() {
        let ec = cert("ec256.pem");
        let point = public_material(&ec).unwrap();
        assert_eq!(point.len(), 65, "uncompressed P-256 point");
        assert_eq!(point[0], 0x04);
        // Both forms of CKA_EC_POINT: DER-wrapped and bare.
        let wrapped = tlv(OCTET_STRING, &point);
        assert_eq!(bare_ec_point(&wrapped), point);
        assert_eq!(bare_ec_point(&point), point);

        let mut k = key("ec", &[]);
        k.algorithm = Some(KeyAlgorithm::EcP256);
        k.public = Some(point);
        let extra = [cert("leaf.pem"), cert("ec384.pem"), ec.clone()];
        assert_eq!(find_certificate(&k, &[], &extra).unwrap(), ec);
    }

    #[test]
    fn raw_ecdsa_signatures_become_der() {
        let raw = vec![0x11; 64];
        let der = ecdsa_to_der(KeyAlgorithm::EcP256, raw).unwrap();
        assert_eq!(&der[..2], &[0x30, 0x44]);
        assert!(ecdsa_to_der(KeyAlgorithm::EcP256, vec![0; 63]).is_err());
        assert_eq!(
            ecdsa_to_der(KeyAlgorithm::EcP384, vec![0x22; 96]).unwrap()[0],
            0x30
        );
        assert_eq!(
            ecdsa_to_der(KeyAlgorithm::Rsa, vec![1, 2, 3]).unwrap(),
            [1, 2, 3]
        );
    }

    #[test]
    fn digest_info_matches_pkcs1() {
        // RFC 8017 section 9.2, note 1: the SHA-256 DigestInfo prefix.
        let prefix = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let di = digest_info(DigestAlgorithm::Sha256, &[0xaa; 32]).unwrap();
        assert_eq!(&di[..prefix.len()], prefix);
        assert_eq!(&di[prefix.len()..], [0xaa; 32]);
    }
}
