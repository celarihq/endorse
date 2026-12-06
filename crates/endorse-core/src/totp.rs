//! One-time codes (TOTP, RFC 6238) from a seed, for services such as
//! Certum SimplySign that log in with an e-mail and a 6-digit code.
//!
//! The seed is either an `otpauth://totp/…` URI, as in an authenticator
//! app's QR code, or its bare base32 secret. A bare secret gets Certum's
//! settings: HMAC-SHA-256, 6 digits, 30 seconds.

use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

use crate::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

/// A TOTP generator. The secret is wiped when it's dropped.
pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
}

impl std::fmt::Debug for Totp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Totp")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .finish_non_exhaustive()
    }
}

fn seed_err(msg: impl Into<String>) -> Error {
    Error::Key(format!("one-time code seed: {}", msg.into()))
}

impl Totp {
    pub fn new(
        secret: Vec<u8>,
        algorithm: Algorithm,
        digits: u32,
        period: u64,
    ) -> Result<Self, Error> {
        if secret.is_empty() {
            return Err(seed_err("the secret is empty"));
        }
        if !(6..=8).contains(&digits) {
            return Err(seed_err(format!("{digits} digits; expected 6 to 8")));
        }
        if period == 0 {
            return Err(seed_err("the period is 0"));
        }
        Ok(Self {
            secret: Zeroizing::new(secret),
            algorithm,
            digits,
            period,
        })
    }

    /// Reads an `otpauth://totp/…` URI or a bare base32 secret. Error
    /// messages never quote the seed.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let text = text.trim();
        let Some(rest) = strip_prefix_ignore_case(text, "otpauth://") else {
            let secret = base32_decode(text)?;
            return Self::new(secret, Algorithm::Sha256, 6, 30);
        };
        if strip_prefix_ignore_case(rest, "totp/").is_none() {
            return Err(seed_err("only otpauth://totp/ URIs are supported"));
        }
        let query = rest.split_once('?').map(|(_, q)| q).unwrap_or("");
        let mut secret = None;
        // A URI that says nothing about the algorithm means SHA-1 by the
        // otpauth convention.
        let mut algorithm = Algorithm::Sha1;
        let mut digits = 6;
        let mut period = 30;
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = Zeroizing::new(percent_decode(value));
            match key.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(base32_decode(&value)?),
                "algorithm" => {
                    algorithm = match value.to_ascii_uppercase().replace('-', "").as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        other => return Err(seed_err(format!("unknown algorithm {other}"))),
                    }
                }
                "digits" => {
                    digits = value
                        .parse()
                        .map_err(|_| seed_err("`digits` isn't a number"))?
                }
                "period" => {
                    period = value
                        .parse()
                        .map_err(|_| seed_err("`period` isn't a number"))?
                }
                _ => {}
            }
        }
        let secret = secret.ok_or_else(|| seed_err("the URI has no secret"))?;
        Self::new(secret, algorithm, digits, period)
    }

    /// The code for a time in seconds since 1970.
    pub fn code_at(&self, unix_seconds: u64) -> Zeroizing<String> {
        let counter = (unix_seconds / self.period).to_be_bytes();
        macro_rules! hmac {
            ($digest:ty) => {{
                let mut mac = <Hmac<$digest> as KeyInit>::new_from_slice(&self.secret)
                    .expect("HMAC takes any key length");
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }};
        }
        let mac: Zeroizing<Vec<u8>> = Zeroizing::new(match self.algorithm {
            Algorithm::Sha1 => hmac!(sha1::Sha1),
            Algorithm::Sha256 => hmac!(sha2::Sha256),
            Algorithm::Sha512 => hmac!(sha2::Sha512),
        });
        let offset = usize::from(mac[mac.len() - 1] & 0x0f);
        let value = u32::from_be_bytes([
            mac[offset] & 0x7f,
            mac[offset + 1],
            mac[offset + 2],
            mac[offset + 3],
        ]);
        let code = value % 10u32.pow(self.digits);
        Zeroizing::new(format!("{code:0width$}", width = self.digits as usize))
    }

    /// The code for now.
    pub fn now(&self) -> Zeroizing<String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.code_at(now)
    }
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// RFC 4648 base32, ignoring case, spaces, dashes and padding.
fn base32_decode(text: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for c in text.chars() {
        let value = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            ' ' | '-' | '=' => continue,
            _ => return Err(seed_err("the secret isn't base32")),
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if out.is_empty() {
        return Err(seed_err("the secret is empty"));
    }
    Ok(out)
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match (hex_digit(bytes[i + 1]), hex_digit(bytes[i + 2])) {
                    (Some(hi), Some(lo)) => {
                        out.push(hi << 4 | lo);
                        i += 3;
                        continue;
                    }
                    _ => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b).to_digit(16).map(|d| d as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B: the seeds are ASCII digits, 20, 32 and 64 bytes.
    fn rfc(algorithm: Algorithm) -> Totp {
        let len = match algorithm {
            Algorithm::Sha1 => 20,
            Algorithm::Sha256 => 32,
            Algorithm::Sha512 => 64,
        };
        let seed: Vec<u8> = b"1234567890".iter().copied().cycle().take(len).collect();
        Totp::new(seed, algorithm, 8, 30).unwrap()
    }

    #[test]
    fn rfc6238_vectors() {
        let cases = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1234567890, "89005924", "91819424", "93441116"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, sha1, sha256, sha512) in cases {
            assert_eq!(*rfc(Algorithm::Sha1).code_at(t), sha1, "SHA-1 at {t}");
            assert_eq!(*rfc(Algorithm::Sha256).code_at(t), sha256, "SHA-256 at {t}");
            assert_eq!(*rfc(Algorithm::Sha512).code_at(t), sha512, "SHA-512 at {t}");
        }
    }

    #[test]
    fn bare_secret_uses_certums_settings() {
        // base32 of "12345678901234567890123456789012"
        let t = Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA").unwrap();
        assert_eq!(t.algorithm, Algorithm::Sha256);
        assert_eq!(t.digits, 6);
        assert_eq!(*t.code_at(59), "119246");
        // Case, spaces and padding don't matter.
        let t = Totp::parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq gezd gnbv gy3t qojq geza====")
            .unwrap();
        assert_eq!(*t.code_at(59), "119246");
    }

    #[test]
    fn otpauth_uri() {
        let t = Totp::parse(
            "otpauth://totp/Certum:me%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Certum&digits=8",
        )
        .unwrap();
        assert_eq!(t.algorithm, Algorithm::Sha1);
        assert_eq!(*t.code_at(59), "94287082");
        let t = Totp::parse(
            "OTPAUTH://TOTP/x?algorithm=SHA256&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&period=30",
        )
        .unwrap();
        assert_eq!(*t.code_at(59), "119246");
    }

    #[test]
    fn bad_seeds_are_reported_without_the_seed() {
        for (seed, expected) in [
            ("not base32!", "isn't base32"),
            ("", "empty"),
            ("otpauth://hotp/x?secret=GEZA", "only otpauth://totp/"),
            ("otpauth://totp/x?issuer=a", "no secret"),
            (
                "otpauth://totp/x?secret=GEZA&algorithm=MD5",
                "unknown algorithm",
            ),
            ("otpauth://totp/x?secret=GEZA&digits=4", "4 digits"),
        ] {
            let err = Totp::parse(seed).unwrap_err().to_string();
            assert!(err.contains(expected), "{seed:?}: {err}");
            assert!(!err.contains("GEZA"), "{err}");
        }
    }
}
