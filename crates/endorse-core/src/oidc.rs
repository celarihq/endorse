//! OpenID Connect ID tokens: checking one, so a signing server can tell who
//! is asking, and getting one from GitHub Actions, so a job can say who it
//! is.
//!
//! A token is accepted only from an [`Issuer`] the caller names, signed
//! with RS256 or ES256 by one of the keys that issuer publishes, made out
//! to the expected audience, and within its validity period. HTTP goes
//! through [`Web`], which the caller provides.
//!
//! Tokens are credentials: no error from here quotes one, or any part of
//! one but the key ID and algorithm its header names.

use base64ct::{Base64UrlUnpadded, Encoding};
use rsa::signature::hazmat::PrehashVerifier;
use serde_json::{Map, Value};
use sha2::Digest as _;
use zeroize::Zeroizing;

use crate::Error;
use crate::web::{Method, Request, Web, form_encode};

/// Far beyond any real ID token, and small enough to refuse junk cheaply.
const MAX_TOKEN_LEN: usize = 16 * 1024;
/// Discovery documents and key sets are a few KB.
const MAX_BODY_LEN: usize = 256 * 1024;
/// Clock difference allowed between the issuer and this machine.
const LEEWAY_SECS: u64 = 60;
/// Smaller RSA keys are too weak to trust as an issuer's.
const MIN_RSA_BITS: u32 = 2048;

/// GitHub Actions' ID token for this workflow run, made out to `audience`.
/// `request_url` and `request_token` are the runner's
/// `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`,
/// which the job has only with the `id-token: write` permission.
pub fn github_actions_token(
    web: &impl Web,
    request_url: &str,
    request_token: &str,
    audience: &str,
) -> Result<Zeroizing<String>, Error> {
    let github_err = |msg: String| Error::Provider(format!("GitHub Actions' ID token: {msg}"));
    if !request_url.starts_with("https://") || request_token.is_empty() {
        return Err(github_err(
            "ACTIONS_ID_TOKEN_REQUEST_URL or ACTIONS_ID_TOKEN_REQUEST_TOKEN isn't usable".into(),
        ));
    }
    let separator = if request_url.contains('?') { '&' } else { '?' };
    let url = format!(
        "{request_url}{separator}{}",
        form_encode(&[("audience", audience)]).as_str()
    );
    let request = Request {
        method: Method::Get,
        url: Zeroizing::new(url),
        headers: vec![
            (
                "Authorization".into(),
                Zeroizing::new(format!("bearer {request_token}")),
            ),
            ("Accept".into(), Zeroizing::new("application/json".into())),
        ],
        body: Zeroizing::new(Vec::new()),
    };
    let response = web
        .send(&request)
        .map_err(|e| github_err(format!("can't reach GitHub: {e}")))?;
    if response.status != 200 {
        return Err(github_err(format!("HTTP {}", response.status)));
    }
    let json: Value = serde_json::from_slice(&response.body)
        .map_err(|_| github_err("the reply isn't JSON".into()))?;
    json.get("value")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(|v| Zeroizing::new(v.to_string()))
        .ok_or_else(|| github_err("the reply has no token".into()))
}

/// An issuer whose tokens are accepted, with the keys it publishes.
pub struct Issuer {
    url: String,
    keys: Vec<Key>,
}

/// One of an issuer's signing keys.
struct Key {
    id: String,
    /// The algorithm the issuer limits the key to, if it says.
    alg: Option<String>,
    public: PublicKey,
}

enum PublicKey {
    Rsa(rsa::PublicKey),
    P256(p256::ecdsa::VerifyingKey),
}

impl PublicKey {
    /// The algorithm a token signed with this key must name.
    fn algorithm(&self) -> &'static str {
        match self {
            Self::Rsa(_) => "RS256",
            Self::P256(_) => "ES256",
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Rsa(_) => "an RSA key",
            Self::P256(_) => "a P-256 key",
        }
    }
}

impl Issuer {
    /// Reads the issuer's discovery document and its keys.
    pub fn fetch(web: &impl Web, url: &str) -> Result<Self, Error> {
        let err = |msg: String| Error::Provider(format!("the OIDC issuer {url}: {msg}"));
        if !url.starts_with("https://") {
            return Err(err("isn't an https:// URL".into()));
        }
        let base = url.strip_suffix('/').unwrap_or(url);
        let discovery = get_json(
            web,
            &format!("{base}/.well-known/openid-configuration"),
            "the discovery document",
        )
        .map_err(err)?;
        // A document served for one issuer must not vouch for another.
        if discovery.get("issuer").and_then(Value::as_str) != Some(url) {
            return Err(err("the discovery document names a different issuer".into()));
        }
        let jwks_uri = discovery
            .get("jwks_uri")
            .and_then(Value::as_str)
            .filter(|u| u.starts_with("https://"))
            .ok_or_else(|| err("the discovery document has no https:// jwks_uri".into()))?;
        let jwks = get_json(web, jwks_uri, "the key set").map_err(err)?;
        let keys: Vec<Key> = jwks
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| err("the key set has no keys array".into()))?
            .iter()
            .filter_map(key_from_jwk)
            .collect();
        if keys.is_empty() {
            return Err(err(
                "the key set has no usable signing key (RSA of 2048 bits or more, or P-256)".into(),
            ));
        }
        Ok(Self {
            url: url.to_string(),
            keys,
        })
    }

    /// The issuer's URL, as tokens name it.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Whether the issuer published a key with this ID.
    pub fn has_key(&self, key_id: &str) -> bool {
        self.keys.iter().any(|k| k.id == key_id)
    }

    /// Checks `token` and returns its claims: its signature by one of the
    /// issuer's keys, its issuer, that it is made out to `audience`, and
    /// that `now` (seconds since 1970) is within its validity period, give
    /// or take a minute.
    pub fn verify(&self, token: &str, audience: &str, now: u64) -> Result<Claims, Error> {
        let refused = Error::Token;
        let raw = split(token)?;
        let parts = decode_parts(&raw)?;

        let header = parse_object(&parts[0])
            .ok_or_else(|| refused("the token's header isn't a JSON object".into()))?;
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or_else(|| refused("the token's header names no algorithm".into()))?;
        if !matches!(alg, "RS256" | "ES256") {
            return Err(refused(format!(
                "the algorithm {:?} isn't accepted (RS256 and ES256 are)",
                short(alg)
            )));
        }
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .ok_or_else(|| refused("the token's header names no key ID".into()))?;
        let mut matching = self.keys.iter().filter(|k| k.id == kid);
        let key = match (matching.next(), matching.next()) {
            (Some(key), None) => key,
            (None, _) => {
                return Err(refused(format!("the issuer has no key {:?}", short(kid))));
            }
            (Some(_), Some(_)) => {
                return Err(refused(format!(
                    "the issuer has more than one key {:?}",
                    short(kid)
                )));
            }
        };
        let kid = short(kid);
        if key.public.algorithm() != alg {
            return Err(refused(format!(
                "the key {kid:?} is {}, which can't check {alg}",
                key.public.kind()
            )));
        }
        if key.alg.as_deref().is_some_and(|a| a != alg) {
            return Err(refused(format!("the key {kid:?} isn't for {alg}")));
        }

        // The signature covers the first two parts exactly as sent.
        let signed_len = raw[0].len() + 1 + raw[1].len();
        let digest = sha2::Sha256::digest(&token.as_bytes()[..signed_len]);
        let signature = &parts[2];
        let good = match &key.public {
            PublicKey::Rsa(public) => rsa::pkcs1v15::Signature::try_from(signature.as_slice())
                .is_ok_and(|sig| {
                    rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(public.clone())
                        .verify_prehash(&digest, &sig)
                        .is_ok()
                }),
            PublicKey::P256(public) => {
                signature.len() == 64
                    && p256::ecdsa::Signature::from_slice(signature)
                        .is_ok_and(|sig| public.verify_prehash(&digest, &sig).is_ok())
            }
        };
        if !good {
            return Err(refused(format!(
                "the signature doesn't match the issuer's key {kid:?}"
            )));
        }

        let claims = parse_object(&parts[1])
            .ok_or_else(|| refused("the token's claims aren't a JSON object".into()))?;
        if claims.get("iss").and_then(Value::as_str) != Some(self.url.as_str()) {
            return Err(refused(format!(
                "the token isn't from the issuer {}",
                self.url
            )));
        }
        let for_audience = match claims.get("aud") {
            Some(Value::String(aud)) => aud == audience,
            Some(Value::Array(auds)) => {
                matches!(auds.as_slice(), [Value::String(aud)] if aud == audience)
            }
            _ => false,
        };
        if !for_audience {
            return Err(refused(format!(
                "the token isn't made out to {audience} alone"
            )));
        }
        let now = now as f64;
        let leeway = LEEWAY_SECS as f64;
        let exp = claims
            .get("exp")
            .and_then(Value::as_f64)
            .ok_or_else(|| refused("the token has no expiry time (exp)".into()))?;
        if now >= exp + leeway {
            return Err(refused("the token has expired".into()));
        }
        if let Some(nbf) = time_claim(&claims, "nbf")?
            && nbf > now + leeway
        {
            return Err(refused("the token isn't valid yet (nbf)".into()));
        }
        if let Some(iat) = time_claim(&claims, "iat")?
            && iat > now + leeway
        {
            return Err(refused("the token was issued in the future (iat)".into()));
        }
        Ok(Claims {
            expires_at: exp.max(0.0) as u64,
            claims,
        })
    }
}

/// The key ID a token names, read without checking anything; lets a
/// caller fetch the issuer's keys again when they have been rotated.
pub fn key_id(token: &str) -> Option<String> {
    let (header, _) = token.split_once('.')?;
    if header.len() > MAX_TOKEN_LEN {
        return None;
    }
    let header = Base64UrlUnpadded::decode_vec(header).ok()?;
    parse_object(&header)?
        .get("kid")?
        .as_str()
        .map(str::to_string)
}

/// The issuer (`iss`) a token names, read without checking anything; lets
/// a caller that trusts several issuers pick the one to check it against.
pub fn issuer_of(token: &str) -> Option<String> {
    if token.len() > MAX_TOKEN_LEN {
        return None;
    }
    let mut parts = token.split('.');
    let payload = parts.nth(1)?;
    // Part of the token, so wiped as `decode_parts` wipes it.
    let payload = Zeroizing::new(Base64UrlUnpadded::decode_vec(payload).ok()?);
    parse_object(&payload)?
        .get("iss")?
        .as_str()
        .map(str::to_string)
}

/// A checked token's claims.
pub struct Claims {
    claims: Map<String, Value>,
    expires_at: u64,
}

impl Claims {
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.claims.get(name)
    }

    /// A claim that is a string.
    pub fn str(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(Value::as_str)
    }

    pub fn subject(&self) -> Option<&str> {
        self.str("sub")
    }

    /// When the token ends, in seconds since 1970.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// A key from a JWKS, if it can check RS256 or ES256 signatures.
fn key_from_jwk(jwk: &Value) -> Option<Key> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    let bytes = |name: &str| Base64UrlUnpadded::decode_vec(text(name)?).ok();
    if jwk.get("use").is_some() && text("use") != Some("sig") {
        return None;
    }
    let alg = match jwk.get("alg") {
        None => None,
        Some(alg) => Some(alg.as_str()?.to_string()),
    };
    let id = text("kid")?.to_string();
    let public = match text("kty")? {
        "RSA" => {
            let n = rsa::BoxedUint::from_be_slice_vartime(&bytes("n")?);
            let e = rsa::BoxedUint::from_be_slice_vartime(&bytes("e")?);
            if n.bit_width_vartime() < MIN_RSA_BITS {
                return None;
            }
            PublicKey::Rsa(rsa::PublicKey::new(n, e).ok()?)
        }
        "EC" if text("crv") == Some("P-256") => {
            let (x, y) = (bytes("x")?, bytes("y")?);
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut point = vec![0x04];
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            PublicKey::P256(p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).ok()?)
        }
        _ => return None,
    };
    Some(Key { id, alg, public })
}

/// GETs `url` and reads the reply as JSON; `what` names it in errors.
fn get_json(web: &impl Web, url: &str, what: &str) -> Result<Value, String> {
    let request = Request {
        method: Method::Get,
        url: Zeroizing::new(url.to_string()),
        headers: vec![("Accept".into(), Zeroizing::new("application/json".into()))],
        body: Zeroizing::new(Vec::new()),
    };
    let response = web
        .send(&request)
        .map_err(|e| format!("can't fetch {what}: {e}"))?;
    if response.status != 200 {
        return Err(format!("fetching {what} failed (HTTP {})", response.status));
    }
    if response.body.len() > MAX_BODY_LEN {
        return Err(format!("{what} is over 256 KB"));
    }
    serde_json::from_slice(&response.body).map_err(|_| format!("{what} isn't JSON"))
}

/// The token's three parts, as sent, after checking its size and shape.
fn split(token: &str) -> Result<[&str; 3], Error> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(Error::Token("the token is over 16 KB".into()));
    }
    if !token.is_ascii() {
        return Err(Error::Token("the token isn't plain ASCII".into()));
    }
    let parts: Vec<&str> = token.split('.').collect();
    <[&str; 3]>::try_from(parts.as_slice()).map_err(|_| {
        Error::Token(format!(
            "the token isn't three parts separated by dots (it has {})",
            parts.len()
        ))
    })
}

/// The token's three parts, decoded from base64url. Together they are the
/// token, so they are wiped when dropped as a token would be.
fn decode_parts(parts: &[&str; 3]) -> Result<[Zeroizing<Vec<u8>>; 3], Error> {
    const NAMES: [&str; 3] = ["header", "payload", "signature"];
    let mut out: [Zeroizing<Vec<u8>>; 3] = Default::default();
    for (i, part) in parts.iter().enumerate() {
        if part.contains('=') {
            return Err(Error::Token(format!(
                "the token's {} is padded with '=', which tokens never are",
                NAMES[i]
            )));
        }
        out[i] = Base64UrlUnpadded::decode_vec(part)
            .map(Zeroizing::new)
            .map_err(|_| Error::Token(format!("the token's {} isn't base64url", NAMES[i])))?;
    }
    Ok(out)
}

fn parse_object(json: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice(json).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// An optional time claim, which must be a number when present.
fn time_claim(claims: &Map<String, Value>, name: &str) -> Result<Option<f64>, Error> {
    match claims.get(name) {
        None => Ok(None),
        Some(v) => v
            .as_f64()
            .map(Some)
            .ok_or_else(|| Error::Token(format!("the token's {name} isn't a number"))),
    }
}

/// At most 64 characters of a header value, for an error message.
fn short(text: &str) -> String {
    text.chars().take(64).collect()
}
