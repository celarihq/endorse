//! Azure Artifact Signing (formerly Trusted Signing): certificates whose
//! keys stay in Microsoft's HSMs.
//!
//! 1. Get an access token from Microsoft Entra ID for the code signing
//!    service: as a service principal with a client secret, or with a
//!    GitHub Actions ID token in place of the secret; or take one the
//!    caller got elsewhere (from the Azure CLI, say).
//! 2. Fetch the certificate profile's chain. Microsoft renews the signing
//!    certificate every few days, so it's fetched on every run.
//! 3. For each signature, send the digest. Signing is a long-running
//!    operation: the POST starts it and endorse polls until it ends.
//!
//! Only the digest leaves the machine. HTTP goes through
//! [`Web`](crate::web::Web), which the caller provides; every request goes
//! to the configured endpoint, the Entra authority, or (for GitHub Actions)
//! the runner's ID token URL, nowhere else.

use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use der::{Decode, Encode};
use serde_json::Value;
use x509_cert::Certificate;
use zeroize::Zeroizing;

use crate::asn1::{self, Reader};
use crate::backend::{CryptoBackend, RustCrypto};
use crate::pace::{Attempt, Limits, Pacer, Stopped};
use crate::web::{Method, Request, Response, Web, form_encode};
use crate::{DigestAlgorithm, Error, KeyAlgorithm, KeySource, Scheme};

/// Microsoft Entra ID's public cloud login host.
pub const AUTHORITY: &str = "https://login.microsoftonline.com";
/// The data-plane API version endorse speaks.
const API_VERSION: &str = "2024-06-15";
/// The token scope for the code signing service.
const SCOPE: &str = "https://codesigning.azure.net/.default";
/// The resource tokens are for, as tools such as the Azure CLI name it.
pub const RESOURCE: &str = "https://codesigning.azure.net";
/// The audience Entra ID expects on another identity provider's token.
const GITHUB_AUDIENCE: &str = "api://AzureADTokenExchange";
const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Polls of one signing operation before giving up.
const MAX_POLLS: usize = 300;
/// The wait between polls when the service doesn't give one.
const DEFAULT_WAIT: Duration = Duration::from_millis(500);
/// The longest wait between polls endorse accepts from the service.
const MAX_WAIT: Duration = Duration::from_secs(5);
/// A token's lifetime when Entra doesn't say (it gives an hour or more).
const DEFAULT_LIFETIME_SECS: u64 = 3000;
/// A token counts as ended this long before it does, so a signing run
/// never starts on one about to lapse.
const EXPIRY_MARGIN_SECS: u64 = 120;

/// How endorse paces one certificate profile: four signatures at once,
/// and up to three tries when the service says to slow down, waiting as
/// long as it asks up to 30 s. Four is a cautious choice, not a published
/// limit: Microsoft publishes none for signing.
pub const LIMITS: Limits = Limits {
    concurrent: 4,
    attempts: 3,
    backoff: Duration::from_secs(1),
    max_wait: Duration::from_secs(30),
};

/// How endorse logs in to Entra ID.
#[non_exhaustive]
pub enum Credential {
    /// A service principal (app registration) with a client secret.
    ClientSecret {
        tenant_id: String,
        client_id: String,
        secret: Zeroizing<String>,
    },
    /// An app registration with a federated credential for GitHub Actions:
    /// the workflow's ID token proves who's asking, so there's no secret.
    /// The request URL and token are the runner's
    /// `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`.
    GitHubActions {
        tenant_id: String,
        client_id: String,
        request_url: String,
        request_token: Zeroizing<String>,
    },
    /// A token for [`RESOURCE`] got some other way, such as from
    /// the Azure CLI, and when it ends (seconds since 1970).
    AccessToken {
        token: Zeroizing<String>,
        expires_at: u64,
    },
}

pub struct AzureOptions {
    /// The account's regional endpoint, such as
    /// `https://eus.codesigning.azure.net`.
    pub endpoint: String,
    /// The Artifact Signing account's name.
    pub account: String,
    /// The certificate profile's name.
    pub profile: String,
    pub credential: Credential,
    /// Normally [`AUTHORITY`].
    pub authority: String,
    /// Normally [`LIMITS`].
    pub limits: Limits,
}

fn provider_err(msg: impl Into<String>) -> Error {
    Error::Provider(format!("Azure Artifact Signing: {}", msg.into()))
}

/// A certificate profile, logged in and ready to sign.
pub struct AzureKey<W> {
    web: W,
    token: Zeroizing<String>,
    /// When the token ends, in seconds since 1970.
    expires_at: u64,
    /// `https://<endpoint>/codesigningaccounts/<account>/certificateprofiles/<profile>`
    profile_url: String,
    /// The signing certificate's DER SubjectPublicKeyInfo.
    public: Vec<u8>,
    chain: Vec<Certificate>,
    sleep: fn(Duration),
    /// Paces the signatures.
    pacer: Pacer,
}

impl<W: Web> AzureKey<W> {
    /// Logs in and fetches the certificate chain.
    pub fn open(web: W, options: &AzureOptions) -> Result<Self, Error> {
        Self::open_with_sleep(web, options, std::thread::sleep)
    }

    /// As [`open`](Self::open), waiting between polls with `sleep`.
    pub fn open_with_sleep(
        web: W,
        options: &AzureOptions,
        sleep: fn(Duration),
    ) -> Result<Self, Error> {
        let endpoint = https_origin(
            &options.endpoint,
            "endpoint",
            "https://eus.codesigning.azure.net",
        )?;
        let authority = https_origin(&options.authority, "authority", AUTHORITY)?;
        let account = name(&options.account, "account")?;
        let profile = name(&options.profile, "certificate profile")?;
        let (token, expires_at) = match &options.credential {
            Credential::ClientSecret {
                tenant_id,
                client_id,
                secret,
            } => {
                let (token, lifetime) =
                    client_secret_token(&web, &authority, tenant_id, client_id, secret)?;
                (token, now() + lifetime)
            }
            Credential::GitHubActions {
                tenant_id,
                client_id,
                request_url,
                request_token,
            } => {
                let (token, lifetime) = github_actions_token(
                    &web,
                    &authority,
                    tenant_id,
                    client_id,
                    request_url,
                    request_token,
                )?;
                (token, now() + lifetime)
            }
            Credential::AccessToken { token, expires_at } => {
                if token.is_empty() {
                    return Err(provider_err("the access token is empty"));
                }
                (token.clone(), *expires_at)
            }
        };
        let mut key = Self {
            web,
            token,
            expires_at: expires_at.saturating_sub(EXPIRY_MARGIN_SECS),
            profile_url: format!(
                "{endpoint}/codesigningaccounts/{account}/certificateprofiles/{profile}"
            ),
            public: Vec::new(),
            chain: Vec::new(),
            sleep,
            pacer: Pacer::new(options.limits).with_sleep(Arc::new(sleep)),
        };
        (key.chain, key.public) = key.fetch_chain()?;
        Ok(key)
    }

    /// When the login ends (a little early, to be safe), in seconds since
    /// 1970; after that, open the key again.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    fn send(&self, request: &Request) -> Result<Response, Error> {
        self.web
            .send(request)
            .map_err(|e| provider_err(format!("can't reach the service: {e}")))
    }

    /// A request to the signing service, with the token.
    fn api(&self, method: Method, url: String, accept: &str, body: Option<Vec<u8>>) -> Request {
        let mut headers = vec![
            (
                "Authorization".into(),
                Zeroizing::new(format!("Bearer {}", self.token.as_str())),
            ),
            ("Accept".into(), Zeroizing::new(accept.to_string())),
        ];
        if body.is_some() {
            headers.push((
                "Content-Type".into(),
                Zeroizing::new("application/json".into()),
            ));
        }
        Request {
            method,
            url: Zeroizing::new(url),
            headers,
            body: Zeroizing::new(body.unwrap_or_default()),
        }
    }

    /// The chain, signing certificate first, and that certificate's DER
    /// SubjectPublicKeyInfo.
    fn fetch_chain(&self) -> Result<(Vec<Certificate>, Vec<u8>), Error> {
        let url = format!(
            "{}/sign/certchain?api-version={API_VERSION}",
            self.profile_url
        );
        let response = self.send(&self.api(Method::Get, url, "application/pkcs7-mime", None))?;
        if response.status != 200 {
            return Err(api_error(&response, "fetching the certificate chain"));
        }
        let der = pkcs7_bytes(&response.body)
            .ok_or_else(|| provider_err("the certificate chain isn't PKCS#7"))?;
        let certs = certificates_in_pkcs7(&der)
            .map_err(|e| provider_err(format!("reading the certificate chain: {e}")))?;
        let leaf = leaf_index(&certs)
            .ok_or_else(|| provider_err("can't tell the signing certificate in the chain"))?;
        let chain = crate::chain::order_chain(certs, leaf);
        let spki = chain[0]
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(|e| provider_err(format!("reading the certificate's key: {e}")))?;
        if KeyAlgorithm::of_spki(&spki) != Some(KeyAlgorithm::Rsa) {
            return Err(provider_err(
                "the certificate's key isn't RSA; endorse only signs with RSA keys here",
            ));
        }
        Ok((chain, spki))
    }

    /// Sends a signing request, trying it again when the service says to
    /// slow down (HTTP 429), and a poll also after HTTP 503. A 429 means
    /// the request was refused, so sending it again is safe; after a 503
    /// the request that starts a signature may still have started one, and
    /// a second would spend another.
    fn send_paced(&self, request: &Request, poll: bool) -> Result<Response, Error> {
        self.pacer
            .attempt(|_| match self.send(request) {
                Err(e) => Attempt::Failed(e),
                Ok(r) if r.status == 429 || (poll && r.status == 503) => {
                    // The header's own figure, not the bounded poll interval.
                    Attempt::Wait(api_error(&r, "signing"), r.retry_after())
                }
                Ok(r) => Attempt::Done(r),
            })
            .map_err(Stopped::into_noted)
    }

    /// Polls the operation until it ends; its `result` on success.
    fn finish(&self, first: Response) -> Result<Value, Error> {
        let mut response = first;
        for _ in 0..MAX_POLLS {
            if !matches!(response.status, 200 | 202) {
                return Err(api_error(&response, "signing"));
            }
            let json: Value = serde_json::from_slice(&response.body)
                .map_err(|_| provider_err("the signing reply isn't JSON"))?;
            let status = json.get("status").and_then(Value::as_str).unwrap_or("");
            match status.to_ascii_lowercase().as_str() {
                "succeeded" => {
                    return json
                        .get("result")
                        .cloned()
                        .ok_or_else(|| provider_err("the signing reply has no result"));
                }
                "failed" | "canceled" | "cancelled" => {
                    return Err(provider_err(format!(
                        "signing {}{}",
                        status.to_ascii_lowercase(),
                        error_message(&json)
                            .map(|m| format!(": {m}"))
                            .unwrap_or_default()
                    )));
                }
                _ => {}
            }
            let id = json
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| {
                    !id.is_empty()
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                })
                .ok_or_else(|| provider_err("the signing reply has no usable operation id"))?;
            (self.sleep)(retry_after(&response));
            let url = format!("{}/sign/{id}?api-version={API_VERSION}", self.profile_url);
            response =
                self.send_paced(&self.api(Method::Get, url, "application/json", None), true)?;
        }
        Err(provider_err("signing didn't finish"))
    }
}

impl<W: Web> KeySource for AzureKey<W> {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn key_algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Rsa
    }

    fn certificates(&self) -> &[Certificate] {
        &self.chain
    }

    /// The message is hashed here; the service signs the digest with
    /// PKCS#1 v1.5 (RS256 and so on).
    fn sign(&self, scheme: Scheme, message: &[u8]) -> Result<Vec<u8>, Error> {
        let Scheme::RsaPkcs1v15(algorithm) = scheme else {
            return Err(scheme.unfit(KeyAlgorithm::Rsa));
        };
        let _slot = self.pacer.enter();
        let digest = RustCrypto::digest(algorithm, message);
        let digest = digest.as_bytes();
        let name = match algorithm {
            DigestAlgorithm::Sha256 => "RS256",
            DigestAlgorithm::Sha384 => "RS384",
            DigestAlgorithm::Sha512 => "RS512",
        };
        let body = serde_json::json!({
            "signatureAlgorithm": name,
            "digest": Base64::encode_string(digest),
        });
        let url = format!("{}:sign?api-version={API_VERSION}", self.profile_url);
        let first = self.send_paced(
            &self.api(
                Method::Post,
                url,
                "application/json",
                Some(body.to_string().into_bytes()),
            ),
            false,
        )?;
        let result = self.finish(first)?;
        if let Some(cert) = result.get("signingCertificate").and_then(Value::as_str) {
            let used =
                decode(cert).ok_or_else(|| provider_err("the signing certificate isn't base64"))?;
            if !signed_with(&used, &self.chain[0]) {
                return Err(provider_err(
                    "the service signed with a newer certificate than the one fetched at the \
                     start (it renews them every few days); sign again",
                ));
            }
        }
        let signature = result
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| provider_err("the signing result has no signature"))?;
        decode(signature).ok_or_else(|| provider_err("the signature isn't base64"))
    }
}

/// The token and its end (seconds since 1970) from the JSON that
/// `az account get-access-token` prints. Without an end time, the token
/// is taken to last ten minutes.
pub fn token_from_azure_cli(json: &[u8]) -> Result<(Zeroizing<String>, u64), Error> {
    let bad = || provider_err("the Azure CLI's token output isn't what endorse expects");
    let json: Value = serde_json::from_slice(json).map_err(|_| bad())?;
    let token = json
        .get("accessToken")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(bad)?;
    let expires_at = json
        .get("expires_on")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .unwrap_or_else(|| now() + 600);
    Ok((Zeroizing::new(token.to_string()), expires_at))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A token for the signing service, from the client credentials grant,
/// and its lifetime in seconds.
fn client_secret_token(
    web: &impl Web,
    authority: &str,
    tenant_id: &str,
    client_id: &str,
    secret: &str,
) -> Result<(Zeroizing<String>, u64), Error> {
    entra_token(
        web,
        authority,
        tenant_id,
        client_id,
        &[("client_secret", secret)],
    )
}

/// The client credentials grant, with `proof` (a secret, or a signed
/// assertion) showing the app is who it says.
fn entra_token(
    web: &impl Web,
    authority: &str,
    tenant_id: &str,
    client_id: &str,
    proof: &[(&str, &str)],
) -> Result<(Zeroizing<String>, u64), Error> {
    let tenant = name(tenant_id, "tenant ID")?;
    let client_id = name(client_id, "client ID")?;
    let mut fields = vec![("client_id", client_id)];
    fields.extend_from_slice(proof);
    fields.extend([("scope", SCOPE), ("grant_type", "client_credentials")]);
    let form = form_encode(&fields);
    let request = Request {
        method: Method::Post,
        url: Zeroizing::new(format!("{authority}/{tenant}/oauth2/v2.0/token")),
        headers: vec![
            (
                "Content-Type".into(),
                Zeroizing::new("application/x-www-form-urlencoded".into()),
            ),
            ("Accept".into(), Zeroizing::new("application/json".into())),
        ],
        body: Zeroizing::new(form.as_bytes().to_vec()),
    };
    let response = web
        .send(&request)
        .map_err(|e| provider_err(format!("can't reach {authority}: {e}")))?;
    token_from(&response)
}

/// A token from Entra ID for an app that trusts GitHub Actions (a
/// federated credential): GitHub's ID token for this workflow run, with
/// Entra's audience, stands in for a client secret.
fn github_actions_token(
    web: &impl Web,
    authority: &str,
    tenant_id: &str,
    client_id: &str,
    request_url: &str,
    request_token: &str,
) -> Result<(Zeroizing<String>, u64), Error> {
    let jwt = crate::oidc::github_actions_token(web, request_url, request_token, GITHUB_AUDIENCE)
        .map_err(|e| match e {
        Error::Provider(msg) => provider_err(msg),
        e => e,
    })?;
    entra_token(
        web,
        authority,
        tenant_id,
        client_id,
        &[
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", &jwt),
        ],
    )
}

/// The access token and its lifetime from a token endpoint's reply, or
/// why there isn't one.
fn token_from(response: &Response) -> Result<(Zeroizing<String>, u64), Error> {
    let json: Option<Value> = serde_json::from_slice(&response.body).ok();
    let token = json
        .as_ref()
        .and_then(|j| j.get("access_token"))
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty());
    match token {
        Some(token) if response.status == 200 => {
            let lifetime = json
                .as_ref()
                .and_then(|j| j.get("expires_in"))
                .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
                .unwrap_or(DEFAULT_LIFETIME_SECS);
            Ok((Zeroizing::new(token.to_string()), lifetime))
        }
        _ => {
            // Entra's description starts with an AADSTS code and the reason,
            // then trace and correlation IDs on later lines.
            let reason = json
                .as_ref()
                .and_then(|j| {
                    j.get("error_description")
                        .or_else(|| j.get("error"))
                        .and_then(Value::as_str)
                })
                .and_then(|d| d.lines().next())
                .map(|d| format!(": {}", d.chars().take(300).collect::<String>()))
                .unwrap_or_default();
            Err(provider_err(format!(
                "the login failed (HTTP {}){reason}",
                response.status
            )))
        }
    }
}

/// An error reply from the signing service, with a hint where the status
/// says what's usually wrong.
fn api_error(response: &Response, doing: &str) -> Error {
    let json: Option<Value> = serde_json::from_slice(&response.body).ok();
    let message = json
        .as_ref()
        .and_then(error_message)
        .map(|m| format!(": {m}"))
        .unwrap_or_default();
    let hint = match response.status {
        401 => "; the token was refused",
        403 => {
            "; check that the identity has the Artifact Signing Certificate Profile Signer \
             role on the account or profile"
        }
        404 => {
            "; check the account and profile names, and that the endpoint is the account's region"
        }
        _ => "",
    };
    provider_err(format!(
        "{doing} failed (HTTP {}){message}{hint}",
        response.status
    ))
}

/// `error.message` (with `error.code`) from an Azure error body.
fn error_message(json: &Value) -> Option<String> {
    let error = json.get("error")?;
    let message = error.get("message").and_then(Value::as_str);
    let code = error.get("code").and_then(Value::as_str);
    let text = match (code, message) {
        (Some(c), Some(m)) => format!("{c}: {m}"),
        (None, Some(m)) => m.to_string(),
        (Some(c), None) => c.to_string(),
        (None, None) => return None,
    };
    Some(text.chars().take(300).collect())
}

/// The wait the service asked for in `Retry-After` (seconds), kept within
/// reason.
fn retry_after(response: &Response) -> Duration {
    response
        .header("Retry-After")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map_or(DEFAULT_WAIT, |s| Duration::from_secs(s).min(MAX_WAIT))
}

/// `https://host[:port]`, lowercase, from a URL with no path.
fn https_origin(url: &str, what: &str, example: &str) -> Result<String, Error> {
    let bad = || {
        Error::Key(format!(
            "the Azure {what} {url:?} isn't a URL like {example}"
        ))
    };
    let trimmed = url.trim().trim_end_matches('/');
    let (scheme, host) = trimmed.split_once("://").ok_or_else(bad)?;
    if !scheme.eq_ignore_ascii_case("https")
        || host.is_empty()
        || host
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\') || !b.is_ascii_graphic())
    {
        return Err(bad());
    }
    Ok(format!("https://{}", host.to_ascii_lowercase()))
}

/// A name that goes into a URL path: letters, digits, `-`, `_` and `.`.
fn name<'a>(value: &'a str, what: &str) -> Result<&'a str, Error> {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        Ok(value)
    } else {
        Err(Error::Key(format!(
            "the Azure {what} {value:?} should be letters, digits and hyphens"
        )))
    }
}

fn decode(text: &str) -> Option<Vec<u8>> {
    let compact: String = text.split_ascii_whitespace().collect();
    Base64::decode_vec(&compact).ok()
}

/// DER PKCS#7 from the chain reply: binary, base64, or PEM.
fn pkcs7_bytes(body: &[u8]) -> Option<Vec<u8>> {
    if body.first() == Some(&asn1::SEQUENCE) {
        return Some(body.to_vec());
    }
    let text = std::str::from_utf8(body).ok()?;
    let inner: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("-----"))
        .collect();
    decode(&inner)
}

/// The certificates in a PKCS#7 SignedData (a "certs-only" bundle).
pub(crate) fn certificates_in_pkcs7(der: &[u8]) -> Result<Vec<Certificate>, Error> {
    let content_info = asn1::read_single(der)?;
    let mut r = Reader::new(content_info.content);
    r.expect(asn1::OID, "content type")?;
    let explicit = r.expect(asn1::context(0), "content")?;
    let signed_data = asn1::read_single(explicit.content)?;
    let mut r = Reader::new(signed_data.content);
    r.expect(asn1::INTEGER, "version")?;
    r.expect(asn1::SET, "digest algorithms")?;
    r.expect(asn1::SEQUENCE, "content")?;
    let certs = r
        .optional(asn1::context(0))?
        .ok_or_else(|| Error::Malformed("no certificates".into()))?;
    let mut r = Reader::new(certs.content);
    let mut out = Vec::new();
    while !r.is_empty() {
        let tlv = r.any()?;
        if tlv.tag == asn1::SEQUENCE {
            out.push(Certificate::from_der(tlv.encoded)?);
        }
    }
    Ok(out)
}

/// The one certificate that issued none of the others and isn't a root.
fn leaf_index(certs: &[Certificate]) -> Option<usize> {
    let mut leaves = certs.iter().enumerate().filter(|(_, c)| {
        let tbs = c.tbs_certificate();
        tbs.issuer() != tbs.subject()
            && !certs
                .iter()
                .any(|other| other.tbs_certificate().issuer() == tbs.subject())
    });
    let (first, _) = leaves.next()?;
    leaves.next().is_none().then_some(first)
}

/// Whether `used` (a DER certificate, or PKCS#7 holding one) is `leaf`.
/// Anything unreadable counts as a match: the signature check that
/// follows signing catches a wrong certificate anyway.
fn signed_with(used: &[u8], leaf: &Certificate) -> bool {
    if let Ok(cert) = Certificate::from_der(used) {
        return cert == *leaf;
    }
    match certificates_in_pkcs7(used) {
        Ok(certs) => certs.contains(leaf),
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, body: &str) -> Response {
        Response {
            status,
            headers: Vec::new(),
            body: Zeroizing::new(body.as_bytes().to_vec()),
        }
    }

    #[test]
    fn origins() {
        assert_eq!(
            https_origin("https://EUS.codesigning.azure.net/", "endpoint", "").unwrap(),
            "https://eus.codesigning.azure.net"
        );
        for bad in [
            "http://eus.codesigning.azure.net",
            "eus.codesigning.azure.net",
            "https://eus.codesigning.azure.net/path",
            "https://user@host",
            "https://",
        ] {
            assert!(https_origin(bad, "endpoint", "").is_err(), "{bad}");
        }
    }

    #[test]
    fn names() {
        assert!(name("my-account01", "account").is_ok());
        assert!(name("72f988bf-86f1-41af-91ab-2d7cd011db47", "tenant").is_ok());
        assert!(name("contoso.onmicrosoft.com", "tenant").is_ok());
        for bad in ["", "a/b", "a b", "a?b", "a%2fb"] {
            assert!(name(bad, "account").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn entra_errors_keep_the_first_line() {
        let body = r#"{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.\r\nTrace ID: 1\r\nCorrelation ID: 2"}"#;
        let err = token_from(&response(401, body)).unwrap_err().to_string();
        assert!(
            err.contains("AADSTS7000215: Invalid client secret provided."),
            "{err}"
        );
        assert!(!err.contains("Trace ID"), "{err}");
        let err = token_from(&response(500, "<html>"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("HTTP 500"), "{err}");
    }

    #[test]
    fn service_errors_carry_code_message_and_hint() {
        let body = r#"{"error":{"code":"NotFound","message":"Profile not found"}}"#;
        let err = api_error(&response(404, body), "signing").to_string();
        assert!(err.contains("NotFound: Profile not found"), "{err}");
        assert!(err.contains("region"), "{err}");
    }

    #[test]
    fn azure_cli_tokens() {
        let out = br#"{"accessToken": "tok", "expiresOn": "2026-12-06 18:00:00.000000",
            "expires_on": 1796580000, "tenant": "t", "tokenType": "Bearer"}"#;
        let (token, end) = token_from_azure_cli(out).unwrap();
        assert_eq!((token.as_str(), end), ("tok", 1_796_580_000));
        // Older versions give only the local time; assume ten minutes.
        let (_, end) = token_from_azure_cli(br#"{"accessToken": "tok"}"#).unwrap();
        assert!(end > now() + 590 && end <= now() + 600);
        assert!(token_from_azure_cli(b"ERROR: Please run 'az login'").is_err());
        assert!(token_from_azure_cli(br#"{"accessToken": ""}"#).is_err());
    }

    #[test]
    fn retry_after_is_bounded() {
        let mut r = response(202, "{}");
        assert_eq!(retry_after(&r), DEFAULT_WAIT);
        r.headers.push(("retry-after".into(), "2".into()));
        assert_eq!(retry_after(&r), Duration::from_secs(2));
        r.headers[0].1 = "3600".into();
        assert_eq!(retry_after(&r), MAX_WAIT);
    }
}
