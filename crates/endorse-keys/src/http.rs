//! HTTP and HTTPS for timestamp servers, issuer certificates (AIA) and the
//! cloud key sources (Certum SimplySign, Azure Artifact Signing).
//!
//! HTTPS uses rustls with aws-lc-rs, preferring post-quantum key exchange
//! where the server offers it, and checks server
//! certificates against the operating system's trust store, so a root the
//! OS has added or removed counts without rebuilding endorse.

use std::sync::Arc;
use std::time::Duration;

use endorse_core::aia::Fetch;
use endorse_core::timestamp::{Transport, TransportError};
use endorse_core::web::{self, Method, Web};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use zeroize::Zeroizing;

/// How long one request may take.
const TIMEOUT: Duration = Duration::from_secs(30);

/// An agent that follows up to `max_redirects` redirects; with 0 it
/// returns every response as it is.
fn agent(max_redirects: u32) -> ureq::Agent {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    let config = ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(TIMEOUT))
        .http_status_as_error(false)
        .max_redirects(max_redirects)
        .user_agent(concat!("endorse/", env!("CARGO_PKG_VERSION")))
        .build();
    ureq::Agent::new_with_config(config)
}

/// Largest issuer certificate download accepted.
const MAX_CERTIFICATE: u64 = 1024 * 1024;

/// For timestamp servers and issuer certificates, which may redirect (to
/// HTTPS, say).
pub struct Http {
    agent: ureq::Agent,
}

impl Http {
    pub fn new() -> Self {
        Self { agent: agent(10) }
    }
}

impl Default for Http {
    fn default() -> Self {
        Self::new()
    }
}

impl Fetch for Http {
    fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        let mut response = self
            .agent
            .get(url)
            .call()
            .map_err(|e| transport_error(e).message)?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("HTTP {status}"));
        }
        response
            .body_mut()
            .with_config()
            .limit(MAX_CERTIFICATE)
            .read_to_vec()
            .map_err(|e| transport_error(e).message)
    }
}

/// For the cloud key sources: no redirects followed and no cookies kept,
/// as [`Web`] requires; the Certum client does both within its origin.
pub struct ServiceWeb {
    agent: ureq::Agent,
}

impl ServiceWeb {
    pub fn new() -> Self {
        Self { agent: agent(0) }
    }
}

impl Default for ServiceWeb {
    fn default() -> Self {
        Self::new()
    }
}

impl Web for ServiceWeb {
    fn send(&self, request: &web::Request) -> Result<web::Response, String> {
        let url = request.url.as_str();
        let result = match request.method {
            Method::Get => {
                let mut builder = self.agent.get(url);
                for (name, value) in &request.headers {
                    builder = builder.header(name.as_ref(), value.as_str());
                }
                builder.call()
            }
            Method::Delete => {
                let mut builder = self.agent.delete(url);
                for (name, value) in &request.headers {
                    builder = builder.header(name.as_ref(), value.as_str());
                }
                builder.call()
            }
            Method::Post => {
                let mut builder = self.agent.post(url);
                for (name, value) in &request.headers {
                    builder = builder.header(name.as_ref(), value.as_str());
                }
                builder.send(&request.body[..])
            }
        };
        let mut response = result.map_err(|e| match e {
            // The message would quote the URL, which can hold the client
            // secret.
            ureq::Error::BadUri(_) | ureq::Error::Http(_) => "the request URL is invalid".into(),
            e => transport_error(e).message,
        })?;
        let headers = response
            .headers()
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .read_to_vec()
            .map_err(|e| transport_error(e).message)?;
        Ok(web::Response {
            status,
            headers,
            body: Zeroizing::new(body),
        })
    }
}

/// Whether another attempt could succeed. A certificate the server's
/// name or our trust store rejects will be rejected again.
fn transport_error(e: ureq::Error) -> TransportError {
    let tls = match &e {
        ureq::Error::Rustls(_) | ureq::Error::Tls(_) | ureq::Error::Pem(_) => true,
        ureq::Error::Io(io) => io
            .get_ref()
            .is_some_and(|inner| inner.is::<rustls::Error>()),
        _ => false,
    };
    if tls {
        TransportError::permanent(format!("TLS: {e}"))
    } else {
        // Connection, timeout and transfer errors may pass.
        TransportError::retryable(e.to_string())
    }
}

impl Transport for Http {
    fn post(&self, url: &str, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut response = self
            .agent
            .post(url)
            .header("Content-Type", "application/timestamp-query")
            .send(request)
            .map_err(transport_error)?;
        let status = response.status();
        // "Too many requests" and server errors may pass, after the wait
        // the server asks for, if it says.
        if status.is_server_error() || status.as_u16() == 429 {
            let wait = response
                .headers()
                .get("Retry-After")
                .and_then(|v| v.to_str().ok())
                .and_then(retry_after);
            return Err(TransportError::retryable(format!("HTTP {status}")).with_retry_after(wait));
        }
        if !status.is_success() {
            return Err(TransportError::permanent(format!("HTTP {status}")));
        }
        response.body_mut().read_to_vec().map_err(transport_error)
    }
}

/// A `Retry-After` value that is a whole number of seconds. The HTTP-date
/// form, and anything else, gives `None`.
fn retry_after(value: &str) -> Option<Duration> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().map(Duration::from_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_shareable<T: Send + Sync>() {}

    /// One client can serve every thread that signs or timestamps.
    #[test]
    fn clients_are_shareable() {
        assert_shareable::<ServiceWeb>();
        assert_shareable::<Http>();
    }

    #[test]
    fn retry_after_takes_whole_seconds_only() {
        assert_eq!(retry_after("3"), Some(Duration::from_secs(3)));
        assert_eq!(retry_after(" 120 "), Some(Duration::from_secs(120)));
        assert_eq!(retry_after("0"), Some(Duration::ZERO));
        for value in [
            "Wed, 21 Oct 2026 07:28:00 GMT",
            "-5",
            "+5",
            "1.5",
            "soon",
            "",
            "99999999999999999999999",
        ] {
            assert_eq!(retry_after(value), None, "{value:?}");
        }
    }
}
