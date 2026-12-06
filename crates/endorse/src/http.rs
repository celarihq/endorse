//! HTTP and HTTPS transport for timestamp requests.
//!
//! HTTPS uses rustls with aws-lc-rs, preferring post-quantum key exchange
//! where the server offers it, and checks server
//! certificates against the operating system's trust store, so a root the
//! OS has added or removed counts without rebuilding endorse.

use std::sync::Arc;
use std::time::Duration;

use endorse_core::timestamp::{Transport, TransportError};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

/// How long one timestamp request may take.
const TIMEOUT: Duration = Duration::from_secs(30);

pub struct Http {
    agent: ureq::Agent,
}

impl Http {
    pub fn new() -> Self {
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
            .user_agent(concat!("endorse/", env!("CARGO_PKG_VERSION")))
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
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
        if status.is_server_error() {
            return Err(TransportError::retryable(format!("HTTP {status}")));
        }
        if !status.is_success() {
            return Err(TransportError::permanent(format!("HTTP {status}")));
        }
        response.body_mut().read_to_vec().map_err(transport_error)
    }
}
