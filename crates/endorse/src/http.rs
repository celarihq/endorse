//! Plain-HTTP transport for timestamp requests.

use std::time::Duration;

use endorse_core::timestamp::{Transport, TransportError};

/// How long one timestamp request may take.
const TIMEOUT: Duration = Duration::from_secs(30);

pub struct Http {
    agent: ureq::Agent,
}

impl Http {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .http_status_as_error(false)
            .user_agent(concat!("endorse/", env!("CARGO_PKG_VERSION")))
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
    }
}

impl Transport for Http {
    fn post(&self, url: &str, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        if url.starts_with("https://") {
            return Err(TransportError::permanent(
                "HTTPS timestamp servers aren't supported yet; use the server's http:// URL",
            ));
        }
        // Connection, timeout and transfer errors may pass; retry them.
        let mut response = self
            .agent
            .post(url)
            .header("Content-Type", "application/timestamp-query")
            .send(request)
            .map_err(|e| TransportError::retryable(e.to_string()))?;
        let status = response.status();
        if status.is_server_error() {
            return Err(TransportError::retryable(format!("HTTP {status}")));
        }
        if !status.is_success() {
            return Err(TransportError::permanent(format!("HTTP {status}")));
        }
        response
            .body_mut()
            .read_to_vec()
            .map_err(|e| TransportError::retryable(e.to_string()))
    }
}
