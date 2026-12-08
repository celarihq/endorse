//! HTTP for the cloud key sources, through a client the caller gives, so
//! endorse-core itself makes no network connections.

use std::borrow::Cow;
use std::time::Duration;

use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Delete,
}

/// One HTTP request. The URL and headers can carry secrets (a client
/// secret, cookies, a bearer token), so they're wiped when dropped.
pub struct Request {
    pub method: Method,
    pub url: Zeroizing<String>,
    /// Names are owned when they come from someone's configuration.
    pub headers: Vec<(Cow<'static, str>, Zeroizing<String>)>,
    pub body: Zeroizing<Vec<u8>>,
}

/// One HTTP response, as received.
pub struct Response {
    pub status: u16,
    /// Every header, names in any case, repeated ones (Set-Cookie) kept.
    pub headers: Vec<(String, String)>,
    pub body: Zeroizing<Vec<u8>>,
}

impl Response {
    /// The first header called `name`, ignoring case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers_named(name).next()
    }

    /// The wait asked for in `Retry-After`, when it is a whole number of
    /// seconds. The HTTP-date form, and anything else, gives `None`.
    pub fn retry_after(&self) -> Option<Duration> {
        let value = self.header("Retry-After")?.trim();
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        value.parse().ok().map(Duration::from_secs)
    }

    pub(crate) fn headers_named<'a, 'n>(
        &'a self,
        name: &'n str,
    ) -> impl Iterator<Item = &'a str> + use<'a, 'n> {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Sends HTTP requests for the cloud key sources, from any thread.
pub trait Web: Send + Sync {
    /// Sends `request` exactly as given and returns the response, whatever
    /// its status. Must not follow redirects or keep cookies.
    fn send(&self, request: &Request) -> Result<Response, String>;
}

impl<W: Web + ?Sized> Web for &W {
    fn send(&self, request: &Request) -> Result<Response, String> {
        (**self).send(request)
    }
}

/// `application/x-www-form-urlencoded`, also used for query strings.
pub(crate) fn form_encode(pairs: &[(&str, &str)]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    for (i, (name, value)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        percent_encode(name, &mut out);
        out.push('=');
        percent_encode(value, &mut out);
    }
    out
}

/// Escapes everything but RFC 3986's unreserved characters.
pub(crate) fn percent_encode(text: &str, out: &mut String) {
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}
