#![deny(clippy::print_stdout, clippy::print_stderr)]
//! Opens a profile's signing key, for the endorse CLI, its agent and any
//! other program of endorse's that signs.
//!
//! Nothing here prints: messages go to the [`Notes`] the caller gives, so
//! each program can show or log them in its own way.

pub mod azure_cli;
pub mod http;
mod open;
pub mod redact;
pub mod session_cache;

pub use open::{
    LoadedKey, Opened, complete_chain, limited, load_key_file, open_profile, open_provider,
    remote_options, timestamp_client, unix_now,
};

/// Where messages about opening a key go. The CLI prints them, hiding
/// values it filled in; a server logs them.
pub struct Notes<'a> {
    say: &'a dyn Fn(&str),
    verbose: bool,
}

impl<'a> Notes<'a> {
    pub fn new(say: &'a dyn Fn(&str), verbose: bool) -> Self {
        Self { say, verbose }
    }

    /// A message shown always.
    pub fn say(&self, message: &str) {
        (self.say)(message);
    }

    /// A message shown only when the caller asked for detail.
    pub fn detail(&self, message: &str) {
        if self.verbose {
            (self.say)(message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn detail_reaches_the_sink_only_when_verbose() {
        let heard = RefCell::new(Vec::new());
        let sink = |m: &str| heard.borrow_mut().push(m.to_string());
        for verbose in [false, true] {
            let notes = Notes::new(&sink, verbose);
            notes.say("always");
            notes.detail("only when verbose");
        }
        assert_eq!(
            heard.into_inner(),
            ["always", "always", "only when verbose"]
        );
    }
}
