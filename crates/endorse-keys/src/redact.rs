//! Keeps the values endorse's programs fill in out of what they show.
//!
//! A project's `endorse.toml` is controlled by whoever can change the
//! repository, so it could put a secret into a setting (`key =
//! "${env.SOME_SECRET}"`) and have an error message print it to a CI
//! log; a server's profiles can name variables too, and its messages reach
//! callers, its log and whoever reads its output. Instead of checking every
//! message, the values themselves are recorded as they are filled in: each
//! variable read for a profile ([`var`]), each `--input` and each input an
//! agent is handed ([`note`]), each secret answer typed at a prompt, and
//! the output of each input's `command`, which a program is handed
//! through [`endorse_config::Environment::note`]. Everything a
//! program shows goes through [`text`], which puts where a value came from
//! (`${env.NAME}`, `${input.name}`, `[hidden]`) in its place. The record is
//! the whole process's.
//!
//! Not covered: values shorter than four characters, which are shown as
//! they are, since replacing "1" or "eus" everywhere would mangle messages;
//! and panic messages.

use std::sync::{Mutex, MutexGuard};

use zeroize::Zeroizing;

/// Values shorter than this, in characters, are printed as they are.
const MIN_CHARS: usize = 4;

/// A value endorse filled in, and where it came from.
struct Filled {
    label: String,
    value: Zeroizing<String>,
}

static FILLED: Mutex<Vec<Filled>> = Mutex::new(Vec::new());

fn filled() -> MutexGuard<'static, Vec<Filled>> {
    // A panic while holding the lock leaves the list as it was: still usable.
    FILLED.lock().unwrap_or_else(|e| e.into_inner())
}

/// Reads an environment variable for a profile's values, as
/// [`endorse_config::process_var`] does, and records what it gives as
/// `${env.NAME}`.
pub fn var(name: &str) -> Option<String> {
    let value = endorse_config::process_var(name)?;
    note(&format!("${{env.{name}}}"), &value);
    Some(value)
}

/// Records a value that came from elsewhere, printed as `label` from now on.
pub fn note(label: &str, value: &str) {
    record(&mut filled(), label, value);
}

/// `s` with every recorded value replaced by where it came from.
pub fn text(s: &str) -> String {
    replace(s, &filled())
}

/// Adds `value` to `list` unless it's empty or already there: the first
/// label a value is recorded with is the one it keeps.
fn record(list: &mut Vec<Filled>, label: &str, value: &str) {
    if value.is_empty() || list.iter().any(|f| f.value.as_str() == value) {
        return;
    }
    list.push(Filled {
        label: label.to_string(),
        value: Zeroizing::new(value.to_string()),
    });
}

/// `s` with each value in `list` of at least [`MIN_CHARS`] characters, as
/// it is and as `{:?}` escapes it, replaced by its label. Longer values are
/// tried first, so one that contains another is replaced whole; the text is
/// read once from start to end, so a label put in is never replaced itself.
fn replace(s: &str, list: &[Filled]) -> String {
    let mut needles: Vec<(Zeroizing<String>, &str)> = Vec::new();
    for f in list {
        if f.value.chars().count() < MIN_CHARS {
            continue;
        }
        let escaped = Zeroizing::new(f.value.escape_debug().to_string());
        if *escaped != *f.value {
            needles.push((escaped, &f.label));
        }
        needles.push((f.value.clone(), &f.label));
    }
    if needles.is_empty() {
        return s.to_string();
    }
    needles.sort_by_key(|(value, _)| std::cmp::Reverse(value.len()));

    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    'text: while let Some(c) = rest.chars().next() {
        for (value, label) in &needles {
            if rest.starts_with(value.as_str()) {
                out.push_str(label);
                rest = &rest[value.len()..];
                continue 'text;
            }
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[(&str, &str)]) -> Vec<Filled> {
        let mut list = Vec::new();
        for (label, value) in entries {
            record(&mut list, label, value);
        }
        list
    }

    #[test]
    fn longer_values_are_replaced_first() {
        let l = list(&[("${env.SHORT}", "secret"), ("${env.LONG}", "secret-two")]);
        assert_eq!(
            replace("a secret-two and a secret", &l),
            "a ${env.LONG} and a ${env.SHORT}"
        );
    }

    #[test]
    fn the_debug_form_is_replaced_too() {
        let l = list(&[("${env.PATHY}", r#"C:\keys\"q".pfx"#)]);
        let message = format!("can't read {:?}", r#"C:\keys\"q".pfx"#);
        assert_eq!(replace(&message, &l), "can't read \"${env.PATHY}\"");
        assert_eq!(
            replace(r#"plain C:\keys\"q".pfx"#, &l),
            "plain ${env.PATHY}"
        );
    }

    #[test]
    fn values_under_four_characters_are_left() {
        let l = list(&[("${env.THREE}", "eus"), ("${env.FOUR}", "west")]);
        assert_eq!(replace("eus and west", &l), "eus and ${env.FOUR}");
    }

    #[test]
    fn the_first_label_wins() {
        let l = list(&[("${env.FIRST}", "value"), ("${input.second}", "value")]);
        assert_eq!(l.len(), 1);
        assert_eq!(replace("the value", &l), "the ${env.FIRST}");
    }

    #[test]
    fn nothing_recorded_leaves_the_text() {
        assert_eq!(replace("a secret message", &[]), "a secret message");
        assert_eq!(replace("", &[]), "");
    }

    #[test]
    fn labels_put_in_are_not_replaced_again() {
        let l = list(&[("${env.A}", "long-value"), ("${env.B}", "env.A")]);
        assert_eq!(replace("long-value", &l), "${env.A}");
    }
}
