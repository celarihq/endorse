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
//! The net must not compare a file's own text with the record: a pull
//! request could write guesses into the project's file as plain text, and
//! a guess that came out replaced in the job's log would tell its author
//! the secret. So messages mark the text the files wrote
//! ([`endorse_core::mark`]): errors from reading and checking a file are
//! marked whole but for the files' paths; later messages mark each name,
//! setting and key they quote; and the text a signing server or timestamp
//! server writes, which a project's file chooses, is marked too. [`text`]
//! replaces values only outside marks, and prints marked text as it is,
//! without its marks. A message shows a setting as the files wrote it
//! (`${env.KEY}`, `keys/${env.NAME}.pfx`), never as it was filled in; and
//! [`quoted`] marks the places where an error from key code quotes a
//! setting the files wrote plainly, unless that would split a recorded
//! value it quotes.
//!
//! Not covered: values shorter than four characters, which are shown as
//! they are, since replacing "1" or "eus" everywhere would mangle messages;
//! panic messages; and a message from key code that quotes both a setting
//! written plainly and a recorded value equal to it, where both are shown
//! as written, so a guess written into such a setting is printed in the
//! place of the value when it is right. Key code's messages are otherwise
//! taken as unmarked, so text a third party echoes back in them (a Certum
//! or Azure error that repeats the account or card a file wrote, say) is
//! marked only where it equals such a setting exactly.

use std::sync::{Mutex, MutexGuard};

use endorse_core::mark::{self, Part};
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

/// `s` with every recorded value replaced by where it came from, in the
/// text outside marks, and the marked text as it is, without its marks.
pub fn text(s: &str) -> String {
    replace(s, &filled())
}

/// `message`, which key code, a timestamp client or the program made and
/// which may quote a profile's settings, with each setting shown as the
/// files wrote it: every place it quotes a setting `written` holds as
/// plain text (as it is, or as `{:?}` prints it) marked, and every place
/// it quotes what a setting written with a placeholder was filled in to
/// replaced by that setting as written.
///
/// A place is marked only if it holds each recorded value it overlaps
/// whole, so that plain text which happens to be part of a value can't
/// split that value where the message quotes it and keep [`text`] from
/// replacing it. Text already marked is left as it is.
pub fn quoted(message: &str, written: &endorse_config::AsWritten) -> String {
    quote(message, written, &filled())
}

fn quote(message: &str, written: &endorse_config::AsWritten, list: &[Filled]) -> String {
    let needles = needles(list);
    let mut plain: Vec<String> = Vec::new();
    for value in written.plain.iter().filter(|v| !v.is_empty()) {
        let debug = format!("{value:?}");
        plain.push(debug);
        plain.push(value.clone());
    }
    plain.sort_by_key(|v| std::cmp::Reverse(v.len()));
    plain.dedup();
    let mut fills: Vec<(String, &str)> = Vec::new();
    for (used, shown) in written.filled.iter().filter(|(used, _)| !used.is_empty()) {
        fills.push((format!("{used:?}"), shown.as_str()));
        fills.push((used.clone(), shown.as_str()));
    }
    fills.sort_by_key(|(used, _)| std::cmp::Reverse(used.len()));

    let mut out = String::with_capacity(message.len());
    let mut run = String::new();
    for part in mark::parts(message) {
        match part {
            Part::Other(t) => run.push_str(t),
            Part::Written(t) => {
                out.push_str(&quote_run(&run, &needles, &plain, &fills));
                run.clear();
                out.push_str(&mark::written(t));
            }
        }
    }
    out.push_str(&quote_run(&run, &needles, &plain, &fills));
    out
}

/// `run`, unmarked text, with the places that quote `plain` marked and
/// those that quote a value in `fills` replaced, as [`quoted`] says.
fn quote_run(
    run: &str,
    needles: &[(Zeroizing<String>, &str)],
    plain: &[String],
    fills: &[(String, &str)],
) -> String {
    let recorded = spans(run, needles);
    // Whether `[a, b)` holds whole every recorded value it touches.
    let fits = |a: usize, b: usize| {
        recorded
            .iter()
            .all(|&(c, d, _)| d <= a || b <= c || (a <= c && d <= b))
    };
    let mut out = String::with_capacity(run.len());
    let mut from = 0;
    let mut at = 0;
    while at < run.len() {
        let rest = &run[at..];
        // Places next to each other are taken as one, so that two plain
        // values side by side can't together be a recorded value that
        // neither holds whole.
        let mut end = at;
        while let Some(p) = plain.iter().find(|p| run[end..].starts_with(p.as_str())) {
            end += p.len();
        }
        if end > at && fits(at, end) {
            out.push_str(&fill(&run[from..at], fills));
            out.push_str(&mark::written(&run[at..end]));
            at = end;
            from = end;
            continue;
        }
        at += rest.chars().next().map_or(1, char::len_utf8);
    }
    out.push_str(&fill(&run[from..], fills));
    out
}

/// `text` with each value in `fills` replaced by how it's shown.
fn fill(text: &str, fills: &[(String, &str)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    'text: while let Some(c) = rest.chars().next() {
        for (used, shown) in fills {
            if rest.starts_with(used.as_str()) {
                out.push_str(shown);
                rest = &rest[used.len()..];
                continue 'text;
            }
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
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
/// it is and as `{:?}` escapes it, replaced by its label, in the text
/// outside marks; marked text is kept as it is, and the marks go. Each
/// stretch of unmarked text is read whole, however many marks a message
/// holds elsewhere.
fn replace(s: &str, list: &[Filled]) -> String {
    let needles = needles(list);
    let mut out = String::with_capacity(s.len());
    let mut run = String::new();
    for part in mark::parts(s) {
        match part {
            Part::Other(t) => run.push_str(t),
            Part::Written(t) => {
                out.push_str(&replace_run(&run, &needles));
                run.clear();
                out.push_str(t);
            }
        }
    }
    out.push_str(&replace_run(&run, &needles));
    out
}

/// What [`replace`] looks for: each value in `list` of at least
/// [`MIN_CHARS`] characters, as it is and as `{:?}` escapes it, with its
/// label, longest first, so one that contains another is replaced whole.
fn needles(list: &[Filled]) -> Vec<(Zeroizing<String>, &str)> {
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
    needles.sort_by_key(|(value, _)| std::cmp::Reverse(value.len()));
    needles
}

/// Where in `s` [`replace`] puts a label, as (start, end, label). The text
/// is read once from start to end, so a label put in is never replaced
/// itself.
fn spans<'n>(s: &str, needles: &[(Zeroizing<String>, &'n str)]) -> Vec<(usize, usize, &'n str)> {
    let mut found = Vec::new();
    let mut at = 0;
    'text: while let Some(c) = s[at..].chars().next() {
        for (value, label) in needles {
            if s[at..].starts_with(value.as_str()) {
                found.push((at, at + value.len(), *label));
                at += value.len();
                continue 'text;
            }
        }
        at += c.len_utf8();
    }
    found
}

/// `run`, unmarked text, with each recorded value in it replaced.
fn replace_run(run: &str, needles: &[(Zeroizing<String>, &str)]) -> String {
    let mut out = String::with_capacity(run.len());
    let mut from = 0;
    for (start, end, label) in spans(run, needles) {
        out.push_str(&run[from..start]);
        out.push_str(label);
        from = end;
    }
    out.push_str(&run[from..]);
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
    fn marked_text_is_printed_as_written() {
        let l = list(&[("${env.SECRET}", "hunter22")]);
        // A guess in the file's text is shown as it is, even when it is a
        // recorded value; the program's own text beside it is still read.
        let message = format!(
            "description {} and the key's hunter22",
            mark::written("hunter22")
        );
        assert_eq!(
            replace(&message, &l),
            "description hunter22 and the key's ${env.SECRET}"
        );
        // A guess that only holds the value is shown as it is too.
        let message = format!("x{}y", mark::written("a hunter22 b"));
        assert_eq!(replace(&message, &l), "xa hunter22 by");
    }

    #[test]
    fn unmarked_text_is_read_whole_across_marks() {
        let l = list(&[("${env.SECRET}", "hunter22")]);
        // An empty span is no span, so it doesn't split a value.
        let message = format!("hun{}ter22", mark::written(""));
        assert_eq!(replace(&message, &l), "${env.SECRET}");
    }

    #[test]
    fn text_cannot_mark_itself() {
        let l = list(&[("${env.SECRET}", "hunter22")]);
        // Noncharacters and mark-like sequences in unmarked text open and
        // close nothing.
        for hostile in [
            "\u{fdd0}0123456789abcdef\u{fdd1}hunter22\u{fdd2}0123456789abcdef\u{fdd3}",
            "\u{fdd0}hunter22\u{fdd2}",
        ] {
            let out = replace(hostile, &l);
            assert!(out.contains("${env.SECRET}"), "{out:?}");
            assert!(!out.contains("hunter22"), "{out:?}");
        }
        // Nor in text handed to `written`: it can't close its span to put
        // a value outside, nor leave marks behind.
        let stray_end = mark::written("x").replace('x', "");
        let message = mark::written(&format!("guess{stray_end}hunter22"));
        assert_eq!(replace(&message, &l), "guesshunter22");
        assert_eq!(replace(&mark::written("a\u{fdd0}b"), &l), "ab");
    }

    #[test]
    fn an_unfinished_span_is_read_as_unmarked() {
        let l = list(&[("${env.SECRET}", "hunter22")]);
        let start = mark::written("x").split('x').next().unwrap().to_string();
        let message = format!("a {start}hunter22");
        assert_eq!(replace(&message, &l), "a ${env.SECRET}");
    }

    #[test]
    fn another_processs_marks_are_not_honoured() {
        let l = list(&[("${env.SECRET}", "hunter22")]);
        // Marks as another process might have made them, with its own
        // value between the noncharacters.
        let theirs = "\u{fdd0}00000000000000ff\u{fdd1}hunter22\u{fdd2}00000000000000ff\u{fdd3}";
        let out = replace(theirs, &l);
        assert!(out.contains("${env.SECRET}"), "{out:?}");
        assert!(!out.contains("hunter22"), "{out:?}");
    }

    fn as_written(plain: &[&str], filled: &[(&str, &str)]) -> endorse_config::AsWritten {
        endorse_config::AsWritten {
            plain: plain.iter().map(|p| p.to_string()).collect(),
            filled: filled
                .iter()
                .map(|(used, shown)| (used.to_string(), mark::written(shown)))
                .collect(),
        }
    }

    #[test]
    fn quoting_marks_what_the_files_wrote() {
        let l = list(&[("${env.SECRET}", "hunter22")]);
        let w = as_written(&["hunter22", "card-1"], &[]);
        // The token's label the file wrote equals the secret: shown as
        // written, as is the card, in both of their forms.
        let message = "no token \"hunter22\" with card card-1";
        let quoted = quote(message, &w, &l);
        assert_eq!(replace(&quoted, &l), message);
        let message = format!("no token {:?}", "hunter22");
        assert_eq!(replace(&quote(&message, &w, &l), &l), message);
    }

    #[test]
    fn quoting_shows_a_filled_setting_as_written() {
        let l = list(&[("${env.KEY_NAME}", "zq7")]);
        let w = as_written(&[], &[("/project/zq7", "${env.KEY_NAME}")]);
        let message = "reading /project/zq7: not found";
        assert_eq!(
            replace(&quote(message, &w, &l), &l),
            "reading ${env.KEY_NAME}: not found"
        );
    }

    #[test]
    fn quoting_never_splits_a_value_key_code_quoted() {
        // The real mistake: key code quotes a recorded value. Plain text
        // that is only part of it, alone or side by side, leaves it whole.
        let l = list(&[("${env.LABEL}", "token-label-9")]);
        for plain in [
            &["label"][..],
            &["e"],
            &["token-", "lab"],
            &["n-l"],
            &["the token tok"],
        ] {
            let w = as_written(plain, &[]);
            let message = "the token token-label-9 has no key label";
            let out = replace(&quote(message, &w, &l), &l);
            assert_eq!(out, "the token ${env.LABEL} has no key label", "{plain:?}");
        }
        // Text already marked is left as it is.
        let w = as_written(&["label"], &[]);
        let message = format!("{} token-label-9", mark::written("server's label"));
        assert_eq!(
            replace(&quote(&message, &w, &l), &l),
            "server's label ${env.LABEL}"
        );
    }

    #[test]
    fn labels_put_in_are_not_replaced_again() {
        let l = list(&[("${env.A}", "long-value"), ("${env.B}", "env.A")]);
        assert_eq!(replace("long-value", &l), "${env.A}");
    }
}
