//! Marks around text that someone else wrote, for the messages that quote
//! it.
//!
//! endorse keeps the values it fills in from the environment out of what it
//! prints by replacing each one wherever it appears
//! (`endorse_keys::redact`). Text that a project's file wrote, or a server
//! the file names, could hold guesses at those values, and seeing which
//! guess came out replaced would tell its author the value. So a message
//! puts such text between marks ([`written`]), and the replacing leaves
//! marked text as it is.
//!
//! Each mark holds a random value chosen once per process, between Unicode
//! noncharacters, which real text doesn't use. Text from outside can't make
//! a mark without knowing that value, and [`written`] takes anything
//! mark-like out of what it's given, so the text can't close its own span
//! or open another. Only this process's marks count: [`parts`] reads a
//! start mark that has no end mark after it, or an end mark with no start,
//! as nothing, and anything else is text.
//!
//! Marked text is for messages only. It is never stored, signed, written to
//! a file, sent to a service or handed to another process with its marks:
//! whatever leaves the process as text goes through
//! `endorse_keys::redact::text` or [`plain`] first, which take them out.

use std::sync::OnceLock;

/// The noncharacters marks are made of, U+FDD0 to U+FDEF.
const NONCHARACTERS: std::ops::RangeInclusive<char> = '\u{fdd0}'..='\u{fdef}';

/// One process's marks.
struct Marks {
    start: String,
    end: String,
}

impl Marks {
    fn new(key: u64) -> Self {
        Self {
            start: format!("\u{fdd0}{key:016x}\u{fdd1}"),
            end: format!("\u{fdd2}{key:016x}\u{fdd3}"),
        }
    }
}

/// This process's marks, made the first time they're needed.
fn marks() -> &'static Marks {
    static MARKS: OnceLock<Marks> = OnceLock::new();
    MARKS.get_or_init(|| {
        use std::hash::BuildHasher;
        // A RandomState's keys come from the operating system's random
        // numbers, so its hash of anything is a random value; no crate is
        // needed for it.
        Marks::new(std::collections::hash_map::RandomState::new().hash_one(0u8))
    })
}

/// `text` between marks: text that a file or a server wrote, which a
/// message quotes as it is. Anything in it that looks like a mark (a
/// noncharacter, hex digits and a noncharacter), and any noncharacter
/// left, is taken out first. Empty text stays empty, with no marks.
pub fn written(text: &str) -> String {
    written_with(text, marks())
}

fn written_with(text: &str, marks: &Marks) -> String {
    let text = unmarkable(text);
    if text.is_empty() {
        return text;
    }
    format!("{}{text}{}", marks.start, marks.end)
}

/// `text` without anything that could be read as a mark.
fn unmarkable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        if !NONCHARACTERS.contains(&c) {
            out.push(c);
            continue;
        }
        // A whole mark-like sequence goes, so its value doesn't stay
        // behind as text; a noncharacter on its own goes too.
        let digits = rest.len()
            - rest
                .trim_start_matches(|d: char| d.is_ascii_hexdigit())
                .len();
        if let Some(close) = rest[digits..].chars().next()
            && NONCHARACTERS.contains(&close)
        {
            rest = &rest[digits + close.len_utf8()..];
        }
    }
    out
}

/// `text` with this process's marks taken out and everything else kept.
pub fn plain(text: &str) -> String {
    parts(text)
        .map(|part| match part {
            Part::Written(t) | Part::Other(t) => t,
        })
        .collect()
}

/// A piece of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part<'a> {
    /// Text that was between marks, without them.
    Written(&'a str),
    /// Everything else.
    Other(&'a str),
}

/// The pieces of `text`, in order, with this process's marks taken out. No
/// piece is empty.
pub fn parts(text: &str) -> Parts<'_> {
    parts_with(text, marks())
}

fn parts_with<'a>(text: &'a str, marks: &'a Marks) -> Parts<'a> {
    Parts {
        rest: text,
        marks,
        inside: false,
    }
}

/// The pieces of a message, as [`parts`] reads them.
pub struct Parts<'a> {
    rest: &'a str,
    marks: &'a Marks,
    /// Whether `rest` starts inside a span, whose end mark is in it.
    inside: bool,
}

impl<'a> Iterator for Parts<'a> {
    type Item = Part<'a>;

    fn next(&mut self) -> Option<Part<'a>> {
        let (start, end) = (self.marks.start.as_str(), self.marks.end.as_str());
        while !self.rest.is_empty() {
            let rest = self.rest;
            let at_start = rest.find(start);
            let at_end = rest.find(end);
            if self.inside {
                // A span is opened only when its end is there.
                let close = at_end.unwrap_or(rest.len());
                let (piece, after) = match at_start {
                    // A start mark inside a span is dropped.
                    Some(s) if s < close => (&rest[..s], &rest[s + start.len()..]),
                    _ => {
                        self.inside = false;
                        (&rest[..close], rest.get(close + end.len()..).unwrap_or(""))
                    }
                };
                self.rest = after;
                if !piece.is_empty() {
                    return Some(Part::Written(piece));
                }
                continue;
            }
            let (piece, after) = match (at_start, at_end) {
                (None, None) => (rest, ""),
                // An end mark with no start is dropped.
                (s, Some(e)) if s.is_none_or(|s| e < s) => (&rest[..e], &rest[e + end.len()..]),
                (Some(s), _) => {
                    let after = &rest[s + start.len()..];
                    // A start mark with no end after it is dropped, and
                    // what follows it is read as unmarked.
                    self.inside = after.contains(end);
                    (&rest[..s], after)
                }
                (None, Some(_)) => unreachable!("an end mark with no start is matched above"),
            };
            self.rest = after;
            if !piece.is_empty() {
                return Some(Part::Other(piece));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pieces<'a>(text: &'a str, marks: &'a Marks) -> Vec<Part<'a>> {
        parts_with(text, marks).collect()
    }

    #[test]
    fn written_text_comes_back_as_one_piece() {
        let m = Marks::new(7);
        let text = format!("before {} after", written_with("the file's text", &m));
        assert_eq!(
            pieces(&text, &m),
            [
                Part::Other("before "),
                Part::Written("the file's text"),
                Part::Other(" after"),
            ]
        );
        assert_eq!(written_with("", &m), "");
        assert_eq!(pieces("", &m), []);
    }

    #[test]
    fn plain_takes_out_only_the_marks() {
        let text = format!("a {} b {}", written("x y"), written("z"));
        assert_eq!(plain(&text), "a x y b z");
        assert_eq!(plain("nothing marked"), "nothing marked");
    }

    #[test]
    fn written_text_cannot_close_its_span_or_open_another() {
        let m = Marks::new(7);
        // The process's own marks inside the text are taken out whole.
        let hostile = format!("in{}out{}in again", m.end, m.start);
        let text = written_with(&hostile, &m);
        assert_eq!(pieces(&text, &m), [Part::Written("inoutin again")]);
        // So are other mark-like sequences and lone noncharacters.
        let hostile = "a\u{fdd2}00ff\u{fdd3}b\u{fdd0}-c\u{fdef}";
        assert_eq!(
            pieces(&written_with(hostile, &m), &m),
            [Part::Written("ab-c")]
        );
        // And text with nothing left is no span at all.
        assert_eq!(written_with("\u{fdd0}\u{fdd1}", &m), "");
    }

    #[test]
    fn unmarked_text_cannot_open_or_close_a_span() {
        let m = Marks::new(7);
        // Noncharacters in unmarked text are just text.
        let text = "a\u{fdd0}b\u{fdd2}c";
        assert_eq!(pieces(text, &m), [Part::Other(text)]);
        // A stray end mark is dropped; the text around it stays unmarked.
        let text = format!("before{}after", m.end);
        assert_eq!(
            pieces(&text, &m),
            [Part::Other("before"), Part::Other("after")]
        );
        // An end mark before a start mark doesn't close anything either.
        let text = format!("x{}y{}z", m.end, m.start);
        assert_eq!(
            pieces(&text, &m),
            [Part::Other("x"), Part::Other("y"), Part::Other("z")]
        );
    }

    #[test]
    fn an_unfinished_span_is_read_as_unmarked() {
        let m = Marks::new(7);
        let text = format!("a{}b and the rest", m.start);
        assert_eq!(
            pieces(&text, &m),
            [Part::Other("a"), Part::Other("b and the rest")]
        );
        // A start mark inside a span is dropped, and the span goes on.
        let text = format!("{}one{}two{}three", m.start, m.start, m.end);
        assert_eq!(
            pieces(&text, &m),
            [
                Part::Written("one"),
                Part::Written("two"),
                Part::Other("three")
            ]
        );
    }

    #[test]
    fn another_processs_marks_are_not_honoured() {
        let ours = Marks::new(7);
        let theirs = Marks::new(8);
        let text = written_with("guess", &theirs);
        // Not a span here: all of it is text.
        assert_eq!(pieces(&text, &ours), [Part::Other(&text)]);
        // And quoting it takes what looks like marks out.
        assert_eq!(
            pieces(&written_with(&text, &ours), &ours),
            [Part::Written("guess")]
        );
    }

    #[test]
    fn each_process_has_its_own_marks() {
        let m = marks();
        assert_ne!(m.start, Marks::new(0).start);
        assert!(m.start.starts_with('\u{fdd0}') && m.end.starts_with('\u{fdd2}'));
        assert_ne!(m.start, m.end);
    }
}
