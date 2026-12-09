//! Asking for input values at a terminal.

use std::io::{BufRead, IsTerminal, Write};

use endorse_config::{Prompter, is_ci, process_var};

/// Prompts on the terminal. Secret answers aren't echoed.
pub struct Terminal;

impl Prompter for Terminal {
    fn ask(&self, question: &str, secret: bool) -> Result<String, String> {
        let question = shown(question);
        if secret {
            let answer = rpassword::prompt_password(question).map_err(|e| e.to_string())?;
            crate::redact::note("[hidden]", &answer);
            return Ok(answer);
        }
        // The question is fixed text with no placeholders, so it isn't put
        // through `redact`.
        std::eprint!("{question}");
        std::io::stderr().flush().map_err(|e| e.to_string())?;
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }
}

/// The question as it's shown, ending in `: `. It's the profile's `prompt`,
/// which the repository wrote, so nothing in it may act on the terminal or
/// start a line.
fn shown(question: &str) -> String {
    format!(
        "{}: ",
        endorse_core::one_line(question.trim_end_matches([':', ' ']))
    )
}

/// Whether prompting is allowed: standard input is a terminal and this
/// isn't a CI run. A pseudo-terminal on a CI runner must never hang a job
/// waiting for an answer.
pub fn interactive() -> bool {
    std::io::stdin().is_terminal() && !is_ci(&process_var)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_is_shown_on_one_line_with_nothing_hidden() {
        assert_eq!(
            shown("Password for signer.pfx"),
            "Password for signer.pfx: "
        );
        assert_eq!(shown("PIN: "), "PIN: ");
        assert_eq!(
            shown("PIN\u{1b}]0;title\u{7}\n::error::x\u{202e}"),
            "PIN\\u{1b}]0;title\\u{7}\\u{a}::error::x\\u{202e}: "
        );
    }
}
