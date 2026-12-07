//! Asking for input values at a terminal.

use std::io::{BufRead, IsTerminal, Write};

use endorse_config::{Prompter, is_ci, process_var};

/// Prompts on the terminal. Secret answers aren't echoed.
pub struct Terminal;

impl Prompter for Terminal {
    fn ask(&self, question: &str, secret: bool) -> Result<String, String> {
        let question = format!("{}: ", question.trim_end_matches([':', ' ']));
        if secret {
            let answer = rpassword::prompt_password(question).map_err(|e| e.to_string())?;
            crate::redact::note("[hidden]", &answer);
            return Ok(answer);
        }
        // The question is the profile's `prompt`, fixed text with no
        // placeholders, so it's printed as it is, not through `redact`.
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

/// Whether prompting is allowed: standard input is a terminal and this
/// isn't a CI run. A pseudo-terminal on a CI runner must never hang a job
/// waiting for an answer.
pub fn interactive() -> bool {
    std::io::stdin().is_terminal() && !is_ci(&process_var)
}
