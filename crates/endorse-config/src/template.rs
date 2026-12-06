//! `${input.name}`, `${env.NAME}` and `$$` in setting values.

/// A piece of a setting value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Part {
    Text(String),
    Input(String),
    Env(String),
}

/// Splits a value into text and placeholders. Errors describe the problem
/// without the setting's name, which the caller adds.
pub(crate) fn parse(value: &str) -> Result<Vec<Part>, String> {
    let mut parts = Vec::new();
    let mut text = String::new();
    let mut rest = value;
    while let Some(i) = rest.find('$') {
        text.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        if let Some(r) = after.strip_prefix('$') {
            text.push('$');
            rest = r;
            continue;
        }
        let Some(inner) = after.strip_prefix('{') else {
            return Err(
                "a lone `$`: write `$$` for a dollar sign, or `${input.name}` / `${env.NAME}`"
                    .into(),
            );
        };
        let end = inner
            .find('}')
            .ok_or_else(|| "`${` without a closing `}`".to_string())?;
        let reference = &inner[..end];
        let part = match reference.split_once('.') {
            Some(("input", name)) if valid_name(name) => Part::Input(name.to_string()),
            Some(("env", name)) if valid_name(name) => Part::Env(name.to_string()),
            _ => {
                return Err(format!(
                    "`${{{reference}}}` isn't `${{input.name}}` or `${{env.NAME}}`"
                ));
            }
        };
        if !text.is_empty() {
            parts.push(Part::Text(std::mem::take(&mut text)));
        }
        parts.push(part);
        rest = &inner[end + 1..];
    }
    text.push_str(rest);
    if !text.is_empty() {
        parts.push(Part::Text(text));
    }
    Ok(parts)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_and_placeholders() {
        assert_eq!(parse("abc").unwrap(), [Part::Text("abc".into())]);
        assert_eq!(
            parse("${env.HOME}/keys/${input.name}.pfx").unwrap(),
            [
                Part::Env("HOME".into()),
                Part::Text("/keys/".into()),
                Part::Input("name".into()),
                Part::Text(".pfx".into()),
            ]
        );
        assert_eq!(parse("cost $$5").unwrap(), [Part::Text("cost $5".into())]);
        assert!(parse("").unwrap().is_empty());
    }

    #[test]
    fn mistakes() {
        for bad in [
            "$x",
            "${input.x",
            "${foo.bar}",
            "${input.}",
            "${env.A B}",
            "${input}",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
