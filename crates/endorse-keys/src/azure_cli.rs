//! Tokens from the Azure CLI, for Azure profiles with `auth = "azure-cli"`:
//! endorse signs as whoever ran `az login`.

use std::io::ErrorKind;
use std::process::{Command, Stdio};

use endorse_core::azure::{RESOURCE, token_from_azure_cli};
use zeroize::Zeroizing;

/// The CLI's launcher: a batch file on Windows, which `Command` doesn't
/// find without its extension.
#[cfg(windows)]
const PROGRAM: &str = "az.cmd";
#[cfg(not(windows))]
const PROGRAM: &str = "az";

/// A token for the signing service and when it ends (seconds since 1970).
pub fn token(tenant: Option<&str>) -> Result<(Zeroizing<String>, u64), String> {
    token_from(PROGRAM, tenant)
}

fn token_from(program: &str, tenant: Option<&str>) -> Result<(Zeroizing<String>, u64), String> {
    let mut command = Command::new(program);
    command.args([
        "account",
        "get-access-token",
        "--resource",
        RESOURCE,
        "--output",
        "json",
    ]);
    if let Some(tenant) = tenant {
        // Goes through cmd.exe on Windows, so only plain names pass.
        if tenant.is_empty()
            || !tenant
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(format!(
                "the Azure tenant ID {tenant:?} should be a GUID or a domain name"
            ));
        }
        command.args(["--tenant", tenant]);
    }
    let out = command
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| match e.kind() {
            ErrorKind::NotFound => {
                "the Azure CLI isn't installed, or `az` isn't on PATH; it's needed for \
                 `auth = \"azure-cli\"`"
                    .to_string()
            }
            _ => format!("running the Azure CLI: {e}"),
        })?;
    let stdout = Zeroizing::new(out.stdout);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let reason = stderr
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("ERROR"))
            .or_else(|| stderr.lines().map(str::trim).find(|l| !l.is_empty()))
            .map(|l| format!(": {}", l.chars().take(300).collect::<String>()))
            .unwrap_or_default();
        return Err(format!(
            "`az account get-access-token` failed{reason}; check `az login`"
        ));
    }
    token_from_azure_cli(&stdout).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Held by each test from writing its stand-in to running it. On Linux
    /// a process being started by one thread briefly holds every file the
    /// program has open, so a stand-in another test is still writing can't
    /// be run then ("Text file busy").
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A stand-in for `az` that prints `stdout`, or fails with `stderr`.
    fn fake_az(dir: &std::path::Path, stdout: &str, stderr: Option<&str>) -> String {
        std::fs::create_dir_all(dir).unwrap();
        #[cfg(windows)]
        {
            let path = dir.join("az.cmd");
            let body = match stderr {
                Some(e) => format!("@echo {e} 1>&2\r\n@exit /b 1\r\n"),
                None => format!("@echo {stdout}\r\n"),
            };
            std::fs::write(&path, body).unwrap();
            path.to_string_lossy().into_owned()
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = dir.join("az");
            // Here-documents, so quotes in the text reach the output as
            // they are.
            let body = match stderr {
                Some(e) => format!("#!/bin/sh\ncat >&2 <<'EOF'\n{e}\nEOF\nexit 1\n"),
                None => format!("#!/bin/sh\ncat <<'EOF'\n{stdout}\nEOF\n"),
            };
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path.to_string_lossy().into_owned()
        }
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("endorse-az-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn reads_the_token_az_prints() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let dir = scratch("ok");
        let az = fake_az(
            &dir,
            r#"{"accessToken": "tok", "expires_on": 1796580000, "tokenType": "Bearer"}"#,
            None,
        );
        let (token, end) = token_from(&az, Some("contoso.onmicrosoft.com")).unwrap();
        assert_eq!((token.as_str(), end), ("tok", 1_796_580_000));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn explains_why_az_failed() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let dir = scratch("fail");
        let az = fake_az(
            &dir,
            "",
            Some("ERROR: Please run 'az login' to setup account."),
        );
        let err = token_from(&az, None).unwrap_err();
        assert!(
            err.contains("ERROR: Please run 'az login' to setup account."),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        let err = token_from(&dir.join("missing-az").to_string_lossy(), None).unwrap_err();
        assert!(err.contains("isn't installed"), "{err}");
        assert!(token_from("az", Some("a&b")).unwrap_err().contains("GUID"));
    }
}
