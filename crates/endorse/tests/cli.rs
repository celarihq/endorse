//! Runs the `endorse` binary against profiles in a temporary project.
//! Timestamping is off or pointed at a closed local port, so no test uses
//! the network.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../endorse-core/tests/fixtures"
);

/// A project folder with keys, an executable and an endorse.toml.
struct Project(PathBuf);

impl Project {
    fn new(name: &str, toml: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("endorse-cli-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("keys")).unwrap();
        fs::create_dir_all(dir.join("build").join("out")).unwrap();
        for f in [
            "leaf-aes.pfx",
            "leaf-aes.key",
            "leaf.key",
            "leaf.pem",
            "chain.pem",
            "tls.key",
            "tls.pem",
        ] {
            fs::copy(Path::new(FIXTURES).join(f), dir.join("keys").join(f)).unwrap();
        }
        fs::copy(
            Path::new(FIXTURES).join("tiny-x86_64.exe"),
            dir.join("build").join("out").join("app.exe"),
        )
        .unwrap();
        fs::write(dir.join("endorse.toml"), toml).unwrap();
        Self(dir)
    }

    fn app(&self) -> PathBuf {
        self.0.join("build").join("out").join("app.exe")
    }

    /// Runs endorse from `build/out`, so the config is found two levels up.
    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_endorse"));
        cmd.current_dir(self.0.join("build").join("out")).args(args);
        for var in [
            "ENDORSE_CONFIG",
            "ENDORSE_PROFILE",
            "ENDORSE_KEY_PASSWORD",
            "SIGN_PFX_PASSWORD",
            "CERTUM_EMAIL",
            "CERTUM_OTP",
            "CERTUM_CLIENT_ID",
            "CERTUM_CLIENT_SECRET",
            "ENDORSE_AGENT_DIR",
            "CI",
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        ] {
            cmd.env_remove(var);
        }
        // Never the developer's own user file.
        cmd.env("ENDORSE_USER_CONFIG", self.0.join("user-config.toml"));
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    }

    fn is_signed(&self) -> bool {
        let bytes = fs::read(self.app()).unwrap();
        bytes.len()
            > fs::metadata(Path::new(FIXTURES).join("tiny-x86_64.exe"))
                .unwrap()
                .len() as usize
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

const PFX_PROFILE: &str = r#"
[profiles.release]
provider = "file"
key = "keys/leaf-aes.pfx"
password = "${input.pfx_password}"
description = "Test App"
timestamp = false

[profiles.release.inputs.pfx_password]
env = "SIGN_PFX_PASSWORD"
prompt = "Password for leaf-aes.pfx"
secret = true
"#;

#[test]
fn signs_with_a_profile_found_in_a_parent_folder() {
    let p = Project::new("pfx", PFX_PROFILE);
    let out = p.run(
        &["-v", "sign", "app.exe"],
        &[("SIGN_PFX_PASSWORD", "test-password")],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("(no timestamp)"), "{}", stderr(&out));
    assert!(p.is_signed());
}

#[test]
fn a_missing_secret_in_ci_fails_naming_the_variable() {
    let p = Project::new("ci", PFX_PROFILE);
    let out = p.run(&["sign", "app.exe"], &[("CI", "true")]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("set SIGN_PFX_PASSWORD"), "{err}");
    assert!(err.contains("profile \"release\""), "{err}");
    assert!(!p.is_signed(), "nothing signed");
}

#[test]
fn input_on_the_command_line() {
    let p = Project::new("input", PFX_PROFILE);
    let out = p.run(
        &["sign", "--input", "pfx_password=test-password", "app.exe"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(p.is_signed());
}

#[test]
fn a_wrong_password_is_reported() {
    let p = Project::new("wrongpw", PFX_PROFILE);
    let out = p.run(&["sign", "app.exe"], &[("SIGN_PFX_PASSWORD", "nope")]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("wrong password"), "{}", stderr(&out));
    assert!(!p.is_signed());
}

#[test]
fn choosing_between_profiles() {
    let two = format!(
        "{PFX_PROFILE}\n[profiles.pem]\nprovider = \"file\"\nkey = \"keys/leaf.key\"\ncert = \"keys/chain.pem\"\ntimestamp = false\n"
    );
    let p = Project::new("two", &two);
    let out = p.run(&["sign", "app.exe"], &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("choose one with --profile"),
        "{}",
        stderr(&out)
    );

    let out = p.run(&["sign", "-p", "pem", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(p.is_signed());

    let out = p.run(&["sign", "app.exe"], &[("ENDORSE_PROFILE", "nope")]);
    assert!(
        stderr(&out).contains("no profile \"nope\""),
        "{}",
        stderr(&out)
    );
}

#[test]
fn key_flag_still_works_without_a_config() {
    let p = Project::new("adhoc", "");
    fs::remove_file(p.0.join("endorse.toml")).unwrap();
    let key = p.0.join("keys").join("leaf.key");
    let chain = p.0.join("keys").join("chain.pem");
    let out = p.run(
        &[
            "sign",
            "--no-timestamp",
            "--key",
            key.to_str().unwrap(),
            "--cert",
            chain.to_str().unwrap(),
            "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));

    let out = p.run(&["sign", "app.exe"], &[]);
    assert!(
        stderr(&out).contains("pass --key, or add an endorse.toml"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn key_and_profile_conflict() {
    let p = Project::new("conflict", PFX_PROFILE);
    let out = p.run(&["sign", "-p", "release", "--key", "x.pem", "app.exe"], &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("--key and --profile"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_typo_in_the_file_is_an_error_with_its_line() {
    let p = Project::new(
        "typo",
        "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\npasword = \"x\"\n",
    );
    let out = p.run(&["sign", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("line 4") && err.contains("pasword"), "{err}");
}

#[test]
fn profile_timestamp_servers_are_used() {
    // A closed local port: the preflight fails at once, naming the
    // profile's server, and nothing is signed.
    let toml = PFX_PROFILE.replace(
        "timestamp = false",
        "[profiles.release.timestamp]\nurls = [\"http://127.0.0.1:9\"]\nretries = 1",
    );
    let p = Project::new("tsprofile", &toml);
    let out = p.run(
        &["sign", "app.exe"],
        &[("SIGN_PFX_PASSWORD", "test-password")],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("http://127.0.0.1:9") && err.contains("nothing was signed"),
        "{err}"
    );
    assert!(!p.is_signed());

    // Sign without a timestamp, then `endorse timestamp` uses the same
    // server, without needing the key's password.
    let out = p.run(
        &["sign", "--no-timestamp", "app.exe"],
        &[("SIGN_PFX_PASSWORD", "test-password")],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let out = p.run(&["timestamp", "app.exe"], &[("CI", "true")]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("http://127.0.0.1:9"), "{err}");
    assert!(
        !err.contains("SIGN_PFX_PASSWORD"),
        "no key inputs needed: {err}"
    );
}

const CERTUM_PROFILE: &str = r#"
[profiles.certum]
provider = "certum"
endpoint = "http://127.0.0.1:9"
email = "${env.CERTUM_EMAIL}"
otp = "${input.otp}"
client_id = "${env.CERTUM_CLIENT_ID}"
client_secret = "${env.CERTUM_CLIENT_SECRET}"
timestamp = false

[profiles.certum.inputs.otp]
env = "CERTUM_OTP"
prompt = "Certum one-time code"
secret = true
"#;

#[test]
fn a_certum_profile_in_ci_names_what_is_missing() {
    let p = Project::new("certum-ci", CERTUM_PROFILE);
    let out = p.run(&["sign", "app.exe"], &[("CI", "true")]);
    assert!(!out.status.success());
    let err = stderr(&out);
    for var in [
        "CERTUM_EMAIL",
        "CERTUM_OTP",
        "CERTUM_CLIENT_ID",
        "CERTUM_CLIENT_SECRET",
    ] {
        assert!(err.contains(var), "{var} in: {err}");
    }
    assert!(!p.is_signed());
}

#[test]
fn github_oidc_outside_actions_says_what_it_needs() {
    let p = Project::new(
        "azure-oidc",
        r#"
[profiles.azure]
provider = "azure"
auth = "github-oidc"
endpoint = "https://eus.codesigning.azure.net"
account = "a"
certificate_profile = "p"
tenant_id = "t"
client_id = "c"
"#,
    );
    let out = p.run(&["sign", "--no-preflight", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("id-token: write") && err.contains("ACTIONS_ID_TOKEN_REQUEST_URL"),
        "{err}"
    );
    assert!(!p.is_signed());
}

#[test]
fn an_unreachable_certum_fails_without_touching_the_file() {
    // A closed local port: the login can't start.
    let p = Project::new("certum-down", CERTUM_PROFILE);
    let out = p.run(
        &["sign", "app.exe"],
        &[
            ("CERTUM_EMAIL", "signer@example.com"),
            ("CERTUM_OTP", "123456"),
            ("CERTUM_CLIENT_ID", "id"),
            ("CERTUM_CLIENT_SECRET", "very-secret"),
        ],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("Certum: can't reach http://127.0.0.1:9"),
        "{err}"
    );
    assert!(
        !err.contains("very-secret") && !err.contains("123456"),
        "{err}"
    );
    assert!(!p.is_signed());
}

#[test]
fn a_certificate_alone_gets_a_warning_unless_aia_is_off() {
    // The test leaf has no AIA link, so there's nothing to fetch and no
    // network is used; endorse says the intermediates may be missing.
    let p = Project::new("aia", "");
    fs::remove_file(p.0.join("endorse.toml")).unwrap();
    let key = p.0.join("keys").join("leaf.key");
    let leaf = p.0.join("keys").join("leaf.pem");
    let args = |extra: &[&'static str]| {
        let mut a = vec![
            "sign".to_string(),
            "--no-timestamp".into(),
            "--key".into(),
            key.to_str().unwrap().into(),
            "--cert".into(),
            leaf.to_str().unwrap().into(),
        ];
        a.extend(extra.iter().map(|s| s.to_string()));
        a.push("app.exe".into());
        a
    };
    let run = |a: Vec<String>| {
        let refs: Vec<&str> = a.iter().map(String::as_str).collect();
        p.run(&refs, &[])
    };
    let out = run(args(&[]));
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("warning: the signature may lack intermediate certificates")
            && err.contains("names no URL"),
        "{err}"
    );
    assert!(p.is_signed());

    let out = run(args(&["--no-aia"]));
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));
}

#[test]
fn a_tls_certificate_is_refused_before_anything_else() {
    // The timestamp server is a closed local port: had the certificate not
    // been refused first, the preflight would fail instead.
    let p = Project::new(
        "tls",
        r#"
[profiles.tls]
provider = "file"
key = "keys/tls.key"
cert = "keys/tls.pem"

[profiles.tls.timestamp]
urls = ["http://127.0.0.1:9"]
retries = 1
"#,
    );
    let key = p.0.join("keys").join("tls.key");
    let cert = p.0.join("keys").join("tls.pem");
    let out = p.run(
        &[
            "sign",
            "--timestamp-url",
            "http://127.0.0.1:9",
            "--key",
            key.to_str().unwrap(),
            "--cert",
            cert.to_str().unwrap(),
            "app.exe",
        ],
        &[],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains(&format!(
            "{}: the certificate isn't for code signing (its Extended Key Usage leaves it out)",
            key.display()
        )),
        "{err}"
    );
    assert!(!err.contains("127.0.0.1"), "no preflight: {err}");
    assert!(!p.is_signed());

    let out = p.run(&["sign", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("tls.key: the certificate isn't for code signing"),
        "{err}"
    );
    assert!(!err.contains("127.0.0.1"), "no preflight: {err}");
    assert!(!p.is_signed());
}

#[test]
fn a_key_without_a_certificate_cannot_sign_authenticode() {
    let p = Project::new("nocert", "");
    fs::remove_file(p.0.join("endorse.toml")).unwrap();
    // leaf.key holds the key alone. The timestamp server is a closed local
    // port: the key is refused before the preflight would reach it.
    let key = p.0.join("keys").join("leaf.key");
    let out = p.run(
        &[
            "sign",
            "--timestamp-url",
            "http://127.0.0.1:9",
            "--key",
            key.to_str().unwrap(),
            "app.exe",
        ],
        &[],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("Authenticode needs a signing certificate") && err.contains("--cert"),
        "{err}"
    );
    assert!(!err.contains("127.0.0.1"), "no preflight: {err}");
    assert!(!p.is_signed());
}

#[test]
fn logout_forgets_only_certum_sessions() {
    let toml = CERTUM_PROFILE.replace(
        "timestamp = false",
        "timestamp = false\nsession = \"cache\"",
    );
    let p = Project::new("logout", &toml);
    let env = [
        ("CERTUM_EMAIL", "logout-test@example.com"),
        ("CERTUM_CLIENT_ID", "id"),
        ("CERTUM_CLIENT_SECRET", "secret"),
    ];
    let out = p.run(&["logout"], &env);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("there was no saved Certum session for logout-test@example.com"),
        "{}",
        stderr(&out)
    );

    // With nothing to resume, a cache profile logs in as usual: here the
    // service can't be reached, and nothing is kept.
    let mut with_code = env.to_vec();
    with_code.push(("CERTUM_OTP", "123456"));
    let out = p.run(&["sign", "app.exe"], &with_code);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("can't reach"), "{}", stderr(&out));
    let out = p.run(&["logout"], &env);
    assert!(
        stderr(&out).contains("there was no saved"),
        "{}",
        stderr(&out)
    );

    let p = Project::new("logout-file", PFX_PROFILE);
    let out = p.run(&["logout"], &[("SIGN_PFX_PASSWORD", "x")]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("isn't a certum profile"),
        "{}",
        stderr(&out)
    );
}

const AGENT_PROFILE: &str = r#"
[profiles.release]
provider = "file"
key = "keys/leaf-aes.pfx"
password = "${input.pfx_password}"
session = "agent"
timestamp = false

[profiles.release.inputs.pfx_password]
env = "SIGN_PFX_PASSWORD"
prompt = "Password for leaf-aes.pfx"
secret = true
"#;

/// A short, per-test folder for agent sockets (their paths are limited to
/// 107 characters), with the agent stopped however the test ends.
struct Agents<'a> {
    project: &'a Project,
    dir: String,
}

impl<'a> Agents<'a> {
    fn new(project: &'a Project, name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ea-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Self {
            project,
            dir: dir.to_str().unwrap().to_string(),
        }
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut all = vec![("ENDORSE_AGENT_DIR", self.dir.as_str())];
        all.extend_from_slice(env);
        self.project.run(args, &all)
    }

    fn sockets(&self) -> usize {
        fs::read_dir(&self.dir).map(|d| d.count()).unwrap_or(0)
    }
}

impl Drop for Agents<'_> {
    fn drop(&mut self) {
        let _ = self.run(&["agent", "stop"], &[]);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn signing_logs_in_through_the_agent_once() {
    let p = Project::new("agent", AGENT_PROFILE);
    let agents = Agents::new(&p, "sign");

    // No agent yet: one is started, and as it holds no key this run must
    // log in through it, but the password isn't there.
    let out = agents.run(&["sign", "app.exe"], &[("CI", "true")]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("set SIGN_PFX_PASSWORD"),
        "{}",
        stderr(&out)
    );
    assert_eq!(agents.sockets(), 1, "the agent is running, empty");
    let out = agents.run(&["agent", "status"], &[]);
    assert!(
        stderr(&out).contains("nobody has logged in"),
        "{}",
        stderr(&out)
    );

    // With the password, this run logs in through the agent.
    let out = agents.run(
        &["-v", "sign", "app.exe"],
        &[("SIGN_PFX_PASSWORD", "test-password")],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("logging in through the agent"),
        "{}",
        stderr(&out)
    );

    // Later runs need nothing, and give the same file as the key used
    // directly.
    fs::copy(Path::new(FIXTURES).join("tiny-x86_64.exe"), p.app()).unwrap();
    let out = agents.run(&["-v", "sign", "app.exe"], &[("CI", "true")]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("signing through the agent"),
        "{}",
        stderr(&out)
    );
    let through_agent = fs::read(p.app()).unwrap();
    fs::copy(Path::new(FIXTURES).join("tiny-x86_64.exe"), p.app()).unwrap();
    let key = p.0.join("keys").join("leaf.key");
    let chain = p.0.join("keys").join("chain.pem");
    let out = agents.run(
        &[
            "sign",
            "--no-timestamp",
            "--key",
            key.to_str().unwrap(),
            "--cert",
            chain.to_str().unwrap(),
            "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        fs::read(p.app()).unwrap() == through_agent,
        "the files differ"
    );

    let out = agents.run(&["agent", "start", "--input", "pfx_password=x"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("already logged in"),
        "{}",
        stderr(&out)
    );
    let out = agents.run(&["agent", "status"], &[]);
    assert!(
        stderr(&out).contains("endorse Test Signer") && stderr(&out).contains("15 min"),
        "{}",
        stderr(&out)
    );

    let out = agents.run(&["agent", "stop"], &[]);
    assert!(
        stderr(&out).contains("stopped the agent"),
        "{}",
        stderr(&out)
    );
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert_eq!(agents.sockets(), 0, "the socket is removed");
}

#[test]
fn logging_in_ahead_with_agent_start() {
    let p = Project::new("agent-start", AGENT_PROFILE);
    let agents = Agents::new(&p, "start");

    // A wrong password: reported, and the agent stays empty.
    let out = agents.run(&["agent", "start", "--input", "pfx_password=nope"], &[]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("wrong password"), "{}", stderr(&out));
    let out = agents.run(&["agent", "status"], &[]);
    assert!(
        stderr(&out).contains("nobody has logged in"),
        "{}",
        stderr(&out)
    );

    let out = agents.run(
        &["agent", "start"],
        &[("SIGN_PFX_PASSWORD", "test-password")],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("logged in through the agent for profile \"release\""),
        "{}",
        stderr(&out)
    );
    let out = agents.run(&["sign", "app.exe"], &[("CI", "true")]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(p.is_signed());
}

#[test]
fn an_agent_holds_a_key_without_a_certificate() {
    let p = Project::new(
        "agent-bare",
        r#"
[profiles.bare]
provider = "file"
key = "keys/leaf.key"
session = "agent"
timestamp = false
"#,
    );
    let agents = Agents::new(&p, "bare");
    let out = agents.run(&["agent", "start"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains(
            "logged in through the agent for profile \"bare\": an RSA key with no certificate"
        ),
        "{}",
        stderr(&out)
    );
    let out = agents.run(&["agent", "status"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("an RSA key with no certificate"),
        "{}",
        stderr(&out)
    );
    let out = agents.run(&["sign", "app.exe"], &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("Authenticode needs a signing certificate"),
        "{}",
        stderr(&out)
    );
    assert!(!p.is_signed());
}

#[test]
fn an_idle_agent_stops_by_itself() {
    let p = Project::new("agent-idle", AGENT_PROFILE);
    let agents = Agents::new(&p, "idle");
    let out = agents.run(
        &["agent", "start", "--idle", "2s"],
        &[("SIGN_PFX_PASSWORD", "test-password")],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(agents.run(&["agent", "status"], &[]).status.success());
    std::thread::sleep(std::time::Duration::from_secs(4));
    let out = agents.run(&["agent", "status"], &[]);
    assert!(!out.status.success(), "still running: {}", stderr(&out));
    assert_eq!(agents.sockets(), 0, "the socket is removed");
}

#[test]
fn an_encrypted_pem_key_takes_its_password_from_the_environment() {
    let p = Project::new("encrypted-pem", "");
    fs::remove_file(p.0.join("endorse.toml")).unwrap();
    let key = p.0.join("keys").join("leaf-aes.key");
    let chain = p.0.join("keys").join("chain.pem");
    let args = [
        "sign",
        "--no-timestamp",
        "--key",
        key.to_str().unwrap(),
        "--cert",
        chain.to_str().unwrap(),
        "app.exe",
    ];
    let out = p.run(&args, &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("give its password"),
        "{}",
        stderr(&out)
    );
    let out = p.run(&args, &[("ENDORSE_KEY_PASSWORD", "test-password")]);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn the_user_file_supplies_a_password_by_command() {
    let p = Project::new("user-command", PFX_PROFILE);
    let echo = if cfg!(windows) {
        r#"["cmd", "/C", "echo test-password"]"#
    } else {
        r#"["sh", "-c", "echo test-password"]"#
    };
    fs::write(
        p.0.join("user-config.toml"),
        format!("[profiles.release.inputs.pfx_password]\ncommand = {echo}\n"),
    )
    .unwrap();
    let out = p.run(&["sign", "app.exe"], &[("CI", "true")]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(p.is_signed());
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("test-password")
            && !stderr(&out).contains("test-password"),
        "the value is never shown"
    );
}
