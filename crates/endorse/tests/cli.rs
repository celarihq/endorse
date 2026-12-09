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
            "minisign.key",
            "minisign.pub",
            "minisign-nopw.key",
            "minisign-nopw.pub",
            "ec256.key",
            "ec256.pem",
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

    /// Writes the user's own file that every run here reads, for what a
    /// project's file may not set.
    fn user_file(&self, toml: &str) {
        fs::write(self.0.join("user-config.toml"), toml).unwrap();
    }

    /// Runs endorse from `build/out`, so the config is found two levels up.
    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        self.command(args, env).output().unwrap()
    }

    /// As [`run`](Self::run), killed if it takes longer than `limit`.
    fn run_within(
        &self,
        limit: std::time::Duration,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Output {
        let mut child = self
            .command(args, env)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let start = std::time::Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > limit {
                let _ = child.kill();
                panic!("endorse still running after {limit:?}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        child.wait_with_output().unwrap()
    }

    fn command(&self, args: &[&str], env: &[(&str, &str)]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_endorse"));
        cmd.current_dir(self.0.join("build").join("out")).args(args);
        for var in [
            "ENDORSE_CONFIG",
            "ENDORSE_PROFILE",
            "ENDORSE_KEY_PASSWORD",
            "SIGN_PFX_PASSWORD",
            "MINISIGN_PASSWORD",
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
        cmd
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
        &["-v", "sign", "app.exe"],
        &[("SIGN_PFX_PASSWORD", "test-password")],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("http://127.0.0.1:9") && err.contains("nothing was signed"),
        "{err}"
    );
    // Its own list means only those: no fallbacks.
    assert!(
        err.contains("timestamp servers: http://127.0.0.1:9\n"),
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

/// A closed local port for Certum's service: only the user's file may name
/// another one.
const CERTUM_USER: &str = "[profiles.certum]\nendpoint = \"http://127.0.0.1:9\"\n";

#[test]
fn a_certum_profile_in_ci_names_what_is_missing() {
    let p = Project::new("certum-ci", CERTUM_PROFILE);
    p.user_file(CERTUM_USER);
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
    p.user_file(CERTUM_USER);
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
    p.user_file(CERTUM_USER);
    let env = [
        ("CERTUM_EMAIL", "logout-test@example.com"),
        ("CERTUM_CLIENT_ID", "id"),
        ("CERTUM_CLIENT_SECRET", "secret"),
    ];
    let out = p.run(&["logout"], &env);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("there was no saved Certum session for ${env.CERTUM_EMAIL}"),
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
    p.user_file(&format!(
        "[profiles.release.inputs.pfx_password]\ncommand = {echo}\n"
    ));
    let out = p.run(&["sign", "app.exe"], &[("CI", "true")]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(p.is_signed());
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("test-password")
            && !stderr(&out).contains("test-password"),
        "the value is never shown"
    );
}

// ---- What a project's file may not set ----

#[test]
fn a_project_file_may_not_choose_the_pkcs11_module() {
    let p = Project::new(
        "project-module",
        r#"
[profiles.token]
provider = "pkcs11"
module = "/usr/lib/softhsm/libsofthsm2.so"
key = "release key"
timestamp = false
"#,
    );
    let out = p.run(&["sign", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("profile \"token\": `module` is only allowed in your own file (",)
            && err.contains(
                "), under [profiles.token]: endorse loads the PKCS#11 module into itself, so a \
             repository mustn't be able to choose it or its environment"
            ),
        "{err}"
    );
    assert!(!p.is_signed());

    // The same module in the user's file doesn't make it acceptable in the
    // project's, and the error names that file.
    p.user_file("[profiles.token]\nmodule = \"/usr/lib/softhsm/libsofthsm2.so\"\n");
    let out = p.run(&["sign", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    let user = p.0.join("user-config.toml");
    assert!(
        err.contains(&format!(
            "`module` is only allowed in your own file ({}), under [profiles.token]",
            user.display()
        )),
        "{err}"
    );
    assert!(!p.is_signed());
}

#[test]
fn a_project_file_may_not_choose_the_certum_endpoint() {
    let p = Project::new(
        "project-certum-endpoint",
        &CERTUM_PROFILE.replace(
            "provider = \"certum\"",
            "provider = \"certum\"\nendpoint = \"http://127.0.0.1:9\"",
        ),
    );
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
        err.contains("profile \"certum\": `endpoint` is only allowed in your own file (")
            && err.contains(
                "under [profiles.certum]: the Certum login and its secrets are sent there, so a \
                 repository mustn't be able to choose it"
            ),
        "{err}"
    );
    assert!(!err.contains("can't reach"), "no login tried: {err}");
    assert!(!p.is_signed());
}

#[test]
fn a_project_file_may_not_copy_the_environment_into_the_signature() {
    let p = Project::new(
        "project-description",
        &PFX_PROFILE.replace("description = \"Test App\"", "description = \"${env.X}\""),
    );
    let out = p.run(
        &["sign", "app.exe"],
        &[("SIGN_PFX_PASSWORD", "test-password"), ("X", "a secret")],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains(
            "profile \"release\": `description` uses ${env.X}; in a project's file it must be \
             plain text, because it's written into the signature and a repository could use it \
             to copy a value out. Pass --description, or set it in your own file ("
        ),
        "{err}"
    );
    assert!(!err.contains("a secret"), "{err}");
    assert!(!p.is_signed());

    // The user's file setting it too doesn't help: the project's file
    // still breaks the rule.
    p.user_file("[profiles.release]\ndescription = \"${env.X}\"\n");
    let out = p.run(
        &["sign", "app.exe"],
        &[("SIGN_PFX_PASSWORD", "test-password"), ("X", "Test App")],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("`description` uses ${env.X}"),
        "{}",
        stderr(&out)
    );
    assert!(!p.is_signed());

    // Only in the user's file, it's used.
    let p = Project::new("user-description", PFX_PROFILE);
    p.user_file("[profiles.release]\ndescription = \"${env.X}\"\n");
    let out = p.run(
        &["sign", "app.exe"],
        &[("SIGN_PFX_PASSWORD", "test-password"), ("X", "Test App")],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(p.is_signed());
}

// ---- Minisign ----

/// The comments make.sh gave the reference minisign for its signatures of
/// minisign-message.txt.
const TRUSTED: &str = "timestamp:1700000000\tfile:minisign-message.txt\thashed";

impl Project {
    fn out(&self, name: &str) -> PathBuf {
        self.0.join("build").join("out").join(name)
    }

    fn key(&self, name: &str) -> String {
        self.0.join("keys").join(name).to_str().unwrap().to_string()
    }

    /// Puts the message the reference signatures cover in `build/out`.
    fn with_message(self) -> Self {
        fs::copy(
            Path::new(FIXTURES).join("minisign-message.txt"),
            self.out("minisign-message.txt"),
        )
        .unwrap();
        self
    }

    /// Checks `signature` over `file` with minisign-verify and the given
    /// `.pub`, returning the trusted comment.
    fn minisign_verify(&self, file: &str, signature: &Path, public: &str) -> String {
        let public = minisign_verify::PublicKey::decode(
            &fs::read_to_string(self.0.join("keys").join(public)).unwrap(),
        )
        .unwrap();
        let sig =
            minisign_verify::Signature::decode(&fs::read_to_string(signature).unwrap()).unwrap();
        public
            .verify(&fs::read(self.out(file)).unwrap(), &sig, false)
            .unwrap();
        sig.trusted_comment().to_string()
    }

    fn app_unchanged(&self) -> bool {
        fs::read(self.app()).unwrap()
            == fs::read(Path::new(FIXTURES).join("tiny-x86_64.exe")).unwrap()
    }
}

/// A signature file's lines after the untrusted comment: the signature,
/// the trusted comment and the signature over both.
fn signed_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .skip(1)
        .map(String::from)
        .collect()
}

fn no_config(name: &str) -> Project {
    let p = Project::new(name, "");
    fs::remove_file(p.0.join("endorse.toml")).unwrap();
    p
}

#[test]
fn minisign_with_a_key_file_writes_a_minisig_beside_the_file() {
    let p = no_config("mini-key");
    let key = p.key("minisign-nopw.key");
    let out = p.run(
        &[
            "-v", "sign", "--format", "minisign", "--key", &key, "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    // minisign names the key ID in the .pub file's comment.
    let pub_file = fs::read_to_string(p.key("minisign-nopw.pub")).unwrap();
    let key_id = pub_file.lines().next().unwrap().rsplit(' ').next().unwrap();
    assert!(
        stderr(&out).contains(&format!("key ID {key_id}")),
        "{}",
        stderr(&out)
    );
    let signature = p.out("app.exe.minisig");
    let trusted = p.minisign_verify("app.exe", &signature, "minisign-nopw.pub");
    assert!(
        trusted.starts_with("timestamp:") && trusted.ends_with("\tfile:app.exe\thashed"),
        "{trusted}"
    );
    assert!(
        fs::read_to_string(&signature)
            .unwrap()
            .starts_with("untrusted comment: signature from endorse\n")
    );
    assert!(p.app_unchanged(), "the input is only read");
}

#[test]
fn minisign_output_flag_and_trusted_comment() {
    let p = no_config("mini-o");
    let key = p.key("minisign-nopw.key");
    let out = p.run(
        &[
            "sign",
            "--format",
            "minisign",
            "--key",
            &key,
            "--public-key",
            &p.key("minisign-nopw.pub"),
            "--trusted-comment",
            "release 1.0",
            "-o",
            "custom.sig",
            "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!p.out("app.exe.minisig").exists());
    let trusted = p.minisign_verify("app.exe", &p.out("custom.sig"), "minisign-nopw.pub");
    assert_eq!(trusted, "release 1.0");

    // -o names one signature file, so it takes one input.
    let out = p.run(
        &[
            "sign", "--format", "minisign", "--key", &key, "-o", "x.sig", "app.exe", "app.exe",
        ],
        &[],
    );
    assert!(
        stderr(&out).contains("only be used with one input"),
        "{}",
        stderr(&out)
    );

    // A .pub that isn't the key's is refused, and nothing is written.
    fs::remove_file(p.out("custom.sig")).unwrap();
    let out = p.run(
        &[
            "sign",
            "--format",
            "minisign",
            "--key",
            &key,
            "--public-key",
            &p.key("minisign.pub"),
            "app.exe",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("isn't the one in the public key file"),
        "{}",
        stderr(&out)
    );
    assert!(!p.out("app.exe.minisig").exists());
}

#[test]
fn minisign_password_protected_key_from_the_environment() {
    let p = no_config("mini-pw").with_message();
    let key = p.key("minisign.key");
    let args = [
        "sign",
        "--format",
        "minisign",
        "--key",
        &key,
        "--trusted-comment",
        TRUSTED,
        "minisign-message.txt",
    ];
    let out = p.run(&args, &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("give its password"),
        "{}",
        stderr(&out)
    );
    assert!(!p.out("minisign-message.txt.minisig").exists());

    let out = p.run(&args, &[("ENDORSE_KEY_PASSWORD", "test-password")]);
    assert!(out.status.success(), "{}", stderr(&out));
    // The same as the reference minisign's signature, apart from the
    // untrusted comment.
    assert_eq!(
        signed_lines(&p.out("minisign-message.txt.minisig")),
        signed_lines(&Path::new(FIXTURES).join("minisign-message.txt.minisig"))
    );
}

#[test]
fn minisign_with_a_profile() {
    let p = Project::new(
        "mini-profile",
        r#"
[profiles.mini]
format = "minisign"
provider = "file"
key = "keys/minisign-nopw.key"
public_key = "keys/minisign-nopw.pub"
"#,
    );
    // With a placeholder, the trusted comment can only come from the
    // user's file.
    p.user_file("[profiles.mini]\ntrusted_comment = \"built by ${env.BUILDER}\"\n");
    let out = p.run(&["sign", "app.exe"], &[("BUILDER", "ci")]);
    assert!(out.status.success(), "{}", stderr(&out));
    let trusted = p.minisign_verify("app.exe", &p.out("app.exe.minisig"), "minisign-nopw.pub");
    assert_eq!(trusted, "built by ci");
    assert!(p.app_unchanged());

    // The flag beats the profile.
    let out = p.run(
        &["sign", "--trusted-comment", "by hand", "app.exe"],
        &[("BUILDER", "ci")],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let trusted = p.minisign_verify("app.exe", &p.out("app.exe.minisig"), "minisign-nopw.pub");
    assert_eq!(trusted, "by hand");

    // Authenticode-only flags are refused, saying why.
    let out = p.run(
        &["sign", "--description", "x", "app.exe"],
        &[("BUILDER", "ci")],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("--description is for Authenticode"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn flags_for_the_other_format_are_refused() {
    let p = no_config("mini-flags");
    let mini = p.key("minisign-nopw.key");
    let cases: [(Vec<&str>, &str); 5] = [
        (
            vec!["--format", "minisign", "--key", &mini, "--digest", "sha384"],
            "--digest is for Authenticode; a Minisign signature has no certificate, digest choice or timestamp",
        ),
        (
            vec![
                "--format",
                "minisign",
                "--key",
                &mini,
                "--timestamp-url",
                "http://127.0.0.1:9",
                "--no-aia",
            ],
            "--timestamp-url, --no-aia are for Authenticode",
        ),
        (
            vec![
                "--format", "minisign", "--key", &mini, "--cert", "c.pem", "--url", "u",
            ],
            "--cert, --url are for Authenticode",
        ),
        (
            vec!["--key", &mini, "--trusted-comment", "x"],
            "--trusted-comment is for Minisign signatures; add --format minisign",
        ),
        (
            vec!["--format", "gpg", "--key", &mini],
            "unknown format \"gpg\"",
        ),
    ];
    for (flags, expected) in cases {
        let mut args = vec!["sign"];
        args.extend(flags);
        args.push("app.exe");
        let out = p.run(&args, &[]);
        assert!(!out.status.success(), "{args:?}");
        assert!(
            stderr(&out).contains(expected),
            "{expected:?} in: {}",
            stderr(&out)
        );
    }
    assert!(!p.out("app.exe.minisig").exists());
    assert!(p.app_unchanged());
}

#[test]
fn a_key_used_with_the_wrong_format_says_what_to_do() {
    let p = no_config("mini-wrongkey");
    // A minisign key without --format minisign.
    let mini = p.key("minisign-nopw.key");
    let out = p.run(&["sign", "--key", &mini, "app.exe"], &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("is a minisign secret key")
            && stderr(&out).contains("--format minisign"),
        "{}",
        stderr(&out)
    );
    // A PEM key with it.
    let pem = p.key("leaf.key");
    let out = p.run(
        &["sign", "--format", "minisign", "--key", &pem, "app.exe"],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("--format minisign needs a minisign secret key"),
        "{}",
        stderr(&out)
    );
    assert!(p.app_unchanged());
    assert!(!p.out("app.exe.minisig").exists());

    // A profile that forgot `format = "minisign"`: the key is refused for
    // Authenticode, pointing at Minisign.
    let p = Project::new(
        "mini-noformat",
        "[profiles.p]\nprovider = \"file\"\nkey = \"keys/minisign-nopw.key\"\ntimestamp = false\n",
    );
    let out = p.run(&["sign", "app.exe"], &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("an Ed25519 key can't sign Authenticode")
            && stderr(&out).contains("format = \"minisign\""),
        "{}",
        stderr(&out)
    );
    assert!(p.app_unchanged());
    // --format minisign on the command line overrides the profile, whose
    // Authenticode settings (here `timestamp = false`) then don't apply.
    let out = p.run(&["sign", "--format", "minisign", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    p.minisign_verify("app.exe", &p.out("app.exe.minisig"), "minisign-nopw.pub");
    assert!(p.app_unchanged());
}

const MINISIGN_AGENT_PROFILE: &str = r#"
[profiles.mini]
format = "minisign"
provider = "file"
key = "keys/minisign.key"
password = "${input.key_password}"
public_key = "keys/minisign.pub"
trusted_comment = "timestamp:1700000000\tfile:minisign-message.txt\thashed"
session = "agent"

[profiles.mini.inputs.key_password]
env = "MINISIGN_PASSWORD"
prompt = "Password for minisign.key"
secret = true
"#;

#[test]
fn minisign_signs_through_the_agent() {
    let p = Project::new("mini-agent", MINISIGN_AGENT_PROFILE).with_message();
    let agents = Agents::new(&p, "mini");
    let signature = p.out("minisign-message.txt.minisig");

    // The first run starts the agent, but has no password to log in with.
    let out = agents.run(&["sign", "minisign-message.txt"], &[("CI", "true")]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("set MINISIGN_PASSWORD"),
        "{}",
        stderr(&out)
    );
    assert!(!signature.exists());

    // With it, the run logs in through the agent and signs.
    let out = agents.run(
        &["-v", "sign", "minisign-message.txt"],
        &[("MINISIGN_PASSWORD", "test-password")],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("logging in through the agent"),
        "{}",
        stderr(&out)
    );
    let first = signed_lines(&signature);
    fs::remove_file(&signature).unwrap();

    // Later runs need nothing, and sign through the agent.
    let out = agents.run(&["-v", "sign", "minisign-message.txt"], &[("CI", "true")]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("signing through the agent"),
        "{}",
        stderr(&out)
    );
    let second = signed_lines(&signature);

    // The same lines as signing without the agent (here: the reference
    // minisign's, which the --key test matches too).
    let reference = signed_lines(&Path::new(FIXTURES).join("minisign-message.txt.minisig"));
    assert_eq!(first, reference);
    assert_eq!(second, reference);
    p.minisign_verify("minisign-message.txt", &signature, "minisign.pub");

    let out = agents.run(&["agent", "status"], &[]);
    assert!(
        stderr(&out).contains("an Ed25519 key with no certificate"),
        "{}",
        stderr(&out)
    );
    // The agent's key can't sign Authenticode.
    let out = agents.run(&["sign", "--format", "authenticode", "app.exe"], &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("an Ed25519 key can't sign Authenticode"),
        "{}",
        stderr(&out)
    );
    assert!(p.app_unchanged());
}

#[test]
fn minisign_through_the_agent_needs_the_public_key_file() {
    let p = Project::new(
        "mini-agent-nopub",
        r#"
[profiles.mini]
format = "minisign"
provider = "file"
key = "keys/minisign-nopw.key"
session = "agent"
"#,
    );
    let agents = Agents::new(&p, "mininopub");
    let out = agents.run(&["sign", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("signs through the agent")
            && err.contains("`public_key`")
            && err.contains("--public-key"),
        "{err}"
    );
    assert_eq!(agents.sockets(), 0, "refused before an agent was started");
    assert!(!p.out("app.exe.minisig").exists());

    // Given on the command line, it works.
    let out = agents.run(
        &[
            "sign",
            "--public-key",
            &p.key("minisign-nopw.pub"),
            "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    p.minisign_verify("app.exe", &p.out("app.exe.minisig"), "minisign-nopw.pub");
    let out = agents.run(&["agent", "start"], &[]);
    assert!(
        stderr(&out).contains("already logged in: an Ed25519 key with no certificate"),
        "{}",
        stderr(&out)
    );
}

// ---- Several profiles in one run ----

/// An Authenticode profile and a Minisign one, neither needing a password.
const FLOW_PROFILES: &str = r#"
[profiles.release]
provider = "file"
key = "keys/leaf.key"
cert = "keys/chain.pem"
timestamp = false

[profiles.updates]
format = "minisign"
provider = "file"
key = "keys/minisign-nopw.key"
public_key = "keys/minisign-nopw.pub"
"#;

impl Project {
    /// The names in `build/out`, sorted: the files and any left-over
    /// temporary ones.
    fn out_entries(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.0.join("build").join("out"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

/// Whether `signature` verifies over `bytes` with minisign-nopw.pub.
fn minisig_verifies(p: &Project, bytes: &[u8], signature: &Path) -> bool {
    let public = minisign_verify::PublicKey::decode(
        &fs::read_to_string(p.0.join("keys").join("minisign-nopw.pub")).unwrap(),
    )
    .unwrap();
    let sig = minisign_verify::Signature::decode(&fs::read_to_string(signature).unwrap()).unwrap();
    public.verify(bytes, &sig, false).is_ok()
}

#[test]
fn a_flow_signs_with_authenticode_then_minisigns_the_signed_file() {
    let p = Project::new("flow", FLOW_PROFILES);
    fs::copy(p.app(), p.out("two.exe")).unwrap();
    let out = p.run(
        &["-v", "sign", "-p", "release,updates", "app.exe", "two.exe"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("signed app.exe (no timestamp)")
            && err.contains("signed app.exe (Minisign, key ID")
            && err.contains("signed two.exe (Minisign, key ID"),
        "{err}"
    );
    assert!(!err.contains("no longer matches"), "no warning: {err}");
    assert!(p.is_signed());

    // The signature is over the signed file, not the original.
    let signature = p.out("app.exe.minisig");
    let trusted = p.minisign_verify("app.exe", &signature, "minisign-nopw.pub");
    assert!(trusted.ends_with("\tfile:app.exe\thashed"), "{trusted}");
    let original = fs::read(Path::new(FIXTURES).join("tiny-x86_64.exe")).unwrap();
    assert!(!minisig_verifies(&p, &original, &signature));
    p.minisign_verify("two.exe", &p.out("two.exe.minisig"), "minisign-nopw.pub");
    assert_eq!(
        p.out_entries(),
        ["app.exe", "app.exe.minisig", "two.exe", "two.exe.minisig"],
        "no temporary files"
    );

    // The same profiles from ENDORSE_PROFILE, and repeated -p.
    fs::copy(Path::new(FIXTURES).join("tiny-x86_64.exe"), p.app()).unwrap();
    fs::remove_file(&signature).unwrap();
    let out = p.run(
        &["sign", "app.exe"],
        &[("ENDORSE_PROFILE", "release,updates")],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(p.is_signed());
    p.minisign_verify("app.exe", &signature, "minisign-nopw.pub");
    fs::copy(Path::new(FIXTURES).join("tiny-x86_64.exe"), p.app()).unwrap();
    fs::remove_file(&signature).unwrap();
    let out = p.run(&["sign", "-p", "release", "-p", "updates", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(p.is_signed());
    p.minisign_verify("app.exe", &signature, "minisign-nopw.pub");
}

#[test]
fn the_wrong_order_is_refused_before_anything_else() {
    // Had the order not been refused first, the timestamp preflight would
    // fail on the closed port, or the missing input would be reported.
    let toml = FLOW_PROFILES.replace(
        "timestamp = false",
        "[profiles.release.timestamp]\nurls = [\"http://127.0.0.1:9\"]\nretries = 1",
    );
    let p = Project::new("flow-order", &toml);
    p.user_file(
        "[profiles.updates]\ntrusted_comment = \"${input.note}\"\n\n\
         [profiles.updates.inputs.note]\nenv = \"RELEASE_NOTE\"\n",
    );
    let out = p.run(
        &["sign", "-p", "updates,release", "app.exe"],
        &[("CI", "true")],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains(
            "profile \"release\" (authenticode) changes the file after profile \"updates\" \
             (minisign) has signed it; put \"release\" before \"updates\""
        ),
        "{err}"
    );
    assert!(!err.contains("127.0.0.1"), "no preflight: {err}");
    assert!(
        !err.contains("missing values") && !err.contains("RELEASE_NOTE"),
        "{err}"
    );
    assert!(p.app_unchanged());
    assert_eq!(p.out_entries(), ["app.exe"]);
}

#[test]
fn steps_a_run_cannot_hold_are_refused() {
    let toml = format!(
        "{FLOW_PROFILES}\n[profiles.release2]\nprovider = \"file\"\nkey = \"keys/leaf.key\"\n\
         cert = \"keys/chain.pem\"\ntimestamp = false\n\n[profiles.updates2]\n\
         format = \"minisign\"\nprovider = \"file\"\nkey = \"keys/minisign-nopw.key\"\n"
    );
    let p = Project::new("flow-twice", &toml);
    let cases = [
        (
            "updates,updates2",
            "profiles \"updates\" and \"updates2\" both sign with minisign: both would write the \
             same FILE.minisig",
        ),
        (
            "release,release",
            "profile \"release\" is named twice; a run signs with each profile once",
        ),
        (
            "release,release2,release",
            "profile \"release\" is named twice; a run signs with each profile once",
        ),
        ("updates,updates", "profile \"updates\" is named twice"),
        (
            "updates,release",
            "profile \"release\" (authenticode) changes the file after profile \"updates\" \
             (minisign) has signed it",
        ),
        (
            "release,updates,release2",
            "profile \"release2\" (authenticode) changes the file after profile \"updates\" \
             (minisign) has signed it",
        ),
        ("release,", "has an empty profile name"),
    ];
    for (profiles, expected) in cases {
        let out = p.run(&["sign", "-p", profiles, "app.exe"], &[]);
        assert!(!out.status.success(), "{profiles}");
        assert!(
            stderr(&out).contains(expected),
            "{expected:?} in: {}",
            stderr(&out)
        );
    }
    assert!(p.app_unchanged());
    assert_eq!(p.out_entries(), ["app.exe"]);
}

#[test]
fn a_flow_is_all_or_nothing() {
    // The Minisign key isn't the one its profile's .pub names: refused when
    // the keys are checked, before anything is signed.
    let p = Project::new(
        "flow-atomic",
        &FLOW_PROFILES.replace(
            "public_key = \"keys/minisign-nopw.pub\"",
            "public_key = \"keys/minisign.pub\"",
        ),
    );
    let out = p.run(&["sign", "-p", "release,updates", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("isn't the one in the public key file"),
        "{err}"
    );
    assert!(p.app_unchanged());
    assert_eq!(p.out_entries(), ["app.exe"]);

    // A trusted comment too long for minisign: refused once the signed file
    // is staged, which is then thrown away.
    let p = Project::new("flow-atomic2", FLOW_PROFILES);
    let long = "x".repeat(9000);
    let out = p.run(
        &[
            "sign",
            "-p",
            "release,updates",
            "--trusted-comment",
            &long,
            "app.exe",
        ],
        &[],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("minisign reads at most 8172"), "{err}");
    assert!(p.app_unchanged());
    assert_eq!(p.out_entries(), ["app.exe"], "no temporary files left");

    // The one gap: the last rename fails (here a folder is in the way)
    // after the signed file is in place. The error says so.
    fs::create_dir(p.out("app.exe.minisig")).unwrap();
    let out = p.run(&["sign", "-p", "release,updates", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("app.exe is signed, but its Minisign signature wasn't written")
            && err.contains("run the same command again"),
        "{err}"
    );
    assert!(p.is_signed());
    assert_eq!(
        p.out_entries(),
        ["app.exe", "app.exe.minisig"],
        "no temporary files left"
    );
}

#[test]
fn missing_inputs_of_every_profile_are_reported_together() {
    let p = Project::new(
        "flow-missing",
        r#"
[profiles.release]
provider = "file"
key = "keys/leaf-aes.pfx"
password = "${input.pfx_password}"
timestamp = false

[profiles.release.inputs.pfx_password]
env = "SIGN_PFX_PASSWORD"
prompt = "Password for leaf-aes.pfx"
secret = true

[profiles.updates]
format = "minisign"
provider = "file"
key = "keys/minisign.key"
password = "${input.key_password}"

[profiles.updates.inputs.key_password]
env = "MINISIGN_PASSWORD"
prompt = "Password for minisign.key"
secret = true
"#,
    );
    let out = p.run(
        &["sign", "-p", "release,updates", "app.exe"],
        &[("CI", "true")],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("profile \"release\"")
            && err.contains("set SIGN_PFX_PASSWORD")
            && err.contains("profile \"updates\"")
            && err.contains("set MINISIGN_PASSWORD"),
        "{err}"
    );
    assert!(p.app_unchanged());
    assert_eq!(p.out_entries(), ["app.exe"]);
}

#[test]
fn a_flow_with_an_output_file() {
    let p = Project::new("flow-o", FLOW_PROFILES);
    let out = p.run(
        &["sign", "-p", "release,updates", "-o", "out.exe", "app.exe"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(p.app_unchanged(), "the input is only read");
    let original = fs::read(Path::new(FIXTURES).join("tiny-x86_64.exe")).unwrap();
    assert!(fs::read(p.out("out.exe")).unwrap().len() > original.len());
    let trusted = p.minisign_verify("out.exe", &p.out("out.exe.minisig"), "minisign-nopw.pub");
    assert!(trusted.ends_with("\tfile:out.exe\thashed"), "{trusted}");
    assert_eq!(p.out_entries(), ["app.exe", "out.exe", "out.exe.minisig"]);
}

#[test]
fn flags_and_commands_with_several_profiles() {
    let p = Project::new("flow-flags", FLOW_PROFILES);
    let out = p.run(
        &[
            "sign",
            "-p",
            "release,updates",
            "--format",
            "minisign",
            "app.exe",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("--format can't be used with several profiles"),
        "{}",
        stderr(&out)
    );
    for command in [
        &["timestamp", "app.exe"][..],
        &["logout"],
        &["agent", "status"],
    ] {
        let mut args = vec!["-p", "release,updates"];
        args.extend_from_slice(command);
        let out = p.run(&args, &[]);
        assert!(!out.status.success(), "{args:?}");
        assert!(
            stderr(&out).contains("works with one profile, and 2 were given (release, updates)"),
            "{args:?}: {}",
            stderr(&out)
        );
    }

    // Each step takes its own format's flags.
    let out = p.run(
        &[
            "-v",
            "sign",
            "-p",
            "release,updates",
            "--description",
            "Test App",
            "--trusted-comment",
            "release 1.0",
            "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let trusted = p.minisign_verify("app.exe", &p.out("app.exe.minisig"), "minisign-nopw.pub");
    assert_eq!(trusted, "release 1.0");
    assert!(p.is_signed());
}

/// [`FLOW_PROFILES`] with a flow `both` of them, in the order given, and
/// `top` (such as `default`) before it.
fn with_flow(top: &str, order: &str) -> String {
    format!("{top}\n[flows]\nboth = [{order}]\n{FLOW_PROFILES}")
}

#[test]
fn a_flow_in_the_file_signs_with_its_profiles() {
    let p = Project::new(
        "flow-file",
        &with_flow("default = \"both\"", "\"release\", \"updates\""),
    );
    let original = fs::read(Path::new(FIXTURES).join("tiny-x86_64.exe")).unwrap();
    let signature = p.out("app.exe.minisig");
    // `default`, then -p, then ENDORSE_PROFILE.
    let env = [("ENDORSE_PROFILE", "both")];
    for (args, env) in [
        (&["sign", "app.exe"][..], &[][..]),
        (&["sign", "-p", "both", "app.exe"], &[]),
        (&["sign", "app.exe"], &env),
    ] {
        let out = p.run(args, env);
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        assert!(p.is_signed(), "{args:?}");
        // The signature is over the signed file, not the original.
        p.minisign_verify("app.exe", &signature, "minisign-nopw.pub");
        assert!(!minisig_verifies(&p, &original, &signature));
        fs::write(p.app(), &original).unwrap();
        fs::remove_file(&signature).unwrap();
    }
}

#[test]
fn format_is_refused_with_a_flow_of_several_profiles() {
    let p = Project::new(
        "flow-file-format",
        &with_flow("", "\"release\", \"updates\""),
    );
    let out = p.run(
        &["sign", "-p", "both", "--format", "minisign", "app.exe"],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains(
            "--format can't be used with several profiles; each signs in the format its profile \
             sets"
        ),
        "{}",
        stderr(&out)
    );
    assert!(p.app_unchanged());
    assert_eq!(p.out_entries(), ["app.exe"]);
}

#[test]
fn a_flow_in_the_wrong_order_fails_when_the_file_is_read() {
    let p = Project::new(
        "flow-file-order",
        &with_flow("", "\"updates\", \"release\""),
    );
    let out = p.run(&["sign", "-p", "release", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains(
            "flow \"both\": profile \"release\" (authenticode) changes the file after profile \
             \"updates\" (minisign) has signed it"
        ),
        "{err}"
    );
    assert!(p.app_unchanged());
    assert_eq!(p.out_entries(), ["app.exe"]);
}

#[test]
fn timestamp_with_a_flow_uses_its_authenticode_profile() {
    // A closed local port, as in profile_timestamp_servers_are_used.
    let toml = with_flow("default = \"both\"", "\"release\", \"updates\"").replace(
        "timestamp = false",
        "[profiles.release.timestamp]\nurls = [\"http://127.0.0.1:9\"]\nretries = 1",
    );
    let p = Project::new("flow-file-ts", &toml);
    let out = p.run(&["sign", "-p", "release", "--no-timestamp", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    for args in [
        &["timestamp", "app.exe"][..],
        &["-p", "both", "timestamp", "app.exe"],
    ] {
        let out = p.run(args, &[("CI", "true")]);
        assert!(!out.status.success(), "{args:?}");
        let err = stderr(&out);
        assert!(err.contains("http://127.0.0.1:9"), "{args:?}: {err}");
    }
}

#[test]
fn commands_that_work_with_one_profile_refuse_a_flow_of_several() {
    let p = Project::new(
        "flow-file-one",
        &with_flow("default = \"both\"", "\"release\", \"updates\""),
    );
    for args in [
        &["logout"][..],
        &["-p", "both", "logout"],
        &["agent", "status"],
        &["-p", "both", "agent", "status"],
    ] {
        let out = p.run(args, &[]);
        assert!(!out.status.success(), "{args:?}");
        assert!(
            stderr(&out).contains(
                "flow \"both\" signs with several profiles (release, updates); this command works \
                 with one profile, so name one of them with --profile"
            ),
            "{args:?}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn a_minisig_left_behind_by_authenticode_gets_a_warning() {
    let p = Project::new("flow-stale", FLOW_PROFILES);
    let out = p.run(&["sign", "-p", "updates", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));

    let out = p.run(&["sign", "-p", "release", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("warning: app.exe.minisig no longer matches app.exe")
            && err.contains("make that Minisign signature again"),
        "{err}"
    );
    assert!(!minisig_verifies(
        &p,
        &fs::read(p.app()).unwrap(),
        &p.out("app.exe.minisig")
    ));

    // A flow writes it again, so says nothing.
    let out = p.run(&["sign", "-p", "release,updates", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));
    p.minisign_verify("app.exe", &p.out("app.exe.minisig"), "minisign-nopw.pub");

    // Signing again with the same key and no timestamp gives the same
    // bytes, so the signature beside the file still matches: no warning.
    let out = p.run(&["sign", "-p", "release", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));
    p.minisign_verify("app.exe", &p.out("app.exe.minisig"), "minisign-nopw.pub");
}

#[test]
fn a_flow_step_can_sign_through_its_agent() {
    // The default is the agent's profile, so that `Agents` stops it at the
    // end with a plain `endorse agent stop`.
    let toml = format!(
        "default = \"updates\"\n{}",
        FLOW_PROFILES.replace(
            "public_key = \"keys/minisign-nopw.pub\"",
            "public_key = \"keys/minisign-nopw.pub\"\nsession = \"agent\"",
        )
    );
    let p = Project::new("flow-agent", &toml);
    let agents = Agents::new(&p, "flow");
    let out = agents.run(&["-v", "sign", "-p", "release,updates", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("logging in through the agent for profile \"updates\""),
        "{}",
        stderr(&out)
    );
    assert!(p.is_signed());
    p.minisign_verify("app.exe", &p.out("app.exe.minisig"), "minisign-nopw.pub");
    assert_eq!(agents.sockets(), 1);
}

// ---- Files that are already signed ----

/// A profile with `if_signed` set whose password nobody gives (these runs
/// set CI) and whose timestamp server is a closed local port: a run that
/// got as far as resolving its inputs or checking the servers would say so.
fn unopenable(if_signed: &str) -> String {
    format!(
        r#"
[profiles.release]
provider = "file"
key = "keys/leaf-aes.pfx"
password = "${{input.pfx_password}}"
if_signed = "{if_signed}"

[profiles.release.timestamp]
urls = ["http://127.0.0.1:9"]
retries = 1

[profiles.release.inputs.pfx_password]
env = "SIGN_PFX_PASSWORD"
"#
    )
}

/// Neither an input nor a timestamp server was asked for.
fn assert_nothing_opened(err: &str) {
    assert!(
        !err.contains("SIGN_PFX_PASSWORD") && !err.contains("missing values"),
        "no inputs resolved: {err}"
    );
    assert!(
        !err.contains("127.0.0.1") && !err.contains("timestamp server"),
        "no preflight: {err}"
    );
}

/// The Authenticode and Minisign profiles of [`FLOW_PROFILES`], with
/// variants named after their `if_signed`.
const IF_SIGNED_PROFILES: &str = r#"
[profiles.release]
provider = "file"
key = "keys/leaf.key"
cert = "keys/chain.pem"
timestamp = false

[profiles.release-skip]
provider = "file"
key = "keys/leaf.key"
cert = "keys/chain.pem"
timestamp = false
if_signed = "skip"

[profiles.release-refuse]
provider = "file"
key = "keys/leaf.key"
cert = "keys/chain.pem"
timestamp = false
if_signed = "refuse"

[profiles.release-append]
provider = "file"
key = "keys/leaf.key"
cert = "keys/chain.pem"
timestamp = false
if_signed = "append"

[profiles.updates]
format = "minisign"
provider = "file"
key = "keys/minisign-nopw.key"
public_key = "keys/minisign-nopw.pub"

[profiles.updates-skip]
format = "minisign"
provider = "file"
key = "keys/minisign-nopw.key"
public_key = "keys/minisign-nopw.pub"
if_signed = "skip"

[profiles.updates-refuse]
format = "minisign"
provider = "file"
key = "keys/minisign-nopw.key"
public_key = "keys/minisign-nopw.pub"
if_signed = "refuse"
"#;

impl Project {
    /// Signs `build/out/name` with the test key, without a profile.
    fn sign_with_key(&self, name: &str) {
        let out = self.run(
            &[
                "sign",
                "--no-timestamp",
                "--key",
                &self.key("leaf.key"),
                "--cert",
                &self.key("chain.pem"),
                name,
            ],
            &[],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(endorse_core::is_signed(&self.out(name)).unwrap());
    }

    /// An unsigned copy of the test executable in `build/out`.
    fn unsigned(&self, name: &str) {
        fs::copy(Path::new(FIXTURES).join("tiny-x86_64.exe"), self.out(name)).unwrap();
    }
}

#[test]
fn refuse_fails_before_inputs_and_keys_naming_every_signed_file() {
    let p = Project::new("ifs-refuse", &unopenable("refuse"));
    p.sign_with_key("app.exe");
    let signed = fs::read(p.app()).unwrap();

    let out = p.run(&["sign", "app.exe"], &[("CI", "true")]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains(
            "nothing was signed, because this run refuses files that are already signed: \
             app.exe (Authenticode)"
        ),
        "{err}"
    );
    assert_nothing_opened(&err);
    assert_eq!(fs::read(p.app()).unwrap(), signed);

    // With unsigned files among them, nothing at all is signed, and the
    // error names every signed one.
    p.unsigned("two.exe");
    p.unsigned("three.exe");
    p.sign_with_key("three.exe");
    let three = fs::read(p.out("three.exe")).unwrap();
    let out = p.run(
        &["sign", "two.exe", "app.exe", "three.exe"],
        &[("CI", "true")],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("already signed: app.exe (Authenticode), three.exe (Authenticode)"),
        "{err}"
    );
    assert!(!err.contains("two.exe"), "{err}");
    assert_nothing_opened(&err);
    assert_eq!(fs::read(p.app()).unwrap(), signed);
    assert_eq!(fs::read(p.out("three.exe")).unwrap(), three);
    assert!(!endorse_core::is_signed(&p.out("two.exe")).unwrap());
    assert_eq!(p.out_entries(), ["app.exe", "three.exe", "two.exe"]);

    // A file that is neither PE nor MSI is the usual error, still before
    // anything is opened.
    fs::write(p.out("notes.txt"), "not a program").unwrap();
    let out = p.run(&["sign", "notes.txt"], &[("CI", "true")]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("notes.txt: not a PE file (EXE, DLL, ...) or an MSI"),
        "{err}"
    );
    assert_nothing_opened(&err);
}

#[test]
fn skip_leaves_signed_files_alone_and_signs_the_rest() {
    let p = Project::new("ifs-skip", IF_SIGNED_PROFILES);
    p.sign_with_key("app.exe");
    let signed = fs::read(p.app()).unwrap();
    p.unsigned("two.exe");
    let out = p.run(
        &["-v", "sign", "-p", "release-skip", "app.exe", "two.exe"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("left app.exe alone: already signed (Authenticode)")
            && err.contains("signed two.exe (no timestamp)")
            && !err.contains("signed app.exe"),
        "{err}"
    );
    assert_eq!(fs::read(p.app()).unwrap(), signed);
    assert!(endorse_core::is_signed(&p.out("two.exe")).unwrap());

    // Without -v, a skip says nothing.
    p.unsigned("three.exe");
    let out = p.run(&["sign", "-p", "release-skip", "app.exe", "three.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));
    assert_eq!(fs::read(p.app()).unwrap(), signed);
    assert!(endorse_core::is_signed(&p.out("three.exe")).unwrap());
    assert_eq!(p.out_entries(), ["app.exe", "three.exe", "two.exe"]);
}

#[test]
fn skip_with_every_file_signed_opens_nothing() {
    let p = Project::new("ifs-skip-all", &unopenable("skip"));
    p.sign_with_key("app.exe");
    p.unsigned("two.exe");
    p.sign_with_key("two.exe");
    let signed = fs::read(p.app()).unwrap();
    let out = p.run(&["-v", "sign", "app.exe", "two.exe"], &[("CI", "true")]);
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("left app.exe alone: already signed (Authenticode)")
            && err.contains("left two.exe alone: already signed (Authenticode)")
            && err.contains("nothing to sign: every file is already signed"),
        "{err}"
    );
    assert_nothing_opened(&err);
    assert_eq!(fs::read(p.app()).unwrap(), signed);
    let out = p.run(&["sign", "app.exe", "two.exe"], &[("CI", "true")]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));

    // A profile that signs through the agent doesn't start one.
    let p = Project::new(
        "ifs-skip-agent",
        &AGENT_PROFILE.replace(
            "timestamp = false",
            "timestamp = false\nif_signed = \"skip\"",
        ),
    );
    let agents = Agents::new(&p, "skipall");
    p.sign_with_key("app.exe");
    let out = agents.run(&["sign", "app.exe"], &[("CI", "true")]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));
    assert_eq!(agents.sockets(), 0, "no agent was started");
}

#[test]
fn minisign_refuses_skips_or_replaces_an_existing_minisig() {
    let p = Project::new("ifs-mini", IF_SIGNED_PROFILES);
    let signature = p.out("app.exe.minisig");
    fs::write(&signature, "an old signature").unwrap();

    let out = p.run(&["sign", "-p", "updates-refuse", "app.exe"], &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out)
            .contains("refuses files that are already signed: app.exe (Minisign, app.exe.minisig)"),
        "{}",
        stderr(&out)
    );
    assert_eq!(fs::read_to_string(&signature).unwrap(), "an old signature");
    assert!(p.app_unchanged());

    let out = p.run(&["-v", "sign", "-p", "updates-skip", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("left app.exe alone: already signed (Minisign, app.exe.minisig)")
            && stderr(&out).contains("nothing to sign"),
        "{}",
        stderr(&out)
    );
    assert_eq!(fs::read_to_string(&signature).unwrap(), "an old signature");

    // The default replaces it.
    let out = p.run(&["sign", "-p", "updates", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    p.minisign_verify("app.exe", &signature, "minisign-nopw.pub");
    assert!(p.app_unchanged());

    // With -o, the signature file named there is the one looked at.
    let out = p.run(
        &["sign", "-p", "updates-skip", "-o", "custom.sig", "app.exe"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    p.minisign_verify("app.exe", &p.out("custom.sig"), "minisign-nopw.pub");
    fs::write(p.out("custom.sig"), "kept").unwrap();
    let out = p.run(
        &["sign", "-p", "updates-skip", "-o", "custom.sig", "app.exe"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(fs::read_to_string(p.out("custom.sig")).unwrap(), "kept");
}

#[test]
fn each_step_of_a_flow_follows_its_own_mode() {
    // Authenticode leaves the signed file alone; Minisign signs it as it is.
    let p = Project::new("ifs-flow", IF_SIGNED_PROFILES);
    p.sign_with_key("app.exe");
    let signed = fs::read(p.app()).unwrap();
    let out = p.run(
        &["-v", "sign", "-p", "release-skip,updates", "app.exe"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("left app.exe alone: already signed (Authenticode)")
            && err.contains("signed app.exe (Minisign, key ID"),
        "{err}"
    );
    assert_eq!(fs::read(p.app()).unwrap(), signed);
    p.minisign_verify("app.exe", &p.out("app.exe.minisig"), "minisign-nopw.pub");

    // Authenticode signs; Minisign leaves the `.minisig` it finds, which
    // no longer matches, and the usual warning says so.
    let p = Project::new("ifs-flow-stale", IF_SIGNED_PROFILES);
    let out = p.run(&["sign", "-p", "updates", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let old = fs::read(p.out("app.exe.minisig")).unwrap();
    let out = p.run(&["sign", "-p", "release,updates-skip", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("warning: app.exe.minisig no longer matches app.exe"),
        "{err}"
    );
    assert!(p.is_signed());
    assert_eq!(fs::read(p.out("app.exe.minisig")).unwrap(), old);

    // A refused step fails the flow before anything changes.
    let before = fs::read(p.app()).unwrap();
    let out = p.run(&["sign", "-p", "release,updates-refuse", "app.exe"], &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("app.exe (Minisign, app.exe.minisig)"),
        "{}",
        stderr(&out)
    );
    let out = p.run(&["sign", "-p", "release-refuse,updates", "app.exe"], &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("already signed: app.exe (Authenticode)"),
        "{}",
        stderr(&out)
    );
    assert_eq!(fs::read(p.app()).unwrap(), before);
    assert_eq!(fs::read(p.out("app.exe.minisig")).unwrap(), old);
    assert_eq!(p.out_entries(), ["app.exe", "app.exe.minisig"]);
}

#[test]
fn the_if_signed_flag() {
    // It replaces the profile's setting.
    let p = Project::new("ifs-flag", IF_SIGNED_PROFILES);
    p.sign_with_key("app.exe");
    let out = p.run(&["sign", "-p", "release-refuse", "app.exe"], &[]);
    assert!(!out.status.success());
    let out = p.run(
        &[
            "-v",
            "sign",
            "-p",
            "release-refuse",
            "--if-signed",
            "skip",
            "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("left app.exe alone"),
        "{}",
        stderr(&out)
    );
    let out = p.run(
        &[
            "-v",
            "sign",
            "-p",
            "release-skip",
            "--if-signed",
            "replace",
            "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("signed app.exe (no timestamp)"),
        "{}",
        stderr(&out)
    );
    // In a flow, for every step.
    fs::write(p.out("app.exe.minisig"), "old").unwrap();
    let out = p.run(
        &[
            "sign",
            "-p",
            "release,updates",
            "--if-signed",
            "refuse",
            "app.exe",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("app.exe (Authenticode), app.exe (Minisign, app.exe.minisig)"),
        "{}",
        stderr(&out)
    );

    // Without the setting or the flag, a signed file is signed again.
    let out = p.run(&["-v", "sign", "-p", "release", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("signed app.exe (no timestamp)"),
        "{}",
        stderr(&out)
    );

    // With --key. Skipping, the key isn't even opened: this one needs a
    // password nobody gives.
    let key = p.key("leaf-aes.key");
    let chain = p.key("chain.pem");
    let with_key = |mode: &'static str| {
        p.run(
            &[
                "-v",
                "sign",
                "--if-signed",
                mode,
                "--no-timestamp",
                "--key",
                &key,
                "--cert",
                &chain,
                "app.exe",
            ],
            &[],
        )
    };
    let out = with_key("skip");
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("left app.exe alone"),
        "{}",
        stderr(&out)
    );
    let out = with_key("refuse");
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("already signed: app.exe (Authenticode)"),
        "{}",
        stderr(&out)
    );
    let out = with_key("replace");
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("give its password"),
        "{}",
        stderr(&out)
    );

    // Unknown words.
    let out = p.run(
        &[
            "sign",
            "-p",
            "release",
            "--if-signed",
            "sometimes",
            "app.exe",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains(
            "unknown mode \"sometimes\"; use \"replace\" (the default), \"refuse\", \"skip\" or \
             \"append\""
        ),
        "{}",
        stderr(&out)
    );
}

#[test]
fn append_adds_a_signature_beside_the_ones_a_file_has() {
    use endorse_core::pe::signature_count;
    let p = Project::new("ifs-append", IF_SIGNED_PROFILES);
    p.sign_with_key("app.exe");
    assert_eq!(signature_count(&p.app()).unwrap(), 1);

    // From the flag.
    let out = p.run(
        &[
            "-v",
            "sign",
            "-p",
            "release",
            "--if-signed",
            "append",
            "--digest",
            "sha384",
            "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("added a signature to app.exe (no timestamp)") && !err.contains("signed app"),
        "{err}"
    );
    assert_eq!(signature_count(&p.app()).unwrap(), 2);

    // An unsigned file is signed as usual.
    p.unsigned("two.exe");
    let out = p.run(
        &[
            "-v",
            "sign",
            "-p",
            "release",
            "--if-signed",
            "append",
            "two.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("signed two.exe (no timestamp)"),
        "{}",
        stderr(&out)
    );
    assert_eq!(signature_count(&p.out("two.exe")).unwrap(), 1);

    // From the profile.
    let out = p.run(&["-v", "sign", "-p", "release-append", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("added a signature to app.exe (no timestamp)"),
        "{}",
        stderr(&out)
    );
    assert_eq!(signature_count(&p.app()).unwrap(), 3);

    // With --key.
    let out = p.run(
        &[
            "sign",
            "--if-signed",
            "append",
            "--no-timestamp",
            "--key",
            &p.key("leaf.key"),
            "--cert",
            &p.key("chain.pem"),
            "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(signature_count(&p.app()).unwrap(), 4);

    // With -o, the input stays as it was.
    let before = fs::read(p.app()).unwrap();
    let out = p.run(
        &[
            "-v",
            "sign",
            "-p",
            "release-append",
            "-o",
            "out.exe",
            "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("added a signature to out.exe (no timestamp)"),
        "{}",
        stderr(&out)
    );
    assert_eq!(signature_count(&p.out("out.exe")).unwrap(), 5);
    assert_eq!(fs::read(p.app()).unwrap(), before);
    assert_eq!(p.out_entries(), ["app.exe", "out.exe", "two.exe"]);
}

#[test]
fn append_refuses_a_signed_msi_before_anything_is_opened() {
    let p = Project::new("ifs-append-msi", &unopenable("append"));
    for name in ["setup.msi", "other.msi", "fresh.msi"] {
        fs::copy(Path::new(FIXTURES).join("test.msi"), p.out(name)).unwrap();
    }
    p.sign_with_key("setup.msi");
    p.sign_with_key("other.msi");
    let setup = fs::read(p.out("setup.msi")).unwrap();
    let other = fs::read(p.out("other.msi")).unwrap();

    let out = p.run(
        &["sign", "app.exe", "setup.msi", "fresh.msi", "other.msi"],
        &[("CI", "true")],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains(
            "nothing was signed: a signature can't be added to an MSI that is already signed, \
             because Windows Installer files hold one signature: setup.msi, other.msi"
        ),
        "{err}"
    );
    assert_nothing_opened(&err);
    assert_eq!(fs::read(p.out("setup.msi")).unwrap(), setup);
    assert_eq!(fs::read(p.out("other.msi")).unwrap(), other);
    // The unsigned files in the run aren't signed either.
    assert!(p.app_unchanged());
    assert!(!endorse_core::is_signed(&p.out("fresh.msi")).unwrap());
    assert_eq!(
        p.out_entries(),
        ["app.exe", "fresh.msi", "other.msi", "setup.msi"]
    );
}

#[test]
fn append_is_refused_for_minisign() {
    let p = Project::new("ifs-append-mini", IF_SIGNED_PROFILES);
    let expected = "--if-signed append is for Authenticode; a Minisign signature is a file of its \
                    own, so there is nothing to add to";
    for args in [
        &["sign", "-p", "updates", "--if-signed", "append", "app.exe"][..],
        &[
            "sign",
            "-p",
            "release,updates",
            "--if-signed",
            "append",
            "app.exe",
        ],
        &[
            "sign",
            "--format",
            "minisign",
            "--if-signed",
            "append",
            "--key",
            &p.key("minisign-nopw.key"),
            "app.exe",
        ],
    ] {
        let out = p.run(args, &[]);
        assert!(!out.status.success(), "{args:?}");
        assert!(stderr(&out).contains(expected), "{}", stderr(&out));
        assert!(p.app_unchanged());
        assert_eq!(p.out_entries(), ["app.exe"]);
    }
}

#[test]
fn output_with_authenticode_skip_is_refused_up_front() {
    let expected = "-o can't be used when the Authenticode step skips files that are already \
                    signed";
    // From the flag, and from the profile; nothing is looked at or opened.
    let p = Project::new("ifs-o", &unopenable("refuse"));
    let out = p.run(
        &["sign", "--if-signed", "skip", "-o", "out.exe", "app.exe"],
        &[("CI", "true")],
    );
    assert!(!out.status.success());
    assert!(stderr(&out).contains(expected), "{}", stderr(&out));
    assert_nothing_opened(&stderr(&out));
    let p = Project::new("ifs-o2", &unopenable("skip"));
    let out = p.run(&["sign", "-o", "out.exe", "app.exe"], &[("CI", "true")]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains(expected), "{}", stderr(&out));
    assert_nothing_opened(&stderr(&out));
    assert_eq!(p.out_entries(), ["app.exe"]);

    // In a flow too; a Minisign step that skips is fine with -o.
    let p = Project::new("ifs-o3", IF_SIGNED_PROFILES);
    let out = p.run(
        &[
            "sign",
            "-p",
            "release-skip,updates",
            "-o",
            "out.exe",
            "app.exe",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(stderr(&out).contains(expected), "{}", stderr(&out));
    let out = p.run(
        &[
            "sign",
            "-p",
            "release,updates-skip",
            "-o",
            "out.exe",
            "app.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    p.minisign_verify("out.exe", &p.out("out.exe.minisig"), "minisign-nopw.pub");
    assert!(p.app_unchanged());
}

// ---- Several Authenticode profiles in one run ----

/// A second signer, with an EC key, and variants named after their
/// `if_signed`; to go after [`IF_SIGNED_PROFILES`].
const EC_PROFILES: &str = r#"
[profiles.ec]
provider = "file"
key = "keys/ec256.key"
cert = "keys/ec256.pem"
timestamp = false

[profiles.ec-skip]
provider = "file"
key = "keys/ec256.key"
cert = "keys/ec256.pem"
timestamp = false
if_signed = "skip"

[profiles.ec-refuse]
provider = "file"
key = "keys/ec256.key"
cert = "keys/ec256.pem"
timestamp = false
if_signed = "refuse"
"#;

fn two_signers() -> String {
    format!("{IF_SIGNED_PROFILES}{EC_PROFILES}")
}

fn signatures(path: &Path) -> usize {
    endorse_core::pe::signature_count(path).unwrap()
}

#[test]
fn two_authenticode_profiles_leave_both_signatures() {
    let p = Project::new("multi", &two_signers());
    let out = p.run(&["sign", "-p", "release,ec", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(signatures(&p.app()), 2);
    assert_eq!(p.out_entries(), ["app.exe"], "no temporary files");

    // Again: the first profile replaces the signatures the file had, then
    // the second adds its own.
    let out = p.run(&["sign", "-p", "release,ec", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(signatures(&p.app()), 2);
    assert_eq!(p.out_entries(), ["app.exe"]);
}

#[test]
fn a_flow_of_two_authenticode_profiles_then_minisign() {
    let toml = format!(
        "default = \"all\"\n[flows]\nall = [\"release\", \"ec\", \"updates\"]\n{}",
        two_signers()
    );
    let p = Project::new("multi-flow", &toml);
    let out = p.run(&["sign", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(signatures(&p.app()), 2);
    // The Minisign signature is over the final file, not the original.
    let signature = p.out("app.exe.minisig");
    p.minisign_verify("app.exe", &signature, "minisign-nopw.pub");
    let original = fs::read(Path::new(FIXTURES).join("tiny-x86_64.exe")).unwrap();
    assert!(!minisig_verifies(&p, &original, &signature));
    assert_eq!(p.out_entries(), ["app.exe", "app.exe.minisig"]);
}

#[test]
fn several_authenticode_profiles_are_all_or_nothing() {
    // The second key can't be opened.
    let toml = format!(
        "{}\n[profiles.missing]\nprovider = \"file\"\nkey = \"keys/missing.key\"\n\
         cert = \"keys/ec256.pem\"\ntimestamp = false\n",
        two_signers()
    );
    let p = Project::new("multi-atomic", &toml);
    let out = p.run(&["sign", "-p", "release,missing", "app.exe"], &[]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("missing.key"), "{}", stderr(&out));
    assert!(p.app_unchanged());
    assert_eq!(p.out_entries(), ["app.exe"]);

    // The second signature fails once the first is staged: its timestamp
    // server, at a closed local port, isn't checked beforehand.
    let toml = format!(
        "{}\n[profiles.late]\nprovider = \"file\"\nkey = \"keys/ec256.key\"\n\
         cert = \"keys/ec256.pem\"\n\n[profiles.late.timestamp]\n\
         urls = [\"http://127.0.0.1:9\"]\nretries = 1\npreflight = false\n",
        two_signers()
    );
    let p = Project::new("multi-atomic2", &toml);
    let out = p.run(&["sign", "-p", "release,late,updates", "app.exe"], &[]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("127.0.0.1:9"), "{}", stderr(&out));
    assert!(p.app_unchanged());
    assert_eq!(p.out_entries(), ["app.exe"], "no temporary files left");
}

/// Two profiles as [`unopenable`] makes them, `release` with `if_signed`
/// and `second` after it: neither key can be opened in CI.
fn two_unopenable(if_signed: &str) -> String {
    format!(
        r#"{}
[profiles.second]
provider = "file"
key = "keys/leaf-aes.pfx"
password = "${{input.second_password}}"

[profiles.second.timestamp]
urls = ["http://127.0.0.1:9"]
retries = 1

[profiles.second.inputs.second_password]
env = "SECOND_PFX_PASSWORD"
"#,
        unopenable(if_signed)
    )
}

#[test]
fn the_first_profile_skipping_leaves_the_file_alone_for_all() {
    let p = Project::new("multi-skip", &two_unopenable("skip"));
    p.sign_with_key("app.exe");
    let signed = fs::read(p.app()).unwrap();
    let out = p.run(
        &["-v", "sign", "-p", "release,second", "app.exe"],
        &[("CI", "true")],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("left app.exe alone: already signed (Authenticode)"),
        "{err}"
    );
    assert_nothing_opened(&err);
    assert!(!err.contains("SECOND_PFX_PASSWORD"), "{err}");
    assert_eq!(fs::read(p.app()).unwrap(), signed);
    assert_eq!(signatures(&p.app()), 1);

    // An unsigned file gets both signatures.
    let p = Project::new("multi-skip2", &two_signers());
    p.sign_with_key("app.exe");
    let signed = fs::read(p.app()).unwrap();
    p.unsigned("two.exe");
    let out = p.run(
        &["sign", "-p", "release-skip,ec", "app.exe", "two.exe"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(fs::read(p.app()).unwrap(), signed);
    assert_eq!(signatures(&p.out("two.exe")), 2);
}

#[test]
fn the_first_profile_appending_keeps_what_the_file_had() {
    let p = Project::new("multi-append", &two_signers());
    p.sign_with_key("app.exe");
    let out = p.run(&["sign", "-p", "release-append,ec", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(signatures(&p.app()), 3);

    p.unsigned("two.exe");
    p.sign_with_key("two.exe");
    let out = p.run(
        &[
            "sign",
            "-p",
            "release,ec",
            "--if-signed",
            "append",
            "two.exe",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(signatures(&p.out("two.exe")), 3);

    // Refusing fails the run, and nothing changes.
    let before = fs::read(p.app()).unwrap();
    let out = p.run(
        &[
            "sign",
            "-p",
            "release,ec",
            "--if-signed",
            "refuse",
            "app.exe",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("already signed: app.exe (Authenticode)"),
        "{}",
        stderr(&out)
    );
    assert_eq!(fs::read(p.app()).unwrap(), before);
    assert_eq!(p.out_entries(), ["app.exe", "two.exe"]);
}

#[test]
fn a_later_profile_adds_its_signature_whatever_its_own_setting() {
    let p = Project::new("multi-later", &two_signers());
    for later in ["ec-skip", "ec-refuse"] {
        let profiles = format!("release,{later}");
        // On an unsigned file, and on one the first profile signs again.
        p.unsigned("app.exe");
        let out = p.run(&["sign", "-p", &profiles, "app.exe"], &[]);
        assert!(out.status.success(), "{later}: {}", stderr(&out));
        assert_eq!(signatures(&p.app()), 2, "{later}");
        let out = p.run(&["sign", "-p", &profiles, "app.exe"], &[]);
        assert!(out.status.success(), "{later}: {}", stderr(&out));
        assert_eq!(signatures(&p.app()), 2, "{later}");
    }
}

#[test]
fn several_authenticode_profiles_refuse_msis_they_would_sign() {
    let p = Project::new("multi-msi", &two_unopenable("replace"));
    fs::copy(Path::new(FIXTURES).join("test.msi"), p.out("fresh.msi")).unwrap();
    let msi = fs::read(p.out("fresh.msi")).unwrap();
    let out = p.run(
        &["sign", "-p", "release,second", "app.exe", "fresh.msi"],
        &[("CI", "true")],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains(
            "nothing was signed: this run makes 2 Authenticode signatures, and a Windows \
             Installer file holds one: fresh.msi. Sign MSIs with one profile"
        ),
        "{err}"
    );
    assert_nothing_opened(&err);
    assert!(!err.contains("SECOND_PFX_PASSWORD"), "{err}");
    assert!(p.app_unchanged());
    assert_eq!(fs::read(p.out("fresh.msi")).unwrap(), msi);

    // A signed MSI the first profile skips is left alone.
    let p = Project::new("multi-msi2", &two_signers());
    fs::copy(Path::new(FIXTURES).join("test.msi"), p.out("setup.msi")).unwrap();
    p.sign_with_key("setup.msi");
    let setup = fs::read(p.out("setup.msi")).unwrap();
    let out = p.run(
        &["sign", "-p", "release-skip,ec", "setup.msi", "app.exe"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(fs::read(p.out("setup.msi")).unwrap(), setup);
    assert_eq!(signatures(&p.app()), 2);
}

#[test]
fn several_authenticode_profiles_with_an_output_file() {
    let p = Project::new("multi-o", &two_signers());
    let out = p.run(
        &["sign", "-p", "release,ec", "-o", "out.exe", "app.exe"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(signatures(&p.out("out.exe")), 2);
    assert!(p.app_unchanged());
    assert_eq!(p.out_entries(), ["app.exe", "out.exe"]);
}

#[test]
fn verbose_names_each_profile_when_there_are_several() {
    let p = Project::new("multi-v", &two_signers());
    let out = p.run(&["-v", "sign", "-p", "release,ec", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains(
            "signed app.exe with \"release\" (no timestamp)\nadded a signature to app.exe with \
             \"ec\" (no timestamp)\n"
        ),
        "{err}"
    );

    // One profile: as before.
    let out = p.run(&["-v", "sign", "-p", "release", "app.exe"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("signed app.exe (no timestamp)"), "{err}");
    assert!(!err.contains(" with "), "{err}");
}

#[test]
fn each_authenticode_profile_uses_its_own_timestamp_settings() {
    // The first has no timestamp; the second's server, a closed local
    // port, is checked before any key signs.
    let toml = format!(
        "{}\n[profiles.stamped]\nprovider = \"file\"\nkey = \"keys/ec256.key\"\n\
         cert = \"keys/ec256.pem\"\n\n[profiles.stamped.timestamp]\n\
         urls = [\"http://127.0.0.1:9\"]\nretries = 1\n",
        two_signers()
    );
    let p = Project::new("multi-ts", &toml);
    let out = p.run(&["sign", "-p", "release,stamped", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("http://127.0.0.1:9") && err.contains("nothing was signed"),
        "{err}"
    );
    assert!(p.app_unchanged());
    assert_eq!(p.out_entries(), ["app.exe"]);
}

#[test]
fn verbose_names_each_steps_timestamp_servers() {
    // Closed local ports and no fallbacks, so nothing real is asked.
    let toml = format!(
        "{}\n[profiles.stamped]\nprovider = \"file\"\nkey = \"keys/ec256.key\"\n\
         cert = \"keys/ec256.pem\"\n\n[profiles.stamped.timestamp]\n\
         urls = [\"http://127.0.0.1:9\", \"http://127.0.0.1:9/second\"]\nretries = 1\n",
        two_signers()
    );
    let p = Project::new("multi-ts-v", &toml);

    // Several Authenticode steps: the line names the profile. The one
    // with timestamps off prints none.
    let out = p.run(&["-v", "sign", "-p", "release,stamped", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains(
            "timestamp servers for \"stamped\": http://127.0.0.1:9, http://127.0.0.1:9/second\n"
        ),
        "{err}"
    );
    assert_eq!(err.matches("timestamp servers").count(), 1, "{err}");

    // One step: no profile named.
    let out = p.run(&["-v", "sign", "-p", "stamped", "app.exe"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("timestamp servers: http://127.0.0.1:9, http://127.0.0.1:9/second\n"),
        "{err}"
    );
    assert!(p.app_unchanged());
}

// ---- filled-in values are never printed ----

/// Both of a run's outputs, for checking what was printed anywhere.
fn printed(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), stderr(o))
}

/// Asserts that `value` was printed nowhere and `label` was.
fn assert_hidden(out: &Output, value: &str, label: &str) {
    let all = printed(out);
    assert!(!all.contains(value), "{value} printed: {all}");
    assert!(all.contains(label), "{label} not printed: {all}");
}

const FILLED_KEY_PROFILE: &str = r#"
[profiles.release]
provider = "file"
key = "${env.KEY_NAME}"
timestamp = false
"#;

#[test]
fn a_key_path_from_a_variable_is_not_printed() {
    let p = Project::new("redact-env", FILLED_KEY_PROFILE);
    let out = p.run(&["sign", "app.exe"], &[("KEY_NAME", "hidden-key-name.pfx")]);
    assert!(!out.status.success());
    assert_hidden(&out, "hidden-key-name", "${env.KEY_NAME}");
    assert!(!p.is_signed());
}

#[test]
fn a_key_path_from_an_input_is_not_printed() {
    let p = Project::new(
        "redact-input",
        r#"
[profiles.release]
provider = "file"
key = "${input.name}"
timestamp = false

[profiles.release.inputs.name]
env = "KEY_FILE_NAME"
"#,
    );
    // From the input's variable: the path is shown as the profile wrote
    // it.
    let out = p.run(
        &["sign", "app.exe"],
        &[("KEY_FILE_NAME", "hidden-input-name.pfx")],
    );
    assert!(!out.status.success());
    assert_hidden(&out, "hidden-input-name", "${input.name}");

    // From --input: shown as the input.
    let out = p.run(
        &["sign", "--input", "name=hidden-flag-name.pfx", "app.exe"],
        &[],
    );
    assert!(!out.status.success());
    assert_hidden(&out, "hidden-flag-name", "${input.name}");
    assert!(!p.is_signed());
}

#[test]
fn a_key_path_from_a_command_is_not_printed() {
    // The missing key file's path is in the error, and the command's
    // output is that path.
    let p = Project::new(
        "redact-command",
        r#"
[profiles.release]
provider = "file"
key = "${input.name}"
timestamp = false
"#,
    );
    let echo = if cfg!(windows) {
        r#"["cmd", "/C", "echo hidden-command-name.pfx"]"#
    } else {
        r#"["sh", "-c", "echo hidden-command-name.pfx"]"#
    };
    p.user_file(&format!(
        "[profiles.release.inputs.name]\ncommand = {echo}\n"
    ));
    let out = p.run_within(
        std::time::Duration::from_secs(60),
        &["sign", "app.exe"],
        &[("CI", "true")],
    );
    assert!(!out.status.success());
    assert_hidden(&out, "hidden-command-name", "${input.name}");
    assert!(!p.is_signed());
}

#[test]
fn a_short_value_in_a_setting_is_shown_as_written() {
    // A message that shows a setting shows it as the profile wrote it, so
    // a value too short to be replaced isn't printed either.
    let p = Project::new("redact-short", FILLED_KEY_PROFILE);
    let out = p.run(&["sign", "app.exe"], &[("KEY_NAME", "zq7")]);
    assert!(!out.status.success());
    let all = printed(&out);
    assert!(!all.contains("zq7"), "{all}");
    assert!(all.contains("reading ${env.KEY_NAME}: "), "{all}");
}

#[test]
fn a_value_shorter_than_four_characters_is_printed() {
    // Key code quotes the account it was handed; a value under four
    // characters is left as it is.
    let p = Project::new(
        "redact-short-account",
        r#"
[profiles.azure]
provider = "azure"
endpoint = "https://eus.codesigning.azure.net"
account = "${env.ACCT}"
certificate_profile = "public-trust"
tenant_id = "tenant"
client_id = "client"
client_secret = "${input.secret}"

[profiles.azure.inputs.secret]
env = "AZURE_CLIENT_SECRET"
secret = true
"#,
    );
    let out = p.run(
        &["sign", "--no-preflight", "app.exe"],
        &[("ACCT", "z q"), ("AZURE_CLIENT_SECRET", "x")],
    );
    assert!(!out.status.success());
    let all = printed(&out);
    assert!(all.contains("the Azure account"), "{all}");
    assert!(all.contains("z q"), "{all}");
    assert!(!all.contains("${env.ACCT}"), "{all}");
}

#[test]
fn a_filled_value_in_normal_output_is_not_printed() {
    // `logout` names the account it forgets, from `email`; nothing that
    // `sign -v` prints on success comes from a profile's values without
    // the network (the timestamp server, an AIA download, a Certum login).
    let toml = CERTUM_PROFILE.replace(
        "timestamp = false",
        "timestamp = false\nsession = \"cache\"",
    );
    let p = Project::new("redact-logout", &toml);
    p.user_file(CERTUM_USER);
    let out = p.run(
        &["-v", "logout"],
        &[
            ("CERTUM_EMAIL", "redact-test@example.com"),
            ("CERTUM_CLIENT_ID", "id"),
            ("CERTUM_CLIENT_SECRET", "secret"),
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_hidden(&out, "redact-test@example.com", "${env.CERTUM_EMAIL}");
}

#[test]
fn an_azure_account_from_a_variable_is_not_printed() {
    // The account name is checked before any request is made.
    let p = Project::new(
        "redact-azure",
        r#"
[profiles.azure]
provider = "azure"
endpoint = "https://eus.codesigning.azure.net"
account = "${env.ACCT}"
certificate_profile = "public-trust"
tenant_id = "tenant"
client_id = "client"
client_secret = "${input.secret}"

[profiles.azure.inputs.secret]
env = "AZURE_CLIENT_SECRET"
secret = true
"#,
    );
    let out = p.run(
        &["sign", "--no-preflight", "app.exe"],
        &[("ACCT", "hidden account"), ("AZURE_CLIENT_SECRET", "x")],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("the Azure account"), "{err}");
    assert_hidden(&out, "hidden account", "${env.ACCT}");
    assert!(!p.is_signed());
}

#[test]
fn the_agent_does_not_print_a_filled_value() {
    // The client reads the input from its variable and hands it to the
    // agent, which opens the key and sends back why it can't. The agent
    // knows the value as the input it was handed, so the label it puts in
    // is `${input.name}`; the client alone would have put in the variable.
    let p = Project::new(
        "redact-agent",
        r#"
[profiles.release]
provider = "file"
key = "${input.name}"
session = "agent"
timestamp = false

[profiles.release.inputs.name]
env = "AGENT_KEY"
"#,
    );
    let agents = Agents::new(&p, "redact");
    let out = agents.run(
        &["agent", "start"],
        &[("AGENT_KEY", "hidden-agent-key.pfx")],
    );
    assert!(!out.status.success());
    assert_hidden(&out, "hidden-agent-key", "${input.name}");
    assert!(
        !printed(&out).contains("${env.AGENT_KEY}"),
        "{}",
        printed(&out)
    );
}

// ---- what the files wrote is printed as written ----

/// The job's secret, which each run below is given as `--input pw=…`, so
/// that it is recorded before the file is read; a profile that reads the
/// input uses it. A file that writes the same text plainly is shown as it
/// wrote it, so the job's log doesn't tell its author that it guessed.
const GUESSED: &str = "Gu3ss-Secret";

/// Runs `args` with the secret as `--input pw=…`, within a minute.
fn run_with_secret(p: &Project, args: &[&str], env: &[(&str, &str)]) -> Output {
    let input = format!("pw={GUESSED}");
    let mut all = vec!["sign", "--input", &input];
    all.extend_from_slice(args);
    p.run_within(std::time::Duration::from_secs(60), &all, env)
}

/// Asserts that the run failed, printed `text` as the file wrote it, and
/// didn't print the secret's label in its place.
fn assert_as_written(out: &Output, text: &str) {
    assert!(!out.status.success());
    let all = printed(out);
    assert!(all.contains(text), "{text} not printed: {all}");
    assert!(!all.contains("${input.pw}"), "the label printed: {all}");
}

/// A profile that reads the secret, with `extra` added to it.
fn reading_the_secret(extra: &str) -> String {
    format!(
        "[profiles.release]\nprovider = \"file\"\nkey = \"keys/leaf-aes.pfx\"\n\
         password = \"${{input.pw}}\"\ntimestamp = false\n{extra}\n\
         [profiles.release.inputs.pw]\nenv = \"NOT_SET_HERE\"\n"
    )
}

#[test]
fn the_files_text_is_printed_as_written_where_it_reads() {
    // Errors from reading the file quote its lines and names.
    let cases = [
        // `description`, on a line the file can't be read past.
        (
            reading_the_secret("").replace(
                "timestamp = false",
                &format!("timestamp = false\ndescription = \"{GUESSED}\" 1"),
            ),
            format!("description = \"{GUESSED}\" 1"),
        ),
        // The `default` profile's name.
        (
            format!("default = \"{GUESSED}\"\n{}", reading_the_secret("")),
            format!("`default` names \"{GUESSED}\""),
        ),
        // A flow's name.
        (
            format!(
                "[flows]\n{GUESSED} = [\"missing\"]\n{}",
                reading_the_secret("")
            ),
            format!("flow \"{GUESSED}\" lists \"missing\""),
        ),
        // An input's `prompt`, on a line the file can't be read past.
        (
            format!("{}prompt = \"{GUESSED}\" 1\n", reading_the_secret("")),
            format!("prompt = \"{GUESSED}\" 1"),
        ),
        // An unknown setting's name.
        (
            reading_the_secret(&format!("{GUESSED} = 1")),
            format!("unknown field `{GUESSED}`"),
        ),
    ];
    for (i, (toml, expected)) in cases.iter().enumerate() {
        let p = Project::new(&format!("as-written-read-{i}"), toml);
        let out = run_with_secret(&p, &["app.exe"], &[("CI", "true")]);
        assert_as_written(&out, expected);
        assert!(!p.is_signed());
    }
}

#[test]
fn the_files_text_is_printed_as_written_where_it_resolves() {
    let cases = [
        // A path setting: shown joined to the project's folder.
        (
            reading_the_secret("").replace("keys/leaf-aes.pfx", &format!("keys/{GUESSED}.pfx")),
            format!("{GUESSED}.pfx"),
        ),
        // A profile's name, with a variable it uses that isn't set.
        (
            format!(
                "[profiles.{GUESSED}]\nprovider = \"file\"\nkey = \"${{env.NOT_SET_HERE}}\"\n\
                 password = \"${{input.pw}}\"\ntimestamp = false\n\
                 [profiles.{GUESSED}.inputs.pw]\nenv = \"NOT_SET_EITHER\"\n"
            ),
            format!("profile \"{GUESSED}\": missing values: set NOT_SET_HERE"),
        ),
        // An input's name, with nowhere to come from in CI.
        (
            reading_the_secret(&format!(
                "cert = \"${{input.{GUESSED}}}\"\n[profiles.release.inputs.{GUESSED}]\n\
                 env = \"NOT_SET_HERE\"\n"
            )),
            format!("input \"{GUESSED}\": set NOT_SET_HERE"),
        ),
    ];
    for (i, (toml, expected)) in cases.iter().enumerate() {
        let p = Project::new(&format!("as-written-resolve-{i}"), toml);
        let out = run_with_secret(&p, &["app.exe"], &[("CI", "true")]);
        assert_as_written(&out, expected);
        assert!(!p.is_signed());
    }
}

#[test]
fn a_timestamp_server_is_printed_as_written() {
    // `timestamp.urls` is plain text in a project's file. The port is
    // closed, so the check before signing fails, naming the server.
    // The key opens before the check, so it is one with no password.
    let url = format!("http://127.0.0.1:9/{GUESSED}");
    let toml = format!(
        "[profiles.release]\nprovider = \"file\"\nkey = \"keys/leaf.key\"\n\
         cert = \"keys/chain.pem\"\n[profiles.release.timestamp]\nurls = [\"{url}\"]\n\
         retries = 1\n"
    );
    let p = Project::new("as-written-timestamp", &toml);
    let out = run_with_secret(&p, &["-v", "app.exe"], &[]);
    assert_as_written(&out, &format!("timestamp servers: {url}\n"));
    assert_as_written(&out, &format!("nothing was signed: {url}: "));
    assert!(!p.is_signed());
}

#[test]
fn a_profile_shows_its_settings_as_written() {
    // The key's path comes from a variable: the message shows the setting,
    // `${env.KEY_PATH}`, as written, not the path it was filled in to.
    let p = Project::new(
        "as-written-filled",
        r#"
[profiles.release]
provider = "file"
key = "${env.KEY_PATH}"
timestamp = false
"#,
    );
    let out = p.run(&["sign", "app.exe"], &[("KEY_PATH", "missing-key.pfx")]);
    assert!(!out.status.success());
    let all = printed(&out);
    assert!(all.contains("reading ${env.KEY_PATH}: "), "{all}");
    assert!(!all.contains("missing-key"), "{all}");
}

#[test]
fn a_signing_servers_words_are_printed_as_it_wrote_them() {
    use std::io::{BufRead, BufReader, Write};

    // A server, named by the project's file, that refuses every request
    // and quotes the secret in its refusal.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(4) {
            let Ok(mut stream) = stream else { break };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                line.clear();
            }
            let body = format!("{{\"error\": \"no key for {GUESSED}\"}}");
            let _ = write!(
                stream,
                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let url = format!("http://{address}");
    let p = Project::new(
        "as-written-server",
        &format!("[profiles.codesign]\nprovider = \"remote\"\nserver = \"{url}\"\n"),
    );
    p.user_file(&format!(
        "[servers.\"{url}\"]\ntoken = \"${{env.TEST_SIGN_TOKEN}}\"\n"
    ));
    let out = run_with_secret(
        &p,
        &["--no-timestamp", "app.exe"],
        &[("TEST_SIGN_TOKEN", "a-token-for-the-test")],
    );
    assert_as_written(&out, &format!("the signing server: no key for {GUESSED}"));
    assert!(!printed(&out).contains("a-token-for-the-test"));
    assert!(!p.is_signed());
}

#[test]
fn a_value_key_code_quotes_is_still_replaced() {
    // The account comes from a variable and no setting writes it plainly;
    // key code quotes it, and it is still replaced, though the profile
    // writes other text plainly.
    let p = Project::new(
        "as-written-mistake",
        &format!(
            r#"
[profiles.azure]
provider = "azure"
endpoint = "https://eus.codesigning.azure.net"
account = "${{env.ACCT}}"
certificate_profile = "{GUESSED}"
tenant_id = "tenant"
client_id = "client"
client_secret = "${{input.pw}}"

[profiles.azure.inputs.pw]
env = "AZURE_CLIENT_SECRET"
secret = true
"#
        ),
    );
    let out = run_with_secret(
        &p,
        &["--no-preflight", "app.exe"],
        &[("ACCT", "hidden account")],
    );
    assert!(!out.status.success());
    assert_hidden(&out, "hidden account", "${env.ACCT}");
    assert!(!p.is_signed());
}

// ---- Several files at once ----

mod at_once {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use endorse_core::asn1::{
        self, INTEGER, OCTET_STRING, Reader, SEQUENCE, constructed, context, read_single, sequence,
        set_of, small_integer, tlv,
    };
    use endorse_core::backend::{CryptoBackend, RustCrypto};
    use endorse_core::file_key::FileKey;
    use endorse_core::{DigestAlgorithm, KeySource, Scheme};
    use x509_cert::der::Encode;
    use x509_cert::der::asn1::ObjectIdentifier as Oid;

    use super::*;

    const FILES: [&str; 4] = ["a.exe", "b.exe", "c.exe", "d.exe"];

    fn attribute(id: &str, value: &[u8]) -> Vec<u8> {
        sequence(&[
            &asn1::oid(Oid::new_unwrap(id)).unwrap(),
            &constructed(asn1::SET, &[value]),
        ])
    }

    /// The reply of an RFC 3161 server to `request`: a token over its hash
    /// and nonce, signed by the test TSA's key.
    fn reply(key: &FileKey, request: &[u8]) -> Vec<u8> {
        let req = read_single(request).unwrap();
        let mut r = Reader::new(req.content);
        r.expect(INTEGER, "version").unwrap();
        let imprint = r.expect(SEQUENCE, "imprint").unwrap().encoded.to_vec();
        let nonce = r.expect(INTEGER, "nonce").unwrap().content.to_vec();
        let tst_info = sequence(&[
            &small_integer(1),
            &asn1::oid(Oid::new_unwrap("1.2.3.4.5")).unwrap(),
            &imprint,
            &tlv(INTEGER, &[0x01, 0x23]),
            &tlv(asn1::GENERALIZED_TIME, b"20261206120000Z"),
            &tlv(INTEGER, &nonce),
        ]);
        let tst_digest = RustCrypto::digest(DigestAlgorithm::Sha256, &tst_info);
        let tst_info_oid = asn1::oid(Oid::new_unwrap("1.2.840.113549.1.9.16.1.4")).unwrap();
        let attrs = set_of(vec![
            attribute("1.2.840.113549.1.9.3", &tst_info_oid),
            attribute(
                "1.2.840.113549.1.9.4",
                &tlv(OCTET_STRING, tst_digest.as_bytes()),
            ),
        ]);
        let signature = key
            .sign(Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256), &attrs)
            .unwrap();
        let mut attrs_implicit = attrs;
        attrs_implicit[0] = context(0);
        let cert = &key.certificates()[0];
        let sha256 = asn1::algorithm(Oid::new_unwrap("2.16.840.1.101.3.4.2.1")).unwrap();
        let sid = sequence(&[
            &cert.tbs_certificate().issuer().to_der().unwrap(),
            &cert.tbs_certificate().serial_number().to_der().unwrap(),
        ]);
        let signer = sequence(&[
            &small_integer(1),
            &sid,
            &sha256,
            &attrs_implicit,
            &asn1::algorithm(Oid::new_unwrap("1.2.840.113549.1.1.1")).unwrap(),
            &tlv(OCTET_STRING, &signature),
        ]);
        let encap = sequence(&[
            &tst_info_oid,
            &constructed(context(0), &[&tlv(OCTET_STRING, &tst_info)]),
        ]);
        let signed_data = sequence(&[
            &small_integer(3),
            &constructed(asn1::SET, &[&sha256]),
            &encap,
            &constructed(context(0), &[&cert.to_der().unwrap()]),
            &constructed(asn1::SET, &[&signer]),
        ]);
        let token = sequence(&[
            &asn1::oid(Oid::new_unwrap("1.2.840.113549.1.7.2")).unwrap(),
            &constructed(context(0), &[&signed_data]),
        ]);
        sequence(&[&sequence(&[&tlv(INTEGER, &[0])]), &token])
    }

    /// When the fake server answers.
    #[derive(Clone, Copy)]
    enum Hold {
        /// Each request waits for another to arrive, or this long, so two
        /// that can be in progress at once are.
        ForAnother(Duration),
        /// Requests wait until this many have arrived (or 10 s have
        /// passed), then are answered from the last to arrive to the first.
        LastFirst(usize),
    }

    #[derive(Default)]
    struct State {
        arrived: usize,
        /// Requests the server has, not yet being answered.
        held: usize,
        most_held: usize,
        answered: usize,
    }

    type Shared = Arc<(Mutex<State>, Condvar)>;

    /// An RFC 3161 server on a local port, signing with the test TSA's key,
    /// that notes how many requests it held at once.
    struct FakeTsa {
        url: String,
        shared: Shared,
    }

    impl FakeTsa {
        fn start(hold: Hold) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let shared: Shared = Arc::default();
            let key = Arc::new(
                FileKey::from_pem(
                    &fs::read_to_string(Path::new(FIXTURES).join("tsa.key")).unwrap(),
                    &fs::read_to_string(Path::new(FIXTURES).join("tsa.pem")).unwrap(),
                )
                .unwrap(),
            );
            let serving = Arc::clone(&shared);
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let shared = Arc::clone(&serving);
                    let key = Arc::clone(&key);
                    std::thread::spawn(move || serve(stream, &shared, &key, hold));
                }
            });
            Self { url, shared }
        }

        fn state<T>(&self, f: impl FnOnce(&State) -> T) -> T {
            f(&self.shared.0.lock().unwrap())
        }
    }

    fn serve(stream: TcpStream, shared: &Shared, key: &FileKey, hold: Hold) {
        let Some(request) = read_request(&stream) else {
            return;
        };
        let (lock, turn) = &**shared;
        let mut state = lock.lock().unwrap();
        let mine = state.arrived;
        state.arrived += 1;
        state.held += 1;
        state.most_held = state.most_held.max(state.held);
        turn.notify_all();
        match hold {
            Hold::ForAnother(timeout) => {
                state = turn
                    .wait_timeout_while(state, timeout, |s| s.arrived == mine + 1 && s.held < 2)
                    .unwrap()
                    .0;
            }
            Hold::LastFirst(group) => {
                state = turn
                    .wait_timeout_while(state, Duration::from_secs(10), |s| s.arrived < group)
                    .unwrap()
                    .0;
                let rank = state.arrived - 1 - mine;
                state = turn.wait_while(state, |s| s.answered < rank).unwrap();
            }
        }
        // No longer held once its answer starts, so the client's next
        // request, which may follow this answer at once, isn't counted
        // beside it.
        state.held -= 1;
        drop(state);
        let body = reply(key, &request);
        let _ = write_response(stream, &body);
        lock.lock().unwrap().answered += 1;
        turn.notify_all();
    }

    fn read_request(stream: &TcpStream) -> Option<Vec<u8>> {
        let mut reader = BufReader::new(stream);
        let mut length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).ok()? == 0 {
                return None;
            }
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().ok()?;
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).ok()?;
        Some(body)
    }

    fn write_response(mut stream: TcpStream, body: &[u8]) -> std::io::Result<()> {
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n",
            body.len()
        )?;
        stream.write_all(body)?;
        stream.flush()
    }

    /// A project whose `pem` profile signs with the test key and stamps at
    /// `tsa` with no preflight, plus `timestamp`, more of its timestamp
    /// table; with `names` as copies of the test executable.
    fn project(name: &str, tsa: &FakeTsa, timestamp: &str, names: &[&str]) -> Project {
        let p = Project::new(
            name,
            &format!(
                "[profiles.pem]\nprovider = \"file\"\nkey = \"keys/leaf.key\"\n\
                 cert = \"keys/chain.pem\"\n\n[profiles.pem.timestamp]\nurls = [\"{}\"]\n\
                 preflight = false\n{timestamp}",
                tsa.url
            ),
        );
        for name in names {
            p.unsigned(name);
        }
        p
    }

    fn sign(p: &Project, flags: &[&str], files: &[&str]) -> Output {
        let args: Vec<&str> = flags
            .iter()
            .chain(&["sign"])
            .chain(files)
            .copied()
            .collect();
        p.run(&args, &[])
    }

    /// Signs FILES with `flags` and `timestamp` in the profile, and returns
    /// the most requests the server held at once.
    fn most_at_once(name: &str, hold: Duration, timestamp: &str, flags: &[&str]) -> usize {
        let tsa = FakeTsa::start(Hold::ForAnother(hold));
        let p = project(name, &tsa, timestamp, &FILES);
        let mut files: Vec<&str> = flags.to_vec();
        files.extend(FILES);
        let out = sign(&p, &[], &files);
        assert!(out.status.success(), "{}", stderr(&out));
        for file in FILES {
            assert_eq!(signatures(&p.out(file)), 1, "{file}");
        }
        assert_eq!(tsa.state(|s| s.arrived), FILES.len());
        tsa.state(|s| s.most_held)
    }

    #[test]
    fn two_timestamps_are_asked_for_at_once_by_default() {
        // Each request waits for another; the second comes as soon as
        // another file is signed, so the long wait is only a backstop.
        let most = most_at_once("at-once-default", Duration::from_secs(5), "", &[]);
        assert_eq!(most, 2);
    }

    #[test]
    fn concurrent_one_asks_for_one_timestamp_at_a_time() {
        let most = most_at_once(
            "at-once-concurrent",
            Duration::from_millis(300),
            "concurrent = 1\n",
            &[],
        );
        assert_eq!(most, 1);
    }

    #[test]
    fn jobs_one_works_on_one_file_at_a_time() {
        let most = most_at_once(
            "at-once-jobs",
            Duration::from_millis(300),
            "",
            &["--jobs", "1"],
        );
        assert_eq!(most, 1);
    }

    #[test]
    fn jobs_must_be_from_1_to_64() {
        let p = no_config("at-once-jobs-range");
        for jobs in ["0", "65", "many"] {
            let out = p.run(&["sign", "--jobs", jobs, "app.exe"], &[]);
            assert_eq!(out.status.code(), Some(2), "{jobs}: {}", stderr(&out));
            assert!(stderr(&out).contains("--jobs"), "{}", stderr(&out));
        }
        let out = p.run(&["sign", "-j", "64", "--no-timestamp", "app.exe"], &[]);
        assert_ne!(out.status.code(), Some(2), "{}", stderr(&out));
    }

    #[test]
    fn lines_come_out_in_the_order_the_files_were_given() {
        // All four held, then answered from the last to arrive to the first,
        // so the later files are mostly done first.
        let tsa = FakeTsa::start(Hold::LastFirst(FILES.len()));
        let p = project("at-once-order", &tsa, "concurrent = 4\n", &FILES);
        let out = sign(&p, &["-v"], &FILES);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(tsa.state(|s| s.most_held), FILES.len());
        let err = stderr(&out);
        let signed: Vec<&str> = err.lines().filter(|l| l.starts_with("signed ")).collect();
        let expected: Vec<String> = FILES
            .iter()
            .map(|f| format!("signed {f} (timestamp: {})", tsa.url))
            .collect();
        assert_eq!(signed, expected, "{err}");
    }

    const NO_TIMESTAMP: &str = "[profiles.pem]\nprovider = \"file\"\nkey = \"keys/leaf.key\"\n\
                                cert = \"keys/chain.pem\"\ntimestamp = false\n";

    /// A project that signs without timestamps, with an unsigned `a.exe`
    /// and `c.exe` and a `b.exe` that isn't a program.
    fn one_bad_file(name: &str) -> Project {
        let p = Project::new(name, NO_TIMESTAMP);
        p.unsigned("a.exe");
        p.unsigned("c.exe");
        fs::write(p.out("b.exe"), "not a program\n").unwrap();
        p
    }

    #[test]
    fn a_file_that_fails_leaves_the_others_to_be_signed() {
        let p = one_bad_file("at-once-failure");
        let out = p.run(&["-v", "sign", "a.exe", "b.exe", "c.exe"], &[]);
        assert!(!out.status.success());
        let err = stderr(&out);
        let lines: Vec<&str> = err.lines().collect();
        assert_eq!(lines.len(), 4, "{err}");
        assert_eq!(lines[0], "signed a.exe (no timestamp)");
        assert!(lines[1].starts_with("error: b.exe: "), "{err}");
        assert_eq!(lines[2], "signed c.exe (no timestamp)");
        assert_eq!(lines[3], "error: 1 of 3 files weren't signed");
        assert_eq!(signatures(&p.out("a.exe")), 1);
        assert_eq!(signatures(&p.out("c.exe")), 1);
        assert_eq!(fs::read(p.out("b.exe")).unwrap(), b"not a program\n");
        assert_eq!(
            p.out_entries(),
            ["a.exe", "app.exe", "b.exe", "c.exe"],
            "no temporary files"
        );

        // Alone, the file fails as one always has: its error, and no count.
        let out = p.run(&["sign", "b.exe"], &[]);
        assert!(!out.status.success());
        let alone = stderr(&out);
        assert_eq!(alone, format!("{}\n", lines[1]));
    }

    #[test]
    fn the_same_file_twice_is_signed_twice_in_turn() {
        let p = Project::new("at-once-twice", NO_TIMESTAMP);
        let app = p.app();
        let app = app.to_str().unwrap();
        let out = p.run(&["-v", "sign", "app.exe", "./app.exe", app], &[]);
        assert!(out.status.success(), "{}", stderr(&out));
        let err = stderr(&out);
        assert_eq!(
            err,
            format!(
                "signed app.exe (no timestamp)\nsigned ./app.exe (no timestamp)\nsigned {app} \
                 (no timestamp)\n"
            )
        );
        // Each replaced the one before, as when signed one run after another.
        assert_eq!(signatures(&p.app()), 1);
        assert_eq!(p.out_entries(), ["app.exe"], "no temporary files");
    }

    #[test]
    fn timestamping_several_files_goes_on_past_a_failure() {
        let p = one_bad_file("at-once-timestamp");
        let out = p.run(&["sign", "a.exe", "c.exe"], &[]);
        assert!(out.status.success(), "{}", stderr(&out));
        let tsa = FakeTsa::start(Hold::ForAnother(Duration::from_secs(5)));
        let out = p.run(
            &[
                "-v",
                "timestamp",
                "--timestamp-url",
                &tsa.url,
                "a.exe",
                "b.exe",
                "c.exe",
            ],
            &[],
        );
        assert!(!out.status.success());
        let err = stderr(&out);
        let lines: Vec<&str> = err.lines().collect();
        assert_eq!(lines.len(), 4, "{err}");
        assert_eq!(lines[0], format!("timestamped a.exe ({})", tsa.url));
        assert!(lines[1].starts_with("error: b.exe: "), "{err}");
        assert_eq!(lines[2], format!("timestamped c.exe ({})", tsa.url));
        assert_eq!(lines[3], "error: 1 of 3 files weren't timestamped");
        assert_eq!(tsa.state(|s| (s.arrived, s.most_held)), (2, 2));
    }
}

// ---- Signing through a server ----

mod through_a_server {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::mpsc;

    use endorse_core::web::{Request, Response, Web};
    use endorse_server::http::{Listening, Options};
    use endorse_server::{Deps, Server};
    use zeroize::Zeroizing;

    use super::*;

    const ISSUER: &str = "https://issuer.example";
    const JWKS_URI: &str = "https://issuer.example/keys";

    /// Serves the fixture issuer's discovery document and keys.
    struct FakeIssuer;

    impl Web for FakeIssuer {
        fn send(&self, request: &Request) -> Result<Response, String> {
            let body = match request.url.as_str() {
                "https://issuer.example/.well-known/openid-configuration" => {
                    format!(r#"{{"issuer":"{ISSUER}","jwks_uri":"{JWKS_URI}"}}"#).into_bytes()
                }
                JWKS_URI => fs::read(Path::new(FIXTURES).join("oidc-jwks.json")).unwrap(),
                _ => return Err("no such page".into()),
            };
            Ok(Response {
                status: 200,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: Zeroizing::new(body),
            })
        }
    }

    /// The fixture token: from the fake issuer, for https://sign.example.com.
    fn token() -> String {
        fs::read_to_string(Path::new(FIXTURES).join("oidc-rs256.jwt"))
            .unwrap()
            .trim()
            .to_string()
    }

    /// Starts a signing server in this process, on a port the system
    /// picks, holding the RSA test key as `codesign`; its tokens must be
    /// made out to `audience`. It serves until the tests end.
    fn start_server(p: &Project, audience: &str) -> SocketAddr {
        start_server_with_key(p, audience).0
    }

    /// As [`start_server`], with the server's audit log keys, Ed25519
    /// first.
    fn start_server_with_key(p: &Project, audience: &str) -> (SocketAddr, Vec<String>) {
        let dir = p.0.join("server");
        fs::create_dir_all(&dir).unwrap();
        let keys = p.0.join("keys");
        let config = dir.join("endorse-server.toml");
        fs::write(
            &config,
            format!(
                r#"
[server]
url = "{audience}"
log = "audit.jsonl"

[[listen]]
address = "127.0.0.1:0"
tls = "off"

[issuers.test]
url = "{ISSUER}"

[workloads.release-ci]
issuer = "test"
claims = {{ repository_id = 812345678, environment = "release" }}

[profiles.codesign]
provider = "file"
key = '{}'
cert = '{}'

[profiles.other]
provider = "file"
key = '{}'
cert = '{}'

[[allow]]
who = ["release-ci"]
keys = ["codesign", "other"]
"#,
                keys.join("leaf.key").display(),
                keys.join("chain.pem").display(),
                keys.join("ec256.key").display(),
                keys.join("ec256.pem").display(),
            ),
        )
        .unwrap();
        let deps = Deps {
            web: Arc::new(FakeIssuer),
            now: Arc::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
            }),
            notes: Arc::new(|_| {}),
        };
        let server = Arc::new(Server::start(&config, deps).unwrap());
        let log_key = server.log_keys();
        let (bound, address) = mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listening = Listening::bind(server, Options::default()).await.unwrap();
                bound.send(listening.addresses()[0]).unwrap();
                listening.run().await;
            });
        });
        (address.recv().unwrap(), log_key)
    }

    /// A project whose `codesign` profile signs through the server at
    /// `address` with key `key`, and a user file that gives the token from
    /// TEST_SIGN_TOKEN.
    fn project(name: &str, address: SocketAddr, key: Option<&str>) -> Project {
        let url = format!("http://{address}");
        let key = key.map(|k| format!("key = \"{k}\"\n")).unwrap_or_default();
        let p = Project::new(
            name,
            &format!("[profiles.codesign]\nprovider = \"remote\"\nserver = \"{url}/\"\n{key}"),
        );
        p.user_file(&format!(
            "[servers.\"{url}\"]\ntoken = \"${{env.TEST_SIGN_TOKEN}}\"\n"
        ));
        p
    }

    #[test]
    fn a_file_signed_through_a_server_is_the_file_signed_with_the_key() {
        let p = Project::new("remote-direct", "");
        let address = start_server(&p, "https://sign.example.com");
        let p = project("remote", address, None);
        // The server's keys are the first project's; this one's are the same.
        let token = token();
        let out = p.run(
            &["-v", "sign", "-p", "codesign", "--no-timestamp", "app.exe"],
            &[("TEST_SIGN_TOKEN", &token)],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(p.is_signed());
        let printed = format!("{}{}", String::from_utf8_lossy(&out.stdout), stderr(&out));
        assert!(!printed.contains(&token), "{printed}");
        let through_server = fs::read(p.app()).unwrap();

        let direct = p.0.join("build").join("out").join("direct.exe");
        fs::copy(Path::new(FIXTURES).join("tiny-x86_64.exe"), &direct).unwrap();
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
                "direct.exe",
            ],
            &[],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(through_server == fs::read(&direct).unwrap());
    }

    #[test]
    fn verbose_says_what_the_server_was_asked_for() {
        let p = Project::new("remote-usage-server", "");
        let address = start_server(&p, "https://sign.example.com");
        let p = project("remote-usage", address, None);
        fs::copy(p.app(), p.0.join("build").join("out").join("two.exe")).unwrap();
        let token = token();
        let out = p.run(
            &[
                "-v",
                "sign",
                "--no-timestamp",
                "--jobs",
                "1",
                "app.exe",
                "two.exe",
            ],
            &[("TEST_SIGN_TOKEN", &token)],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let err = stderr(&out);
        assert_eq!(
            err.matches("codesign: 2 signatures in 2 requests\n")
                .count(),
            1,
            "{err}"
        );
        // After the files, before the checkpoint.
        let usage = err.find("codesign: 2 signatures").unwrap();
        assert!(usage < err.find(CHECKPOINT_SAID).unwrap(), "{err}");

        fs::copy(Path::new(FIXTURES).join("tiny-x86_64.exe"), p.app()).unwrap();
        let out = p.run(
            &["sign", "--no-timestamp", "app.exe"],
            &[("TEST_SIGN_TOKEN", &token)],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let err = stderr(&out);
        assert!(!err.contains("codesign: "), "{err}");
        assert!(!err.contains(" in 1 request"), "{err}");
    }

    #[test]
    fn a_server_that_refuses_says_why() {
        let p = Project::new("remote-audience-server", "");
        let address = start_server(&p, "https://other.example.com");
        let p = project("remote-audience", address, None);
        let out = p.run(
            &["sign", "--no-timestamp", "app.exe"],
            &[("TEST_SIGN_TOKEN", &token())],
        );
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(
            err.contains(
                "the signing server: token refused: the token isn't made out to \
                 https://other.example.com alone"
            ),
            "{err}"
        );
        assert!(!err.contains(&token()), "{err}");
        assert!(!p.is_signed());
    }

    #[test]
    fn a_key_the_server_doesnt_grant_lists_those_it_does() {
        let p = Project::new("remote-keys-server", "");
        let address = start_server(&p, "https://sign.example.com");
        let p = project("remote-keys", address, Some("release"));
        let out = p.run(
            &["sign", "--no-timestamp", "app.exe"],
            &[("TEST_SIGN_TOKEN", &token())],
        );
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(err.contains("no key \"release\""), "{err}");
        assert!(
            err.contains("the server lets you use: codesign, other"),
            "{err}"
        );
        assert!(!p.is_signed());
    }

    #[test]
    fn without_a_token_endorse_says_where_one_goes() {
        let p = Project::new(
            "remote-no-token",
            "[profiles.codesign]\nprovider = \"remote\"\nserver = \"http://127.0.0.1:9\"\n",
        );
        let out = p.run(&["sign", "--no-timestamp", "app.exe"], &[]);
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(
            err.contains("the signing server needs a token")
                && err.contains("permissions: id-token: write")
                && err.contains("[servers.\"http://127.0.0.1:9\"]")
                && err.contains("user-config.toml"),
            "{err}"
        );
    }

    const CHECKPOINT_SAID: &str = " recorded these signatures in its audit log; keep this \
                                   checkpoint to check the log against later:\n";

    /// The checkpoint printed after `CHECKPOINT_SAID`: its lines up to and
    /// including the last of its signature lines.
    fn printed_checkpoint(err: &str) -> &str {
        let (_, rest) = err.split_once(CHECKPOINT_SAID).unwrap();
        let mut end = 0;
        let mut signed = false;
        for line in rest.split_inclusive('\n') {
            let signature = line.starts_with('\u{2014}');
            if signed && !signature {
                break;
            }
            signed |= signature;
            end += line.len();
        }
        &rest[..end]
    }

    /// A project like [`project`]'s, whose profile's `log_key` holds
    /// `setting`, as TOML.
    fn project_with_log_key(name: &str, address: SocketAddr, setting: &str) -> Project {
        let p = project(name, address, None);
        let toml = fs::read_to_string(p.0.join("endorse.toml")).unwrap();
        fs::write(p.0.join("endorse.toml"), format!("{toml}{setting}")).unwrap();
        p
    }

    /// A project like [`project`]'s, whose profile's `log_key` pins
    /// `log_keys`.
    fn pinned_project(name: &str, address: SocketAddr, log_keys: &[String]) -> Project {
        let quoted: Vec<String> = log_keys.iter().map(|k| format!("\"{k}\"")).collect();
        project_with_log_key(
            name,
            address,
            &format!("log_key = [{}]\n", quoted.join(", ")),
        )
    }

    #[test]
    fn the_logs_checkpoint_is_shown_once_after_signing() {
        use endorse_core::tlog::{Checkpoint, Verifier, open_note_by_all};

        let p = Project::new("remote-checkpoint-server", "");
        let (address, log_key) = start_server_with_key(&p, "https://sign.example.com");
        let p = project("remote-checkpoint", address, None);
        let second = p.0.join("build").join("out").join("second.exe");
        fs::copy(p.app(), &second).unwrap();
        let token = token();
        let out = p.run(
            &["sign", "--no-timestamp", "app.exe", "second.exe"],
            &[("TEST_SIGN_TOKEN", &token)],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let err = stderr(&out);
        assert_eq!(err.matches(CHECKPOINT_SAID).count(), 1, "{err}");
        assert!(
            err.starts_with(&format!("http://{address}{CHECKPOINT_SAID}")),
            "{err}"
        );
        assert!(!err.contains("log_key"), "{err}");
        let note = printed_checkpoint(&err);
        let keys: Vec<Verifier> = log_key
            .iter()
            .map(|k| Verifier::parse(k).unwrap())
            .collect();
        let keys: Vec<&Verifier> = keys.iter().collect();
        let checkpoint = Checkpoint::parse(open_note_by_all(note, &keys).unwrap()).unwrap();
        assert_eq!(checkpoint.origin, "sign.example.com");
        assert_eq!(checkpoint.size, 2);

        // Under -v, that its signatures weren't checked, and where the keys
        // are.
        fs::copy(Path::new(FIXTURES).join("tiny-x86_64.exe"), p.app()).unwrap();
        let out = p.run(
            &["-v", "sign", "--no-timestamp", "app.exe"],
            &[("TEST_SIGN_TOKEN", &token)],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let err = stderr(&out);
        assert!(
            err.contains(&format!(
                "the checkpoint's signatures weren't checked, since profile \"codesign\" has no \
                 `log_key`; `endorse log show` prints it, from GET http://{address}/v1/log\n"
            )),
            "{err}"
        );
        let note = printed_checkpoint(&err);
        let checkpoint = Checkpoint::parse(open_note_by_all(note, &keys).unwrap()).unwrap();
        assert_eq!(checkpoint.size, 3);
    }

    #[test]
    fn the_checkpoint_is_shown_once_with_several_files_in_flight() {
        let p = Project::new("remote-at-once-server", "");
        let (address, log_key) = start_server_with_key(&p, "https://sign.example.com");
        let p = project("remote-at-once", address, None);
        let files = ["a.exe", "b.exe", "c.exe", "d.exe"];
        for file in files {
            fs::copy(p.app(), p.0.join("build").join("out").join(file)).unwrap();
        }
        let mut args = vec!["sign", "--no-timestamp", "--jobs", "4"];
        args.extend(files);
        let out = p.run(&args, &[("TEST_SIGN_TOKEN", &token())]);
        assert!(out.status.success(), "{}", stderr(&out));
        let err = stderr(&out);
        assert_eq!(err.matches(CHECKPOINT_SAID).count(), 1, "{err}");
        assert_eq!(opened(printed_checkpoint(&err), &log_key).size, 4);
    }

    #[test]
    fn a_profile_with_the_logs_keys_checks_them() {
        use endorse_core::tlog::{Algorithm, Signer};

        let p = Project::new("remote-log-key-server", "");
        let (address, log_key) = start_server_with_key(&p, "https://sign.example.com");

        // Both keys, and the Ed25519 key alone, as a profile from before
        // the second key has it.
        for (name, pinned) in [
            ("remote-log-key", &log_key[..]),
            ("remote-log-key-ed25519", &log_key[..1]),
        ] {
            let p = pinned_project(name, address, pinned);
            let out = p.run(
                &["-v", "sign", "--no-timestamp", "app.exe"],
                &[("TEST_SIGN_TOKEN", &token())],
            );
            assert!(out.status.success(), "{}", stderr(&out));
            assert!(p.is_signed());
            let err = stderr(&out);
            assert_eq!(err.matches(CHECKPOINT_SAID).count(), 1, "{err}");
            assert!(!err.contains("weren't checked"), "{err}");
        }

        // Another log's ML-DSA-44 key beside this log's Ed25519 key: nothing
        // is signed or shown.
        let other = Signer::from_seed("sign.example.com", Algorithm::MlDsa44, &[3; 32])
            .unwrap()
            .verifier();
        let p = pinned_project(
            "remote-wrong-log-key",
            address,
            &[log_key[0].clone(), other.to_text()],
        );
        let out = p.run(
            &["sign", "--no-timestamp", "app.exe"],
            &[("TEST_SIGN_TOKEN", &token())],
        );
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(
            err.contains(&format!(
                "the signing server's answer doesn't prove the signature was recorded in its \
                 audit log: its checkpoint: the note isn't signed by the key {}",
                other.describe()
            )),
            "{err}"
        );
        assert!(!err.contains(CHECKPOINT_SAID), "{err}");
        assert!(!p.is_signed());
    }

    // ---- endorse log ----

    impl Project {
        /// As [`Project::run`], with `input` on standard input.
        fn run_with_stdin(&self, args: &[&str], env: &[(&str, &str)], input: &str) -> Output {
            use std::io::Write;
            use std::process::Stdio;

            let mut cmd = Command::new(env!("CARGO_BIN_EXE_endorse"));
            cmd.current_dir(self.0.join("build").join("out")).args(args);
            for var in [
                "ENDORSE_CONFIG",
                "ENDORSE_PROFILE",
                "CI",
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            ] {
                cmd.env_remove(var);
            }
            cmd.env("ENDORSE_USER_CONFIG", self.0.join("user-config.toml"));
            for (k, v) in env {
                cmd.env(k, v);
            }
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // A run refused before it reads may have closed its end already.
            let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
            child.wait_with_output().unwrap()
        }
    }

    fn stdout(o: &Output) -> String {
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    /// The checkpoint `note` holds, once every one of `log_keys` opens it.
    fn opened(note: &str, log_keys: &[String]) -> endorse_core::tlog::Checkpoint {
        use endorse_core::tlog::{Checkpoint, Verifier, open_note_by_all};
        let keys: Vec<Verifier> = log_keys
            .iter()
            .map(|k| Verifier::parse(k).unwrap())
            .collect();
        let keys: Vec<&Verifier> = keys.iter().collect();
        Checkpoint::parse(open_note_by_all(note, &keys).unwrap()).unwrap()
    }

    /// Signs a fresh copy of the test executable through the server.
    fn sign_fresh(p: &Project, token: &str) -> Output {
        fs::copy(Path::new(FIXTURES).join("tiny-x86_64.exe"), p.app()).unwrap();
        let out = p.run(
            &["sign", "--no-timestamp", "app.exe"],
            &[("TEST_SIGN_TOKEN", token)],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        out
    }

    /// A checkpoint of a log by the server's name, signed by another key,
    /// of `size` lines whose root is made up.
    fn foreign_checkpoint(size: u64) -> String {
        use endorse_core::tlog::{Algorithm, Checkpoint, Signer, sign_note};
        let signer = Signer::from_seed("sign.example.com", Algorithm::Ed25519, &[3; 32]).unwrap();
        let checkpoint = Checkpoint {
            origin: "sign.example.com".into(),
            size,
            root: [9; 32],
        };
        sign_note(&checkpoint.to_text(), &[&signer], 1_765_000_000).unwrap()
    }

    #[test]
    fn log_show_prints_the_setting_to_add_and_the_checkpoint() {
        let p = Project::new("log-show-server", "");
        let (address, log_key) = start_server_with_key(&p, "https://sign.example.com");
        let token = token();
        let env = [("TEST_SIGN_TOKEN", token.as_str())];

        let p = project("log-show", address, None);
        let out = p.run(&["-v", "log", "show"], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        let shown = stdout(&out);
        let (block, note) = shown.split_once("\n\n").unwrap();
        assert_eq!(opened(note, &log_key).size, 0);
        // The Ed25519 key on a line of its own; the ML-DSA-44 key, some
        // 1,800 characters, wrapped as a TOML string whose lines end with
        // a backslash.
        let lines: Vec<&str> = block.lines().collect();
        assert_eq!(lines[0], "log_key = [");
        assert_eq!(lines[1], format!("  \"{}\",", log_key[0]));
        assert_eq!(lines[2], "  \"\"\"\\");
        let (closing, wrapped) = lines[3..].split_last().unwrap();
        let (end, wrapped) = wrapped.split_last().unwrap();
        assert_eq!(*closing, "]");
        assert_eq!(*end, "    \"\"\",");
        assert!(wrapped.len() > 20, "{block}");
        for line in wrapped {
            assert!(line.starts_with("    ") && line.ends_with('\\'), "{line}");
            assert!(line.len() <= 4 + 72 + 1, "{line}");
        }
        let joined: String = wrapped.iter().map(|l| &l[4..l.len() - 1]).collect();
        assert_eq!(joined, log_key[1]);
        let err = stderr(&out);
        assert!(
            err.starts_with(&format!("http://{address}'s audit log\n")),
            "{err}"
        );
        assert!(
            err.contains(
                "the keys are as the server states them; add the `log_key` setting below to \
                 profile \"codesign\" and endorse holds the server to them"
            ),
            "{err}"
        );
        assert!(!printed(&out).contains(&token), "{}", printed(&out));

        // The block pasted under the profile is read back as the same keys,
        // or the server's wouldn't match them: nothing more to say, it signs,
        // and the checkpoint it printed checks out.
        let pasted = project_with_log_key("log-show-pinned", address, &format!("{block}\n"));
        let out = pasted.run(&["log", "show"], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stderr(&out), format!("http://{address}'s audit log\n"));
        assert!(stdout(&out).starts_with(&format!("{block}\n\n")));
        let out = pasted.run(&["-v", "sign", "--no-timestamp", "app.exe"], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(pasted.is_signed());
        let err = stderr(&out);
        assert!(!err.contains("weren't checked"), "{err}");
        let saved = pasted.0.join("log.checkpoint");
        fs::write(&saved, printed_checkpoint(&err)).unwrap();
        let out = pasted.run(&["log", "check", saved.to_str().unwrap()], &env);
        let err = stderr(&out);
        assert!(out.status.success(), "{err}");
        assert!(!err.contains("weren't checked"), "{err}");

        // A profile that pins the Ed25519 key alone still works, and is
        // told of the other key.
        let older = pinned_project("log-show-ed25519", address, &log_key[..1]);
        let out = older.run(&["log", "show"], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            stderr(&out),
            format!(
                "http://{address}'s audit log\nthe log also signs with an ML-DSA-44 key that \
                 profile \"codesign\" doesn't pin; the `log_key` setting below pins all of them\n"
            )
        );
        assert!(stdout(&out).starts_with(&format!("{block}\n\n")));
        sign_fresh(&older, &token);
    }

    #[test]
    fn a_saved_checkpoint_is_checked_and_kept_up_to_date() {
        let p = Project::new("log-check-server", "");
        let (address, log_key) = start_server_with_key(&p, "https://sign.example.com");
        let token = token();
        let env = [("TEST_SIGN_TOKEN", token.as_str())];
        let p = pinned_project("log-check", address, &log_key);

        let second = p.0.join("build").join("out").join("second.exe");
        fs::copy(p.app(), &second).unwrap();
        let out = p.run(&["sign", "--no-timestamp", "app.exe", "second.exe"], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        let saved = p.0.join("log.checkpoint");
        let note = printed_checkpoint(&stderr(&out)).to_string();
        fs::write(&saved, &note).unwrap();
        let file = saved.to_str().unwrap();

        let out = p.run(&["-v", "log", "check", file], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            format!(
                "http://{address}: the log still holds the 2 lines this checkpoint covers, and \
                 has none since\n"
            )
        );
        assert!(
            !stderr(&out).contains("weren't checked"),
            "{}",
            stderr(&out)
        );
        assert!(!printed(&out).contains(&token), "{}", printed(&out));

        sign_fresh(&p, &token);
        let out = p.run(&["-v", "log", "check", "--update", file], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            format!(
                "http://{address}: the log still holds the 2 lines this checkpoint covers, and \
                 has 3 now\n"
            )
        );
        assert!(!printed(&out).contains(&token), "{}", printed(&out));
        let kept = fs::read_to_string(&saved).unwrap();
        assert_eq!(opened(&kept, &log_key).size, 3);

        let out = p.run(&["log", "check", file], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            format!(
                "http://{address}: the log still holds the 3 lines this checkpoint covers, and \
                 has none since\n"
            )
        );

        // - reads the checkpoint from standard input, which --update can't
        // replace.
        let out = p.run_with_stdin(&["log", "check", "-"], &env, &note);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            format!(
                "http://{address}: the log still holds the 2 lines this checkpoint covers, and \
                 has 3 now\n"
            )
        );
        let out = p.run_with_stdin(&["log", "check", "--update", "-"], &env, &note);
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(stderr(&out).contains("--update"), "{}", stderr(&out));
    }

    #[test]
    fn update_starts_a_missing_file_and_check_alone_refuses_one() {
        let p = Project::new("log-start-server", "");
        let (address, log_key) = start_server_with_key(&p, "https://sign.example.com");
        let token = token();
        let env = [("TEST_SIGN_TOKEN", token.as_str())];
        let p = project("log-start", address, None);
        sign_fresh(&p, &token);
        let saved = p.0.join("log.checkpoint");
        let file = saved.to_str().unwrap();

        let out = p.run(&["log", "check", file], &env);
        assert!(!out.status.success());
        assert!(
            stderr(&out).contains(
                "doesn't exist; to start keeping the log's checkpoint there, add --update"
            ),
            "{}",
            stderr(&out)
        );
        assert!(!saved.exists());

        let out = p.run(&["-v", "log", "check", "--update", file], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            format!(
                "http://{address}: the log's checkpoint (1 line) was saved to {file}; later runs \
                 check against it\n"
            )
        );
        assert!(!printed(&out).contains(&token), "{}", printed(&out));
        assert_eq!(
            opened(&fs::read_to_string(&saved).unwrap(), &log_key).size,
            1
        );

        // Unpinned, the check says what it couldn't check.
        let out = p.run(&["log", "check", file], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            format!(
                "http://{address}: the log still holds the 1 line this checkpoint covers, and \
                 has none since\n"
            )
        );
        assert!(
            stderr(&out).contains(
                "the checkpoints' signatures weren't checked, since profile \"codesign\" has no \
                 `log_key`; `endorse log show` prints the setting to add"
            ),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn a_checkpoint_that_doesnt_hold_leaves_the_file_alone() {
        let p = Project::new("log-foreign-server", "");
        let (address, log_key) = start_server_with_key(&p, "https://sign.example.com");
        let token = token();
        let env = [("TEST_SIGN_TOKEN", token.as_str())];
        sign_fresh(&project("log-foreign-signer", address, None), &token);
        sign_fresh(&project("log-foreign-signer-2", address, None), &token);
        let saved = p.0.join("foreign.checkpoint");
        let file = saved.to_str().unwrap();

        // Pinned: another key's checkpoint isn't one of this log's.
        let pinned = pinned_project("log-foreign-pinned", address, &log_key);
        let foreign = foreign_checkpoint(1);
        fs::write(&saved, &foreign).unwrap();
        let out = pinned.run(&["-v", "log", "check", "--update", file], &env);
        assert!(!out.status.success());
        assert!(
            stderr(&out).contains("the saved checkpoint isn't one of this log's"),
            "{}",
            stderr(&out)
        );
        assert!(!printed(&out).contains(&token), "{}", printed(&out));
        assert_eq!(fs::read_to_string(&saved).unwrap(), foreign);

        // Unpinned, it is checked as if it were, and doesn't hold.
        let unpinned = project("log-foreign-unpinned", address, None);
        let out = unpinned.run(&["log", "check", "--update", file], &env);
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(
            err.contains(&format!(
                "error: http://{address}: the log's first line isn't the one this checkpoint was \
                 made over\n"
            )),
            "{err}"
        );
        assert!(err.contains("weren't checked"), "{err}");
        assert!(stdout(&out).is_empty(), "{}", stdout(&out));
        assert_eq!(fs::read_to_string(&saved).unwrap(), foreign);

        let more = foreign_checkpoint(50);
        fs::write(&saved, &more).unwrap();
        let out = unpinned.run(&["log", "check", "--update", file], &env);
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(
            err.contains(&format!(
                "error: http://{address}: the log has 2 lines, fewer than the 50 this checkpoint \
                 covers, so lines were removed or this checkpoint isn't this log's\n"
            )),
            "{err}"
        );
        assert_eq!(fs::read_to_string(&saved).unwrap(), more);

        // A file that isn't a checkpoint at all.
        fs::write(&saved, "not a checkpoint\n").unwrap();
        let out = unpinned.run(&["log", "check", file], &env);
        assert!(!out.status.success());
        assert!(
            stderr(&out).contains("isn't a saved checkpoint"),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn a_log_key_pinned_for_the_server_holds_whatever_the_profile_is_named() {
        let p = Project::new("log-key-server-pin-server", "");
        let (address, log_key) = start_server_with_key(&p, "https://sign.example.com");
        let token = token();
        let env = [("TEST_SIGN_TOKEN", token.as_str())];
        let url = format!("http://{address}");
        let quoted: Vec<String> = log_key.iter().map(|k| format!("\"{k}\"")).collect();
        let user = |keys: &str| {
            format!(
                "[servers.\"{url}\"]\ntoken = \"${{env.TEST_SIGN_TOKEN}}\"\nlog_key = [{keys}]\n"
            )
        };

        // A profile with no `log_key`, renamed from the one the user's file
        // knew: the server's pin holds all the same.
        let p = Project::new(
            "log-key-server-pin",
            &format!(
                "[profiles.renamed]\nprovider = \"remote\"\nserver = \"{url}\"\nkey = \"codesign\"\n"
            ),
        );
        p.user_file(&user(&quoted.join(", ")));
        let out = p.run(&["-v", "sign", "--no-timestamp", "app.exe"], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(p.is_signed());
        assert!(
            !stderr(&out).contains("weren't checked"),
            "{}",
            stderr(&out)
        );
        let out = p.run(&["log", "show"], &env);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stderr(&out), format!("{url}'s audit log\n"));

        // With the profile's own pin of the Ed25519 key beside it, and a
        // server pin of another log's ML-DSA-44 key: every pin must sign,
        // so nothing is signed.
        let other = endorse_core::tlog::Signer::from_seed(
            "sign.example.com",
            endorse_core::tlog::Algorithm::MlDsa44,
            &[3; 32],
        )
        .unwrap()
        .verifier();
        let p = Project::new(
            "log-key-server-pin-both",
            &format!(
                "[profiles.renamed]\nprovider = \"remote\"\nserver = \"{url}\"\nkey = \"codesign\"\n\
                 log_key = \"{}\"\n",
                log_key[0]
            ),
        );
        p.user_file(&user(&format!("\"{}\"", other.to_text())));
        let out = p.run(&["sign", "--no-timestamp", "app.exe"], &env);
        assert!(!out.status.success());
        assert!(
            stderr(&out).contains(&format!(
                "its checkpoint: the note isn't signed by the key {}",
                other.describe()
            )),
            "{}",
            stderr(&out)
        );
        assert!(!p.is_signed());
        let out = p.run(&["log", "show"], &env);
        assert!(!out.status.success());
        assert!(
            stderr(&out).contains("isn't among them"),
            "{}",
            stderr(&out)
        );
    }

    // ---- a server that sends what it shouldn't ----

    /// What a [`Hostile`] server puts in its checkpoints.
    #[derive(Clone, Copy)]
    enum Checkpoint {
        /// A line after the root.
        Extension,
        /// A log name that starts with `::`, which GitHub Actions would
        /// read as a command.
        Command,
        /// A log name that holds this character.
        Holding(char),
    }

    impl Checkpoint {
        fn origin(self) -> String {
            match self {
                Self::Command => "::error::zq-pwned".into(),
                Self::Holding(c) => format!("sign{c}zq"),
                Self::Extension => "sign.example.com".into(),
            }
        }
    }

    /// A signing server on a local port that signs with the test key, as
    /// endorse-server does, but whose checkpoints are as `checkpoint` says.
    /// It serves until the tests end.
    fn hostile(p: &Project, checkpoint: Checkpoint) -> SocketAddr {
        use std::net::TcpListener;

        let key = endorse_core::file_key::FileKey::from_pem(
            &fs::read_to_string(p.0.join("keys").join("leaf.key")).unwrap(),
            &fs::read_to_string(p.0.join("keys").join("chain.pem")).unwrap(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                serve_hostile(stream, &key, checkpoint);
            }
        });
        address
    }

    fn serve_hostile(
        mut stream: std::net::TcpStream,
        key: &endorse_core::file_key::FileKey,
        checkpoint: Checkpoint,
    ) {
        use endorse_core::tlog::{Algorithm, Signer, leaf_hash};
        use endorse_core::{DigestAlgorithm, KeySource, Scheme};
        use std::io::{BufRead, BufReader, Read, Write};
        use x509_cert::der::Encode;

        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
        let mut reader = BufReader::new(&stream);
        let mut first = String::new();
        if reader.read_line(&mut first).is_err() {
            return;
        }
        let mut length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let body = String::from_utf8_lossy(&body);

        let origin = checkpoint.origin();
        let signer = Signer::from_seed(&origin, Algorithm::Ed25519, &[9; 32]).unwrap();
        let note = |root: &[u8]| {
            let text = format!("{origin}\n1\n{}\n", base64(root));
            match checkpoint {
                Checkpoint::Extension => {
                    endorse_core::tlog::sign_note(&format!("{text}zq-extension\n"), &[&signer], 0)
                        .unwrap()
                }
                Checkpoint::Command => endorse_core::tlog::sign_note(&text, &[&signer], 0).unwrap(),
                // endorse won't sign such text; its signature is never
                // reached.
                Checkpoint::Holding(_) => {
                    format!("{text}\n\u{2014} {origin} {}\n", base64(&[0; 68]))
                }
            }
        };
        let path = first.split(' ').nth(1).unwrap_or_default();
        let reply = match path {
            "/v1/keys" => {
                let certificates: Vec<String> = key
                    .certificates()
                    .iter()
                    .map(|c| format!("\"{}\"", base64(&c.to_der().unwrap())))
                    .collect();
                format!(
                    r#"{{"keys":[{{"name":"codesign","format":"authenticode","algorithm":"rsa","public_key":"{}","certificates":[{}]}}]}}"#,
                    base64(key.public_key()),
                    certificates.join(",")
                )
            }
            "/v1/keys/codesign/signatures" => {
                let field = |name: &str| {
                    let start = body.find(&format!("\"{name}\":\"")).unwrap() + name.len() + 4;
                    let end = start + body[start..].find('"').unwrap();
                    unbase64(&body[start..end])
                };
                let (content, attributes) = (field("content"), field("attributes"));
                let scheme = Scheme::RsaPkcs1v15(DigestAlgorithm::Sha256);
                let signature = base64(&key.sign(scheme, &attributes).unwrap());
                let digest: String = endorse_core::request::Request::Authenticode {
                    content: &content,
                    attributes: &attributes,
                }
                .file_digest(scheme)
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
                let line = format!(
                    r#"{{"event":"signed","file_digest":"{digest}","key":"codesign","signature":"{signature}"}}"#
                );
                let root = leaf_hash(line.as_bytes());
                format!(
                    r#"{{"ticket":"t1","finished":true,"items":[{{"state":"done","signature":"{signature}","log":{{"index":0,"size":1,"line":{},"proof":[],"checkpoint":{}}}}}]}}"#,
                    json_string(&line),
                    json_string(&note(&root))
                )
            }
            "/v1/log" => format!(
                r#"{{"keys":[{}],"checkpoint":{}}}"#,
                json_string(&signer.verifier().to_text()),
                json_string(&note(&[0; 32]))
            ),
            _ => return,
        };
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{reply}",
            reply.len()
        );
        let _ = stream.flush();
    }

    /// `text` as a JSON string.
    fn json_string(text: &str) -> String {
        let mut out = String::from("\"");
        for c in text.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn base64(bytes: &[u8]) -> String {
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(BASE64[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn unbase64(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let (mut n, mut bits) = (0u32, 0);
        for c in text.bytes().filter(|c| *c != b'=') {
            n = n << 6 | BASE64.iter().position(|b| *b == c).unwrap() as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((n >> bits) as u8);
            }
        }
        out
    }

    /// The characters a checkpoint may not hold, one of each kind: C0, DEL,
    /// C1, and the bidirectional and invisible formatting characters.
    const REFUSED: [char; 7] = [
        '\u{1b}', '\u{7f}', '\u{9b}', '\u{200f}', '\u{202e}', '\u{2066}', '\u{feff}',
    ];

    /// Checks that `out` shows none of what a hostile checkpoint holds.
    fn shows_nothing_of_it(out: &Output) {
        let all = printed(out);
        assert!(!all.contains("zq"), "{all}");
        assert!(!all.chars().any(|c| REFUSED.contains(&c)), "{all:?}");
        assert!(!all.lines().any(|l| l.starts_with("::")), "{all}");
    }

    #[test]
    fn a_checkpoint_endorse_cant_show_isnt_printed_after_signing() {
        for (n, checkpoint) in [Checkpoint::Extension, Checkpoint::Command]
            .into_iter()
            .enumerate()
        {
            let p = Project::new(&format!("hostile-sign-{n}"), "");
            let p = project(
                &format!("hostile-sign-{n}-p"),
                hostile(&p, checkpoint),
                None,
            );
            let out = p.run(
                &["sign", "--no-timestamp", "app.exe"],
                &[("TEST_SIGN_TOKEN", "a-token")],
            );
            // The signatures are good and kept; only the checkpoint isn't
            // shown.
            assert!(out.status.success(), "{}", stderr(&out));
            assert!(p.is_signed());
            assert!(
                stderr(&out).contains(
                    "recorded these signatures in its audit log, but its checkpoint isn't one \
                     endorse can show, so it isn't printed"
                ),
                "{}",
                stderr(&out)
            );
            assert!(!stderr(&out).contains(CHECKPOINT_SAID), "{}", stderr(&out));
            shows_nothing_of_it(&out);
        }

        // A checkpoint with a character a note may not hold isn't one at
        // all, so it proves nothing, and nothing is signed.
        for (n, c) in REFUSED.into_iter().enumerate() {
            let p = Project::new(&format!("hostile-sign-c{n}"), "");
            let p = project(
                &format!("hostile-sign-c{n}-p"),
                hostile(&p, Checkpoint::Holding(c)),
                None,
            );
            let out = p.run(
                &["sign", "--no-timestamp", "app.exe"],
                &[("TEST_SIGN_TOKEN", "a-token")],
            );
            assert!(!out.status.success(), "{c:?}");
            assert!(
                stderr(&out).contains(
                    "doesn't prove the signature was recorded in its audit log: its checkpoint: \
                     not a note: it holds a control or formatting character other than a line \
                     break"
                ),
                "{c:?}: {}",
                stderr(&out)
            );
            assert!(!p.is_signed());
            shows_nothing_of_it(&out);
        }
    }

    #[test]
    fn a_checkpoint_endorse_cant_show_isnt_printed_or_saved_by_log_commands() {
        let mut cases: Vec<Checkpoint> = vec![Checkpoint::Extension, Checkpoint::Command];
        cases.extend(REFUSED.map(Checkpoint::Holding));
        for (n, checkpoint) in cases.into_iter().enumerate() {
            let p = Project::new(&format!("hostile-log-{n}"), "");
            let p = project(&format!("hostile-log-{n}-p"), hostile(&p, checkpoint), None);
            let env = [("TEST_SIGN_TOKEN", "a-token")];
            let out = p.run(&["log", "show"], &env);
            assert!(!out.status.success());
            assert!(stdout(&out).is_empty(), "{}", stdout(&out));
            if matches!(checkpoint, Checkpoint::Holding(_)) {
                assert!(
                    stderr(&out).contains("not a note: it holds a control or formatting character"),
                    "{}",
                    stderr(&out)
                );
            } else {
                assert!(
                    stderr(&out).contains(
                        "the server's checkpoint isn't one endorse can show, so it isn't printed \
                         or saved"
                    ),
                    "{}",
                    stderr(&out)
                );
            }
            shows_nothing_of_it(&out);

            let saved = p.0.join("log.checkpoint");
            let out = p.run(&["log", "check", "--update", saved.to_str().unwrap()], &env);
            assert!(!out.status.success());
            assert!(!saved.exists());
            shows_nothing_of_it(&out);
        }
    }

    #[test]
    fn log_commands_need_a_remote_profile() {
        let p = Project::new("log-not-remote", PFX_PROFILE);
        for args in [&["log", "show"][..], &["log", "check", "saved.checkpoint"]] {
            let out = p.run(args, &[]);
            assert!(!out.status.success());
            assert!(
                stderr(&out).contains(
                    "profile \"release\" signs with the file provider, not through a signing \
                     server, so it has no audit log to check"
                ),
                "{args:?}: {}",
                stderr(&out)
            );
        }
    }
}
