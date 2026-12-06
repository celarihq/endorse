use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

use super::*;

const SAMPLE: &str = r#"
default = "release"

[profiles.release]
provider = "file"
key = "keys/signer.pfx"
password = "${input.pfx_password}"
digest = "sha384"
description = "My App"

[profiles.release.inputs.pfx_password]
env = "SIGN_PFX_PASSWORD"
prompt = "Password for signer.pfx"
secret = true

[profiles.release.timestamp]
urls = ["http://time.certum.pl"]
fallback = true
retries = 2

[profiles.dev]
provider = "file"
key = "${env.DEV_KEY}"
cert = "chain.pem"
timestamp = false
"#;

fn config(text: &str) -> Result<Config, Error> {
    Config::parse(text, Path::new("/project/endorse.toml"))
}

/// A fake environment: variables from a map, prompts recorded.
struct Fake {
    vars: BTreeMap<&'static str, &'static str>,
    answers: RefCell<Vec<&'static str>>,
    asked: RefCell<Vec<(String, bool)>>,
}

impl Fake {
    fn new(vars: &[(&'static str, &'static str)]) -> Self {
        Self {
            vars: vars.iter().copied().collect(),
            answers: RefCell::new(Vec::new()),
            asked: RefCell::new(Vec::new()),
        }
    }

    fn answering(self, answers: &[&'static str]) -> Self {
        *self.answers.borrow_mut() = answers.to_vec();
        self
    }

    fn var(&self, name: &str) -> Option<String> {
        self.vars.get(name).map(|v| (*v).to_string())
    }
}

impl Prompter for Fake {
    fn ask(&self, question: &str, secret: bool) -> Result<String, String> {
        self.asked.borrow_mut().push((question.to_string(), secret));
        self.answers
            .borrow_mut()
            .pop()
            .map(str::to_string)
            .ok_or_else(|| "no answer".to_string())
    }
}

fn resolve_with(
    profile: &str,
    fake: &Fake,
    interactive: bool,
    overrides: &BTreeMap<String, String>,
) -> Result<Resolved, Error> {
    let cfg = config(SAMPLE).unwrap();
    let var = |n: &str| fake.var(n);
    let env = Environment {
        var: &var,
        interactive,
        prompter: Some(fake),
        overrides,
    };
    cfg.profile(Some(profile)).unwrap().resolve(&env)
}

fn file_parts(r: &Resolved) -> (&Path, Option<&Path>, Option<&str>) {
    let Provider::File {
        key,
        cert,
        password,
    } = &r.provider;
    (key, cert.as_deref(), password.as_ref().map(|p| p.as_str()))
}

#[test]
fn resolves_from_the_environment() {
    let fake = Fake::new(&[("SIGN_PFX_PASSWORD", "hunter2")]);
    let r = resolve_with("release", &fake, false, &BTreeMap::new()).unwrap();
    let (key, cert, password) = file_parts(&r);
    assert_eq!(key, Path::new("/project/keys/signer.pfx"));
    assert_eq!(cert, None);
    assert_eq!(password, Some("hunter2"));
    assert_eq!(r.digest, Some(DigestAlgorithm::Sha384));
    assert_eq!(r.description.as_deref(), Some("My App"));
    assert_eq!(
        r.timestamp,
        TimestampSettings {
            enabled: true,
            urls: vec!["http://time.certum.pl".into()],
            fallback: true,
            retries: Some(2),
            preflight: true,
            digest: None,
        }
    );
    assert!(fake.asked.borrow().is_empty());
}

#[test]
fn command_line_beats_environment() {
    let fake = Fake::new(&[("SIGN_PFX_PASSWORD", "from-env")]);
    let overrides = BTreeMap::from([("pfx_password".to_string(), "from-flag".to_string())]);
    let r = resolve_with("release", &fake, false, &overrides).unwrap();
    assert_eq!(file_parts(&r).2, Some("from-flag"));
}

#[test]
fn prompts_only_when_interactive() {
    let fake = Fake::new(&[]).answering(&["typed"]);
    let r = resolve_with("release", &fake, true, &BTreeMap::new()).unwrap();
    assert_eq!(file_parts(&r).2, Some("typed"));
    assert_eq!(
        *fake.asked.borrow(),
        [("Password for signer.pfx".to_string(), true)]
    );

    let fake = Fake::new(&[]).answering(&["typed"]);
    let err = resolve_with("release", &fake, false, &BTreeMap::new()).unwrap_err();
    assert!(err.to_string().contains("set SIGN_PFX_PASSWORD"), "{err}");
    assert!(
        err.to_string().contains("no prompt without a terminal"),
        "{err}"
    );
    assert!(
        fake.asked.borrow().is_empty(),
        "never prompts when not interactive"
    );
}

#[test]
fn env_placeholders_and_relative_paths() {
    let fake = Fake::new(&[("DEV_KEY", "/home/me/dev.key")]);
    let r = resolve_with("dev", &fake, false, &BTreeMap::new()).unwrap();
    let (key, cert, password) = file_parts(&r);
    assert_eq!(
        key,
        Path::new("/home/me/dev.key"),
        "absolute stays absolute"
    );
    assert_eq!(cert, Some(Path::new("/project/chain.pem")));
    assert_eq!(password, None);
    assert!(!r.timestamp.enabled);

    let err = resolve_with("dev", &Fake::new(&[]), true, &BTreeMap::new()).unwrap_err();
    assert!(err.to_string().contains("set DEV_KEY"), "{err}");
}

#[test]
fn reports_every_missing_value_at_once() {
    let text = r#"
[profiles.p]
provider = "file"
key = "${env.KEY_PATH}"
password = "${input.pw}"
[profiles.p.inputs.pw]
env = "PW"
"#;
    let cfg = config(text).unwrap();
    let fake = Fake::new(&[]);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let err = cfg
        .profile(None)
        .unwrap()
        .resolve(&env)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("set KEY_PATH") && err.contains("set PW"),
        "{err}"
    );
}

#[test]
fn an_input_used_twice_is_asked_once() {
    let text = r#"
[profiles.p]
provider = "file"
key = "${input.name}.pfx"
description = "Signed with ${input.name}"
[profiles.p.inputs.name]
prompt = "Which key?"
"#;
    let cfg = config(text).unwrap();
    let fake = Fake::new(&[]).answering(&["alpha"]);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        var: &var,
        interactive: true,
        prompter: Some(&fake),
        overrides: &overrides,
    };
    let r = cfg.profile(None).unwrap().resolve(&env).unwrap();
    assert_eq!(r.description.as_deref(), Some("Signed with alpha"));
    assert_eq!(fake.asked.borrow().len(), 1);
}

#[test]
fn timestamp_settings_need_no_key_inputs() {
    let cfg = config(SAMPLE).unwrap();
    let fake = Fake::new(&[]);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let t = cfg.profile(None).unwrap().timestamp(&env).unwrap();
    assert_eq!(t.urls, ["http://time.certum.pl"]);
}

#[test]
fn choosing_a_profile() {
    let cfg = config(SAMPLE).unwrap();
    assert_eq!(cfg.profile(None).unwrap().name(), "release", "the default");
    assert_eq!(cfg.profile(Some("dev")).unwrap().name(), "dev");
    let err = cfg.profile(Some("prod")).unwrap_err().to_string();
    assert!(
        err.contains("no profile \"prod\"") && err.contains("dev, release"),
        "{err}"
    );

    let two = SAMPLE.replace("default = \"release\"", "");
    let err = config(&two).unwrap().profile(None).unwrap_err().to_string();
    assert!(err.contains("choose one with --profile"), "{err}");

    let one = "[profiles.only]\nprovider = \"file\"\nkey = \"k.pem\"\n";
    assert_eq!(config(one).unwrap().profile(None).unwrap().name(), "only");
}

#[test]
fn mistakes_are_caught_when_loading() {
    let cases = [
        // A typo in a setting, with its line.
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\npasword = \"x\"\n",
            "line 4",
        ),
        // A typo inside the timestamp table keeps its own message.
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n[profiles.p.timestamp]\nurl = []\n",
            "unknown field `url`",
        ),
        (
            "[profiles.p]\nprovider = \"pkcs99\"\nkey = \"k\"\n",
            "unknown provider",
        ),
        ("[profiles.p]\nprovider = \"file\"\n", "needs `key`"),
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"${input.nope}\"\n",
            "no [profiles.p.inputs.nope]",
        ),
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"$HOME/k\"\n",
            "lone `$`",
        ),
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\ndigest = \"md5\"\n",
            "use sha256",
        ),
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n[profiles.p.inputs.x]\nsecret = true\n",
            "needs `env`, `prompt`",
        ),
        (
            "default = \"nope\"\n[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n",
            "isn't defined",
        ),
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\ntimestamp = \"off\"\n",
            "`false` or a table",
        ),
    ];
    for (text, expected) in cases {
        let err = config(text).unwrap_err().to_string();
        assert!(err.contains(expected), "expected {expected:?} in: {err}");
        assert!(err.contains("endorse.toml"), "names the file: {err}");
    }
}

#[test]
fn finds_the_file_in_a_parent_folder() {
    let root = std::env::temp_dir().join(format!("endorse-config-find-{}", std::process::id()));
    let deep = root.join("a").join("b");
    std::fs::create_dir_all(&deep).unwrap();
    assert!(Config::discover(None, None, &deep).unwrap().is_none());
    std::fs::write(
        root.join(FILE_NAME),
        "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n",
    )
    .unwrap();
    let found = Config::discover(None, None, &deep).unwrap().unwrap();
    assert_eq!(found.path(), root.join(FILE_NAME));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ci_detection() {
    let ci =
        |v: Option<&'static str>| move |n: &str| (n == "CI").then(|| v.map(String::from)).flatten();
    assert!(is_ci(&ci(Some("true"))));
    assert!(is_ci(&ci(Some("1"))));
    assert!(!is_ci(&ci(Some("false"))));
    assert!(!is_ci(&ci(None)));
}
