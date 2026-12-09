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
        note: &|_, _| {},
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
        ..
    } = &r.provider
    else {
        panic!("not a file profile: {:?}", r.provider);
    };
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
            // Its own, then (dev has timestamps off) the built-in one.
            servers: vec![
                "http://time.certum.pl".into(),
                "http://timestamp.digicert.com".into()
            ],
            retries: Some(2),
            preflight: true,
            digest: None,
            concurrent: None,
            retry_wait: None,
            max_wait: None,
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
        note: &|_, _| {},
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
key = "${input.name}"
[profiles.p.inputs.name]
prompt = "Which key?"
"#;
    // A description with a placeholder can only come from the user's file.
    let cfg = with_user(
        text,
        "[profiles.p]\ndescription = \"Signed with ${input.name}\"\n",
    )
    .unwrap();
    let fake = Fake::new(&[]).answering(&["alpha"]);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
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
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let t = cfg.profile(None).unwrap().timestamp(&env).unwrap();
    assert_eq!(
        t.servers,
        ["http://time.certum.pl", "http://timestamp.digicert.com"]
    );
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
            "`default` names \"nope\", which isn't a profile or a flow",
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
    assert!(Config::discover(None, None, &deep, None).unwrap().is_none());
    std::fs::write(
        root.join(FILE_NAME),
        "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n",
    )
    .unwrap();
    let found = Config::discover(None, None, &deep, None).unwrap().unwrap();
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

const PKCS11: &str = r#"
[profiles.yubikey]
provider = "pkcs11"
token = "YubiKey PIV #${env.YK_SERIAL}"
key = { label = "X.509 Certificate for Digital Signature", id = "02" }
cert = "chain.pem"
pin = "${input.pin}"

[profiles.yubikey.inputs.pin]
env = "YUBIKEY_PIN"
secret = true

[profiles.hsm]
provider = "pkcs11"
slot = 3
key = "release key"
"#;

/// What only a user's file may give [`PKCS11`]: the modules and their
/// environment.
const PKCS11_USER: &str = r#"
[profiles.yubikey]
module.windows = "C:/Yubico/libykcs11.dll"
module.linux = "/usr/lib/libykcs11.so"
module.macos = "/usr/local/lib/libykcs11.dylib"
env = { SOME_SETTING = "${env.YK_SERIAL}-x" }

[profiles.hsm]
module.windows = "C:/SoftHSM2/lib/softhsm2-x64.dll"
module.linux = "/usr/lib/softhsm/libsofthsm2.so"
module.macos = "/opt/homebrew/lib/softhsm/libsofthsm2.so"
"#;

#[test]
fn pkcs11_profiles_resolve() {
    let cfg = with_user(PKCS11, PKCS11_USER).unwrap();
    let fake = Fake::new(&[("YK_SERIAL", "123"), ("YUBIKEY_PIN", "654321")]);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };

    let r = cfg.profile(Some("yubikey")).unwrap().resolve(&env).unwrap();
    let Provider::Pkcs11 {
        module,
        token,
        key_label,
        key_id,
        cert,
        pin,
        env: vars,
    } = &r.provider
    else {
        panic!("{:?}", r.provider);
    };
    let expected_module = match std::env::consts::OS {
        "windows" => "C:/Yubico/libykcs11.dll",
        "linux" => "/usr/lib/libykcs11.so",
        _ => "/usr/local/lib/libykcs11.dylib",
    };
    assert_eq!(module, Path::new(expected_module));
    assert_eq!(token, &TokenChoice::Label("YubiKey PIV #123".into()));
    assert_eq!(
        key_label.as_deref(),
        Some("X.509 Certificate for Digital Signature")
    );
    assert_eq!(key_id.as_deref(), Some(&[2u8][..]));
    assert_eq!(cert.as_deref(), Some(Path::new("/project/chain.pem")));
    assert_eq!(pin.as_ref().map(|p| p.as_str()), Some("654321"));
    assert_eq!(vars.len(), 1);
    assert_eq!(
        (vars[0].0.as_str(), vars[0].1.as_str()),
        ("SOME_SETTING", "123-x")
    );

    let r = cfg.profile(Some("hsm")).unwrap().resolve(&env).unwrap();
    let Provider::Pkcs11 {
        module,
        token,
        key_label,
        key_id,
        pin,
        ..
    } = &r.provider
    else {
        panic!("{:?}", r.provider);
    };
    let expected_module = match std::env::consts::OS {
        "windows" => "C:/SoftHSM2/lib/softhsm2-x64.dll",
        "linux" => "/usr/lib/softhsm/libsofthsm2.so",
        _ => "/opt/homebrew/lib/softhsm/libsofthsm2.so",
    };
    assert_eq!(module, Path::new(expected_module), "a full path, unchanged");
    assert_eq!(token, &TokenChoice::Slot(3));
    assert_eq!(key_label.as_deref(), Some("release key"));
    assert_eq!(*key_id, None);
    assert!(pin.is_none());
}

#[test]
fn pkcs11_mistakes() {
    let base = "[profiles.p]
provider = \"pkcs11\"
";
    // Without a module, the error says where it goes.
    let err = config(&format!("{base}key = \"k\"\n"))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(&format!(
            "the pkcs11 provider needs `module`, the token's PKCS#11 library; set it in your own \
             file ({}), under [profiles.p]",
            user_file_hint()
        )),
        "{err}"
    );
    let err = with_user(
        &format!("{base}key = \"k\"\n"),
        "[profiles.p]\ndigest = \"sha256\"\n",
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("set it in your own file (/home/me/.config/endorse/config.toml)"),
        "{err}"
    );

    // The module comes from the user's file; the mistakes are the project's.
    let module = "[profiles.p]\nmodule = \"m\"\n";
    let cases = [
        (format!("{base}password = \"x\"\n"), "uses `pin`"),
        (format!("{base}token = \"a\"\nslot = 1\n"), "at most one of"),
        (format!("{base}key = {{ id = \"zz\" }}\n"), "isn't hex"),
        (format!("{base}key = {{ }}\n"), "`label`, `id` or both"),
    ];
    for (text, expected) in cases {
        let err = with_user(&text, module).unwrap_err().to_string();
        assert!(err.contains(expected), "expected {expected:?} in: {err}");
    }
    let cases = [
        (
            "[profiles.p]
provider = \"file\"
key = \"k\"
pin = \"1\"
"
            .to_string(),
            "`pin` is for the pkcs11 provider, not file",
        ),
        (
            "[profiles.p]
provider = \"file\"
key = { label = \"x\" }
"
            .to_string(),
            "the path of the key file",
        ),
    ];
    for (text, expected) in cases {
        let err = config(&text).unwrap_err().to_string();
        assert!(err.contains(expected), "expected {expected:?} in: {err}");
    }

    // A module only for another OS fails when resolved, naming this OS.
    let other = if std::env::consts::OS == "linux" {
        "windows"
    } else {
        "linux"
    };
    let cfg = with_user(
        &format!("{base}key = \"k\"\n"),
        &format!("[profiles.p]\nmodule.{other} = \"m\"\n"),
    )
    .unwrap();
    let fake = Fake::new(&[]);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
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
        err.contains(&format!("add module.{}", std::env::consts::OS)),
        "{err}"
    );
}

const CERTUM: &str = r#"
[profiles.certum]
provider = "certum"
email = "${env.CERTUM_EMAIL}"
seed = "${input.seed}"
client_id = "${env.CERTUM_CLIENT_ID}"
client_secret = "${env.CERTUM_CLIENT_SECRET}"
cert = "certs/certum-code-signing-2021.pem"

[profiles.certum.inputs.seed]
env = "CERTUM_TOTP_SEED"
prompt = "Certum TOTP seed"
secret = true

[profiles.typed]
provider = "certum"
email = "signer@example.com"
otp = "${input.otp}"
client_id = "${env.CERTUM_CLIENT_ID}"
client_secret = "${env.CERTUM_CLIENT_SECRET}"
card = "1001"
session = "cache"

[profiles.typed.inputs.otp]
prompt = "Certum one-time code"
secret = true
"#;

#[test]
fn certum_profiles_resolve() {
    let cfg = config(CERTUM).unwrap();
    let fake = Fake::new(&[
        ("CERTUM_EMAIL", "signer@example.com"),
        ("CERTUM_TOTP_SEED", "GEZA"),
        ("CERTUM_CLIENT_ID", "id"),
        ("CERTUM_CLIENT_SECRET", "secret"),
    ])
    .answering(&["123456"]);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: true,
        prompter: Some(&fake),
        overrides: &overrides,
    };

    let profile = cfg.profile(Some("certum")).unwrap();
    let r = profile.resolve(&env).unwrap();
    let Provider::Certum {
        endpoint,
        email,
        code,
        session,
        client_id,
        client_secret,
        card,
        cert,
        ..
    } = &r.provider
    else {
        panic!("{:?}", r.provider);
    };
    assert_eq!(*endpoint, None);
    assert_eq!(email, "signer@example.com");
    assert_eq!(*code, CodeSource::Seed);
    assert_eq!(*session, SessionMode::Login);
    assert_eq!(profile.login_code(&env).unwrap().as_str(), "GEZA");
    assert_eq!(client_id.as_str(), "id");
    assert_eq!(client_secret.as_str(), "secret");
    assert_eq!(*card, None);
    assert_eq!(
        cert.as_deref(),
        Some(Path::new("/project/certs/certum-code-signing-2021.pem"))
    );
    assert!(
        fake.asked.borrow().is_empty(),
        "the seed came from the environment"
    );

    // The code someone types: not asked for while resolving, only when a
    // login needs it, and then hidden.
    let typed = cfg.profile(Some("typed")).unwrap();
    let r = typed.resolve(&env).unwrap();
    let Provider::Certum {
        code,
        card,
        session,
        ..
    } = &r.provider
    else {
        panic!("{:?}", r.provider);
    };
    assert_eq!(*code, CodeSource::Otp);
    assert_eq!(*session, SessionMode::Cache);
    assert_eq!(card.as_deref(), Some("1001"));
    assert!(fake.asked.borrow().is_empty(), "not asked yet");
    assert_eq!(typed.login_code(&env).unwrap().as_str(), "123456");
    assert_eq!(
        *fake.asked.borrow(),
        vec![("Certum one-time code".to_string(), true)]
    );

    // In CI with nothing set, every missing value is named at once.
    let empty = Fake::new(&[]);
    let var = |n: &str| empty.var(n);
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let err = cfg
        .profile(Some("certum"))
        .unwrap()
        .resolve(&env)
        .unwrap_err()
        .to_string();
    for var in [
        "CERTUM_EMAIL",
        "CERTUM_TOTP_SEED",
        "CERTUM_CLIENT_ID",
        "CERTUM_CLIENT_SECRET",
    ] {
        assert!(err.contains(var), "{var} in: {err}");
    }

    // With a cached session, the code may never be needed, so it isn't
    // asked about until a login happens.
    let err = cfg
        .profile(Some("typed"))
        .unwrap()
        .resolve(&env)
        .unwrap_err()
        .to_string();
    assert!(err.contains("CERTUM_CLIENT_ID"), "{err}");
    assert!(!err.contains("otp"), "{err}");
}

#[test]
fn certum_mistakes() {
    let base = "[profiles.p]\nprovider = \"certum\"\n";
    let full = format!("{base}email = \"e\"\nclient_id = \"i\"\nclient_secret = \"s\"\n");
    let cases = [
        (
            format!("{base}otp = \"1\"\n"),
            "needs `email`, `client_id`, `client_secret`",
        ),
        (full.clone(), "one of `otp`"),
        (format!("{full}otp = \"1\"\nseed = \"S\"\n"), "one of `otp`"),
        (
            format!("{full}otp = \"1\"\npin = \"1\"\nkey = \"k\"\n"),
            "`key` is for the file and pkcs11 providers; `pin` is for the pkcs11 provider, not certum",
        ),
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nseed = \"S\"\n".to_string(),
            "`seed` is for the certum provider, not file",
        ),
        (format!("{full}otp = \"1\"\npasword = \"x\"\n"), "pasword"),
        (
            format!("{full}otp = \"1\"\nsession = \"forever\"\n"),
            "use \"login\", \"agent\" or (certum) \"cache\"",
        ),
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nsession = \"cache\"\n".to_string(),
            "`session = \"cache\"` is for the certum provider, not file",
        ),
        (
            format!("{full}otp = \"${{input.nope}}\"\n"),
            "there's no [profiles.p.inputs.nope]",
        ),
    ];
    for (text, expected) in cases {
        let err = config(&text).unwrap_err().to_string();
        assert!(err.contains(expected), "expected {expected:?} in: {err}");
    }
}

const AZURE: &str = r#"
[profiles.azure]
provider = "azure"
endpoint = "https://eus.codesigning.azure.net"
account = "contoso"
certificate_profile = "public-trust"
tenant_id = "${env.AZURE_TENANT_ID}"
client_id = "${env.AZURE_CLIENT_ID}"
client_secret = "${input.secret}"

[profiles.azure.inputs.secret]
env = "AZURE_CLIENT_SECRET"
secret = true
"#;

#[test]
fn azure_profiles_resolve() {
    let cfg = config(AZURE).unwrap();
    let fake = Fake::new(&[
        ("AZURE_TENANT_ID", "tenant"),
        ("AZURE_CLIENT_ID", "client"),
        ("AZURE_CLIENT_SECRET", "secret"),
    ]);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let r = cfg.profile(Some("azure")).unwrap().resolve(&env).unwrap();
    let Provider::Azure {
        endpoint,
        account,
        certificate_profile,
        login:
            AzureLogin::ClientSecret {
                tenant_id,
                client_id,
                client_secret,
            },
        ..
    } = &r.provider
    else {
        panic!("{:?}", r.provider);
    };
    assert_eq!(endpoint, "https://eus.codesigning.azure.net");
    assert_eq!(account, "contoso");
    assert_eq!(certificate_profile, "public-trust");
    assert_eq!(tenant_id, "tenant");
    assert_eq!(client_id, "client");
    assert_eq!(client_secret.as_str(), "secret");
    assert!(r.timestamp.enabled);

    // Through the Azure CLI, only where to sign is needed.
    let cli = config(
        "[profiles.az]\nprovider = \"azure\"\nauth = \"azure-cli\"\n\
         endpoint = \"https://eus.codesigning.azure.net\"\naccount = \"a\"\ncertificate_profile = \"p\"\n",
    )
    .unwrap();
    let r = cli.profile(None).unwrap().resolve(&env).unwrap();
    assert!(
        matches!(
            r.provider,
            Provider::Azure {
                login: AzureLogin::AzureCli { tenant_id: None },
                ..
            }
        ),
        "{:?}",
        r.provider
    );

    // In GitHub Actions, the app's IDs without a secret.
    let oidc = config(
        "[profiles.gh]\nprovider = \"azure\"\nauth = \"github-oidc\"\n\
         endpoint = \"https://eus.codesigning.azure.net\"\naccount = \"a\"\ncertificate_profile = \"p\"\n\
         tenant_id = \"t\"\nclient_id = \"c\"\n",
    )
    .unwrap();
    let r = oidc.profile(None).unwrap().resolve(&env).unwrap();
    let Provider::Azure {
        login: AzureLogin::GitHubOidc {
            tenant_id,
            client_id,
        },
        ..
    } = &r.provider
    else {
        panic!("{:?}", r.provider);
    };
    assert_eq!((tenant_id.as_str(), client_id.as_str()), ("t", "c"));

    // With nothing set, every missing value is named at once.
    let empty = Fake::new(&[]);
    let var = |n: &str| empty.var(n);
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let err = cfg
        .profile(Some("azure"))
        .unwrap()
        .resolve(&env)
        .unwrap_err()
        .to_string();
    for var in ["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"] {
        assert!(err.contains(var), "{var} in: {err}");
    }
}

#[test]
fn azure_mistakes() {
    let base = "[profiles.p]\nprovider = \"azure\"\n";
    let full = format!(
        "{base}endpoint = \"https://eus.codesigning.azure.net\"\naccount = \"a\"\n\
         certificate_profile = \"p\"\ntenant_id = \"t\"\nclient_id = \"i\"\nclient_secret = \"s\"\n"
    );
    let cases = [
        (
            format!("{base}account = \"a\"\n"),
            "needs `endpoint`, `certificate_profile`, `tenant_id`, `client_id`, `client_secret`",
        ),
        (format!("{full}timestamp = false\n"), "needs timestamps"),
        (
            format!("{full}cert = \"c.pem\"\ncard = \"1\"\n"),
            "`card` is for the certum provider; `cert` is for the file, pkcs11 and certum providers, not azure",
        ),
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\ntenant_id = \"t\"\n".to_string(),
            "`tenant_id` is for the azure provider, not file",
        ),
        (
            format!("{full}session = \"cache\"\n"),
            "`session = \"cache\"` is for the certum provider, not azure",
        ),
        (
            format!("{full}auth = \"azure-cli\"\n"),
            "`client_id` and `client_secret` aren't used with `auth = \"azure-cli\"`",
        ),
        (
            format!("{base}auth = \"azure-cli\"\naccount = \"a\"\n"),
            "needs `endpoint`, `certificate_profile`",
        ),
        (
            format!("{full}auth = \"managed\"\n"),
            "`auth` is \"managed\"",
        ),
        (
            format!("{full}auth = \"github-oidc\"\n"),
            "`client_secret` isn't used with `auth = \"github-oidc\"`",
        ),
        (
            format!(
                "{base}auth = \"github-oidc\"\nendpoint = \"https://eus.codesigning.azure.net\"\naccount = \"a\"\n\
                 certificate_profile = \"p\"\n"
            ),
            "needs `tenant_id`, `client_id`",
        ),
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nauth = \"azure-cli\"\n".to_string(),
            "`auth` is for the azure provider, not file",
        ),
    ];
    for (text, expected) in cases {
        let err = config(&text).unwrap_err().to_string();
        assert!(err.contains(expected), "expected {expected:?} in: {err}");
    }
    // The agent can hold an Azure login.
    assert!(config(&format!("{full}session = \"agent\"\n")).is_ok());
}

#[test]
fn agent_profiles_leave_the_key_to_the_agent() {
    let text = SAMPLE.replace(
        "description = \"My App\"",
        "description = \"My App\"\nsession = \"agent\"",
    );
    let cfg = config(&text).unwrap();
    let profile = cfg.profile(Some("release")).unwrap();
    assert!(profile.uses_agent());

    // Signing through the agent needs none of the key's inputs.
    let none = Fake::new(&[]);
    let var = |n: &str| none.var(n);
    let overrides = BTreeMap::new();
    let ci = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let r = profile.resolve(&ci).unwrap();
    assert!(matches!(r.provider, Provider::Agent));
    assert_eq!(r.description.as_deref(), Some("My App"));
    assert_eq!(
        r.timestamp.servers,
        ["http://time.certum.pl", "http://timestamp.digicert.com"]
    );

    // Starting the agent does, and they can all be collected for it.
    let err = profile.resolve_key(&ci).unwrap_err().to_string();
    assert!(err.contains("SIGN_PFX_PASSWORD"), "{err}");
    let some = Fake::new(&[("SIGN_PFX_PASSWORD", "hunter2")]);
    let var = |n: &str| some.var(n);
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let inputs = profile.input_values(&env).unwrap();
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs["pfx_password"].as_str(), "hunter2");
    assert!(matches!(
        profile.resolve_key(&env).unwrap().provider,
        Provider::File { .. }
    ));
}

fn user(text: &str) -> UserConfig {
    UserConfig::parse(text, Path::new("/home/me/.config/endorse/config.toml")).unwrap()
}

fn with_user(text: &str, user_text: &str) -> Result<Config, Error> {
    Config::parse_with_user(
        text,
        Path::new("/project/endorse.toml"),
        Some(&user(user_text)),
    )
}

/// A command that prints `value` and a line break.
fn echo(value: &str) -> String {
    if cfg!(windows) {
        format!(r#"["cmd", "/C", "echo {value}"]"#)
    } else {
        format!(r#"["sh", "-c", "echo {value}"]"#)
    }
}

fn exit_with(code: u8) -> String {
    if cfg!(windows) {
        format!(r#"["cmd", "/C", "exit {code}"]"#)
    } else {
        format!(r#"["sh", "-c", "exit {code}"]"#)
    }
}

fn resolve_plain(
    cfg: &Config,
    profile: &str,
    vars: &[(&'static str, &'static str)],
) -> Result<Resolved, Error> {
    let fake = Fake::new(vars);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    cfg.profile(Some(profile)).unwrap().resolve(&env)
}

#[test]
fn user_settings_override_single_settings_of_same_named_profiles() {
    let cfg = with_user(
        SAMPLE,
        r#"
        [profiles.release]
        digest = "sha512"
        [profiles.release.timestamp]
        retries = 5
        [profiles.elsewhere]
        provider = "pkcs11"
        "#,
    )
    .unwrap();
    let r = resolve_plain(&cfg, "release", &[("SIGN_PFX_PASSWORD", "pw")]).unwrap();
    assert_eq!(r.digest, Some(DigestAlgorithm::Sha512));
    // The rest of the profile, including the rest of its timestamp table, stays.
    assert_eq!(r.timestamp.retries, Some(5));
    assert_eq!(
        r.timestamp.servers,
        ["http://time.certum.pl", "http://timestamp.digicert.com"],
        "its own server, then (with fallback = true) the built-in one"
    );
    assert_eq!(file_parts(&r).2, Some("pw"));
    // A profile the project doesn't have is ignored.
    assert_eq!(cfg.profile_names(), ["dev", "release"]);
}

#[test]
fn a_command_gives_an_input_after_the_environment() {
    let cfg = with_user(
        SAMPLE,
        &format!(
            "[profiles.release.inputs.pfx_password]\ncommand = {}\n",
            echo("from-command")
        ),
    )
    .unwrap();
    let r = resolve_plain(&cfg, "release", &[]).unwrap();
    assert_eq!(file_parts(&r).2, Some("from-command"));
    // The environment still wins.
    let r = resolve_plain(&cfg, "release", &[("SIGN_PFX_PASSWORD", "from-env")]).unwrap();
    assert_eq!(file_parts(&r).2, Some("from-env"));
}

#[test]
fn a_failing_command_is_an_error() {
    let cfg = with_user(
        SAMPLE,
        &format!(
            "[profiles.release.inputs.pfx_password]\ncommand = {}\n",
            exit_with(3)
        ),
    )
    .unwrap();
    let err = resolve_plain(&cfg, "release", &[]).unwrap_err();
    assert!(err.to_string().contains("failed"), "{err}");
    assert!(err.to_string().contains("pfx_password"), "{err}");
}

#[test]
fn a_project_file_may_not_run_commands() {
    let text =
        format!("{SAMPLE}\n[profiles.dev.inputs.x]\ncommand = [\"op\", \"read\", \"op://a/b\"]\n");
    let err = config(&text).unwrap_err();
    assert!(
        err.to_string().contains(&format!(
            "profile \"dev\": input \"x\" has a `command`; commands are only allowed in your own \
             file ({}), so a repository can't make endorse run programs",
            user_file_hint()
        )),
        "{err}"
    );
    // With a user's file, its path is named.
    let err = with_user(&text, "").unwrap_err();
    assert!(
        err.to_string()
            .contains("your own file (/home/me/.config/endorse/config.toml)"),
        "{err}"
    );
}

#[test]
fn problems_from_the_user_file_say_so() {
    let err = with_user(SAMPLE, "[profiles.release]\npin = \"1234\"\n").unwrap_err();
    assert!(err.to_string().contains("with settings from"), "{err}");
    assert!(
        err.to_string().contains("`pin` is for the pkcs11 provider"),
        "{err}"
    );

    let err = UserConfig::parse("[profiles.release]\npasword = \"x\"\n", Path::new("u.toml"))
        .unwrap_err();
    assert!(err.to_string().contains("pasword"), "{err}");
    assert!(err.to_string().contains("line 2"), "{err}");
}

#[test]
fn where_the_user_file_is() {
    let fake = Fake::new(&[
        ("ENDORSE_USER_CONFIG", "/elsewhere/endorse.toml"),
        ("APPDATA", "C:/Users/me/AppData/Roaming"),
        ("HOME", "/home/me"),
    ]);
    assert_eq!(
        UserConfig::default_path(&|n| fake.var(n)),
        Some(PathBuf::from("/elsewhere/endorse.toml"))
    );
    let fake = Fake::new(&[
        ("APPDATA", "C:/Users/me/AppData/Roaming"),
        ("HOME", "/home/me"),
    ]);
    let expected = if cfg!(windows) {
        PathBuf::from("C:/Users/me/AppData/Roaming/endorse/config.toml")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/home/me/Library/Application Support/endorse/config.toml")
    } else {
        PathBuf::from("/home/me/.config/endorse/config.toml")
    };
    assert_eq!(UserConfig::default_path(&|n| fake.var(n)), Some(expected));
    assert_eq!(
        UserConfig::load(Path::new("/no/such/endorse-user.toml"))
            .unwrap()
            .map(|u| u.path().to_path_buf()),
        None
    );
}

const MINISIGN_PROFILE: &str = r#"
[profiles.release]
format = "minisign"
provider = "file"
key = "keys/minisign.key"
password = "${input.key_password}"
public_key = "keys/minisign.pub"

[profiles.release.inputs.key_password]
env = "MINISIGN_PASSWORD"
secret = true
"#;

/// A trusted comment with a placeholder, which only a user's file may give.
const MINISIGN_USER: &str = "[profiles.release]\ntrusted_comment = \"release ${env.VERSION}\"\n";

#[test]
fn minisign_profiles_resolve() {
    let cfg = with_user(MINISIGN_PROFILE, MINISIGN_USER).unwrap();
    let profile = cfg.profile(None).unwrap();
    assert_eq!(profile.format(), Format::Minisign);
    let fake = Fake::new(&[("MINISIGN_PASSWORD", "hunter2"), ("VERSION", "1.2")]);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let r = profile.resolve(&env).unwrap();
    assert_eq!(r.format, Format::Minisign);
    let (key, cert, password) = file_parts(&r);
    assert_eq!(key, Path::new("/project/keys/minisign.key"));
    assert_eq!((cert, password), (None, Some("hunter2")));
    assert_eq!(
        r.public_key.as_deref(),
        Some(Path::new("/project/keys/minisign.pub"))
    );
    assert_eq!(r.trusted_comment.as_deref(), Some("release 1.2"));

    // Through the agent, the client resolves the public key and comment
    // but none of the key's inputs.
    let text = MINISIGN_PROFILE.replace(
        "provider = \"file\"",
        "provider = \"file\"\nsession = \"agent\"",
    );
    let cfg = with_user(&text, MINISIGN_USER).unwrap();
    let only_version = Fake::new(&[("VERSION", "1.2")]);
    let var = |n: &str| only_version.var(n);
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let r = cfg.profile(None).unwrap().resolve(&env).unwrap();
    assert!(matches!(r.provider, Provider::Agent));
    assert_eq!(r.format, Format::Minisign);
    assert_eq!(
        r.public_key.as_deref(),
        Some(Path::new("/project/keys/minisign.pub"))
    );
    assert_eq!(r.trusted_comment.as_deref(), Some("release 1.2"));

    // Without `format`, a profile is Authenticode, as before.
    let r = resolve_with(
        "dev",
        &Fake::new(&[("DEV_KEY", "k.pem")]),
        false,
        &overrides,
    )
    .unwrap();
    assert_eq!(r.format, Format::Authenticode);
    assert_eq!((r.public_key, r.trusted_comment), (None, None));
    let cfg = config("[profiles.p]\nformat = \"authenticode\"\nprovider = \"file\"\nkey = \"k\"\n")
        .unwrap();
    assert_eq!(cfg.profile(None).unwrap().format(), Format::Authenticode);
}

#[test]
fn minisign_mistakes() {
    let base = "[profiles.p]\nformat = \"minisign\"\nprovider = \"file\"\nkey = \"k\"\n";
    assert!(
        config(base).is_ok(),
        "public_key and trusted_comment are optional"
    );
    let cases = [
        (
            "[profiles.p]\nformat = \"gpg\"\nprovider = \"file\"\nkey = \"k\"\n".to_string(),
            "`format` is \"gpg\"; use \"authenticode\" (the default) or \"minisign\"",
        ),
        (
            format!("{base}cert = \"c.pem\"\n"),
            "`cert` is for the authenticode format, not minisign",
        ),
        (
            format!("{base}digest = \"sha256\"\ndescription = \"d\"\n"),
            "`digest` is for the authenticode format; `description` is for the authenticode format, not minisign",
        ),
        (
            format!("{base}url = \"https://x\"\n"),
            "`url` is for the authenticode format, not minisign",
        ),
        (
            format!("{base}timestamp = false\n"),
            "`timestamp` is for the authenticode format, not minisign",
        ),
        (
            format!("{base}[profiles.p.timestamp]\nretries = 1\n"),
            "`timestamp` is for the authenticode format, not minisign",
        ),
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\npublic_key = \"k.pub\"\n".to_string(),
            "`public_key` is for the minisign format, not authenticode",
        ),
        (
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\ntrusted_comment = \"x\"\n".to_string(),
            "`trusted_comment` is for the minisign format, not authenticode",
        ),
        (format!("{base}trusted_coment = \"x\"\n"), "trusted_coment"),
    ];
    for (text, expected) in cases {
        let err = config(&text).unwrap_err().to_string();
        assert!(err.contains(expected), "expected {expected:?} in: {err}");
    }
    let err = with_user(base, "[profiles.p]\ntrusted_comment = \"${input.nope}\"\n")
        .unwrap_err()
        .to_string();
    assert!(err.contains("there's no [profiles.p.inputs.nope]"), "{err}");
    let err = with_user(
        "[profiles.p]\nformat = \"minisign\"\nprovider = \"pkcs11\"\n",
        "[profiles.p]\nmodule = \"m\"\n",
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains(
            "works only with the file provider for now (a minisign secret key file), not pkcs11"
        ),
        "{err}"
    );
}

#[test]
fn a_user_file_can_switch_a_profile_to_minisign_settings() {
    // The merge works as for any setting; the result is checked as a whole.
    let project = "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n";
    let cfg = with_user(
        project,
        "[profiles.p]\nformat = \"minisign\"\npublic_key = \"/keys/k.pub\"\n",
    )
    .unwrap();
    assert_eq!(cfg.profile(None).unwrap().format(), Format::Minisign);
    let err = with_user(project, "[profiles.p]\npublic_key = \"/keys/k.pub\"\n").unwrap_err();
    assert!(
        err.to_string()
            .contains("`public_key` is for the minisign format, not authenticode"),
        "{err}"
    );
}

#[test]
fn if_signed_modes_parse_and_resolve() {
    // The default is to replace, as signing always did.
    let cfg = config(SAMPLE).unwrap();
    assert_eq!(
        cfg.profile(Some("dev")).unwrap().if_signed(),
        IfSigned::Replace
    );
    let r = resolve_plain(&cfg, "dev", &[("DEV_KEY", "k.pem")]).unwrap();
    assert_eq!(r.if_signed, IfSigned::Replace);

    for (name, mode) in [
        ("replace", IfSigned::Replace),
        ("refuse", IfSigned::Refuse),
        ("skip", IfSigned::Skip),
    ] {
        assert_eq!(IfSigned::parse(name), Ok(mode));
        assert_eq!(mode.name(), name);
        // Both formats take it.
        for profile in [
            format!("[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nif_signed = \"{name}\"\n"),
            format!(
                "[profiles.p]\nformat = \"minisign\"\nprovider = \"file\"\nkey = \"k\"\n\
                 if_signed = \"{name}\"\n"
            ),
        ] {
            let cfg = config(&profile).unwrap();
            assert_eq!(cfg.profile(None).unwrap().if_signed(), mode, "{profile}");
            let r = resolve_plain(&cfg, "p", &[]).unwrap();
            assert_eq!(r.if_signed, mode, "{profile}");
        }
    }
}

#[test]
fn append_parses_for_an_authenticode_profile() {
    assert_eq!(IfSigned::parse("append"), Ok(IfSigned::Append));
    assert_eq!(IfSigned::Append.name(), "append");
    assert_eq!(IfSigned::Append.to_string(), "append");
    let cfg =
        config("[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nif_signed = \"append\"\n").unwrap();
    assert_eq!(cfg.profile(None).unwrap().if_signed(), IfSigned::Append);
    let r = resolve_plain(&cfg, "p", &[]).unwrap();
    assert_eq!(r.if_signed, IfSigned::Append);
}

#[test]
fn a_minisign_profile_cant_append() {
    let err = config(
        "[profiles.p]\nformat = \"minisign\"\nprovider = \"file\"\nkey = \"k\"\n\
         if_signed = \"append\"\n",
    )
    .unwrap_err()
    .to_string();
    let expected = "profile \"p\": `if_signed`: \"append\" adds an Authenticode signature beside \
                    the ones in a PE file; a Minisign signature is a file of its own, so there is \
                    nothing to add to. Use \"replace\", \"refuse\" or \"skip\"";
    assert!(err.contains(expected), "expected {expected:?} in: {err}");
}

#[test]
fn if_signed_mistakes() {
    let base = "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n";
    let expected = "profile \"p\": `if_signed`: unknown mode \"overwrite\"; use \"replace\" (the \
                    default), \"refuse\", \"skip\" or \"append\"";
    let err = config(&format!("{base}if_signed = \"overwrite\"\n"))
        .unwrap_err()
        .to_string();
    assert!(err.contains(expected), "expected {expected:?} in: {err}");
    // The same for a Minisign profile.
    let err = config(&format!(
        "{base}format = \"minisign\"\nif_signed = \"overwrite\"\n"
    ))
    .unwrap_err()
    .to_string();
    assert!(err.contains(expected), "expected {expected:?} in: {err}");
    assert!(IfSigned::parse("Skip").is_err(), "names are lower case");
    assert!(IfSigned::parse("Append").is_err(), "names are lower case");
}

#[test]
fn a_user_file_can_set_if_signed() {
    let project = "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nif_signed = \"refuse\"\n";
    let cfg = with_user(project, "[profiles.p]\nif_signed = \"skip\"\n").unwrap();
    assert_eq!(cfg.profile(None).unwrap().if_signed(), IfSigned::Skip);
    let cfg = with_user(project, "[profiles.p]\nif_signed = \"append\"\n").unwrap();
    assert_eq!(cfg.profile(None).unwrap().if_signed(), IfSigned::Append);
    let err = with_user(project, "[profiles.p]\nif_signed = \"sideways\"\n").unwrap_err();
    assert!(
        err.to_string().contains("with settings from")
            && err.to_string().contains("unknown mode \"sideways\""),
        "{err}"
    );
}

#[test]
fn formats_say_what_their_signatures_do_to_the_file() {
    assert!(Format::Authenticode.changes_file());
    assert!(!Format::Authenticode.covers_whole_file());
    assert!(!Format::Minisign.changes_file());
    assert!(Format::Minisign.covers_whole_file());
}

#[test]
fn flows_that_work() {
    use Format::{Authenticode, Minisign};
    check_flow(&[("release", Authenticode)]).unwrap();
    check_flow(&[("updates", Minisign)]).unwrap();
    check_flow(&[("release", Authenticode), ("updates", Minisign)]).unwrap();
    // Each Authenticode profile adds its signature beside the ones before.
    check_flow(&[("a", Authenticode), ("b", Authenticode)]).unwrap();
    check_flow(&[
        ("a", Authenticode),
        ("b", Authenticode),
        ("c", Authenticode),
    ])
    .unwrap();
    check_flow(&[
        ("a", Authenticode),
        ("b", Authenticode),
        ("updates", Minisign),
    ])
    .unwrap();
}

#[test]
fn a_file_changed_after_a_whole_file_signature_is_refused() {
    use Format::{Authenticode, Minisign};
    let err = check_flow(&[("updates", Minisign), ("release", Authenticode)]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "profile \"release\" (authenticode) changes the file after profile \"updates\" \
         (minisign) has signed it; put \"release\" before \"updates\""
    );
    // Every Authenticode step after the Minisign one is refused, also with
    // an Authenticode step before it.
    let err = check_flow(&[("a", Authenticode), ("m", Minisign), ("b", Authenticode)]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "profile \"b\" (authenticode) changes the file after profile \"m\" (minisign) has \
         signed it; put \"b\" before \"m\""
    );
}

#[test]
fn two_minisign_steps_are_refused() {
    use Format::Minisign;
    let err = check_flow(&[("a", Minisign), ("b", Minisign)]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "profiles \"a\" and \"b\" both sign with minisign: both would write the same \
         FILE.minisig; sign with one of them"
    );
}

#[test]
fn the_same_profile_twice_is_refused() {
    use Format::{Authenticode, Minisign};
    let err = check_flow(&[("release", Authenticode), ("release", Authenticode)]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "profile \"release\" is named twice; a run signs with each profile once"
    );
    let err = check_flow(&[
        ("release", Authenticode),
        ("other", Authenticode),
        ("release", Authenticode),
    ])
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "profile \"release\" is named twice; a run signs with each profile once"
    );
    let err = check_flow(&[("updates", Minisign), ("updates", Minisign)]).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("profile \"updates\" is named twice: both would write the same"),
        "{err}"
    );
}

// ---- Flows ----

/// An Authenticode profile, a Minisign one and a second Authenticode one,
/// with `flows` and `default` put in front.
fn with_flows(top: &str) -> Result<Config, Error> {
    config(&format!(
        "{top}\n\
         [profiles.codesign]\nprovider = \"file\"\nkey = \"k.pem\"\n\n\
         [profiles.updates]\nformat = \"minisign\"\nprovider = \"file\"\nkey = \"m.key\"\n\
         public_key = \"m.pub\"\n\n\
         [profiles.other]\nprovider = \"file\"\nkey = \"o.pem\"\n"
    ))
}

fn names<'a>(steps: &[Profile<'a>]) -> Vec<&'a str> {
    steps.iter().map(Profile::name).collect()
}

fn load_error(top: &str) -> String {
    let err = with_flows(top).unwrap_err().to_string();
    assert!(err.contains("endorse.toml"), "names the file: {err}");
    err
}

#[test]
fn a_flow_gives_its_profiles_in_order() {
    let cfg = with_flows("[flows]\nrelease = [\"codesign\", \"updates\"]\n").unwrap();
    assert_eq!(cfg.flow_names(), ["release"]);
    assert_eq!(
        names(&cfg.steps(&["release"]).unwrap()),
        ["codesign", "updates"]
    );
    assert_eq!(names(&cfg.steps(&["other"]).unwrap()), ["other"]);
}

#[test]
fn a_flow_may_list_several_authenticode_profiles() {
    let cfg = with_flows("[flows]\nrelease = [\"codesign\", \"other\", \"updates\"]\n").unwrap();
    assert_eq!(
        names(&cfg.steps(&["release"]).unwrap()),
        ["codesign", "other", "updates"]
    );
}

#[test]
fn default_may_name_a_flow() {
    let cfg = with_flows("default = \"release\"\n[flows]\nrelease = [\"codesign\", \"updates\"]\n")
        .unwrap();
    assert_eq!(names(&cfg.steps(&[]).unwrap()), ["codesign", "updates"]);
}

#[test]
fn steps_mix_flows_and_profiles() {
    let cfg = with_flows("[flows]\nmac = [\"updates\"]\n").unwrap();
    assert_eq!(
        names(&cfg.steps(&["other", "mac"]).unwrap()),
        ["other", "updates"]
    );
}

#[test]
fn one_profile_from_a_flow() {
    let cfg = with_flows(
        "default = \"release\"\n[flows]\nrelease = [\"codesign\", \"updates\"]\n\
         mac = [\"updates\"]\n",
    )
    .unwrap();
    assert_eq!(cfg.profile(Some("mac")).unwrap().name(), "updates");
    let expected = "flow \"release\" signs with several profiles (codesign, updates); this \
                    command works with one profile, so name one of them with --profile";
    let err = cfg.profile(Some("release")).unwrap_err().to_string();
    assert!(err.ends_with(expected), "{err}");
    let err = cfg.profile(None).unwrap_err().to_string();
    assert!(err.ends_with(expected), "the default: {err}");
}

#[test]
fn names_that_are_not_profiles_or_flows() {
    let cfg = with_flows("").unwrap();
    let err = cfg.steps(&["nope"]).unwrap_err().to_string();
    assert!(
        err.ends_with("no profile \"nope\"; defined: codesign, other, updates"),
        "{err}"
    );
    let err = cfg.steps(&[]).unwrap_err().to_string();
    assert!(
        err.ends_with(
            "several profiles (codesign, other, updates); choose one with --profile or set \
             `default`"
        ),
        "{err}"
    );

    let cfg = with_flows("[flows]\nrelease = [\"codesign\", \"updates\"]\n").unwrap();
    let err = cfg.steps(&["nope"]).unwrap_err().to_string();
    assert!(
        err.ends_with(
            "no profile or flow \"nope\"; profiles: codesign, other, updates; flows: release"
        ),
        "{err}"
    );
    let err = cfg.profile(None).unwrap_err().to_string();
    assert!(
        err.ends_with(
            "several profiles (codesign, other, updates) and flows (release); choose one with \
             --profile or set `default`"
        ),
        "{err}"
    );
}

#[test]
fn flow_mistakes_are_caught_when_loading() {
    let err = load_error("[flows]\nother = [\"codesign\"]\n");
    assert!(
        err.ends_with("\"other\" is the name of both a profile and a flow; rename one of them"),
        "{err}"
    );
    let err = load_error("[flows]\nrelease = []\n");
    assert!(
        err.ends_with(
            "flow \"release\" has no profiles; list the ones it signs with, as in release = \
             [\"codesign\", \"updates\"]"
        ),
        "{err}"
    );
    let err = load_error("[flows]\nrelease = [\"codesign\", \"mac\"]\nmac = [\"updates\"]\n");
    assert!(
        err.ends_with("flow \"release\" lists \"mac\", which is a flow; a flow lists profiles"),
        "{err}"
    );
    let err = load_error("[flows]\nrelease = [\"codesign\", \"nope\"]\n");
    assert!(
        err.ends_with(
            "flow \"release\" lists \"nope\", which isn't a profile; defined: codesign, other, \
             updates"
        ),
        "{err}"
    );
    let err = load_error("[flows]\nrelease = [\"updates\", \"codesign\"]\n");
    assert!(
        err.ends_with(
            "flow \"release\": profile \"codesign\" (authenticode) changes the file after \
             profile \"updates\" (minisign) has signed it; put \"codesign\" before \"updates\""
        ),
        "{err}"
    );
    let err = load_error("[flows]\nrelease = [\"codesign\", \"codesign\"]\n");
    assert!(
        err.ends_with(
            "flow \"release\": profile \"codesign\" is named twice; a run signs with each \
             profile once"
        ),
        "{err}"
    );
    let err = load_error("default = \"nope\"\n[flows]\nrelease = [\"codesign\"]\n");
    assert!(
        err.ends_with("`default` names \"nope\", which isn't a profile or a flow"),
        "{err}"
    );
}

#[test]
fn flows_are_not_allowed_in_the_user_file() {
    let err = UserConfig::parse(
        "[flows]\nrelease = [\"codesign\", \"updates\"]\n",
        Path::new("u.toml"),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("unknown field `flows`"), "{err}");
}

// ---- What a project's file may not set ----

const USER_PATH: &str = "/home/me/.config/endorse/config.toml";

/// The error for `project`, read with an empty user's file and alone: it
/// must contain `expected` and name the user's file each time ([`USER_PATH`]
/// in `expected` stands for it; alone, that's where it usually is).
fn refused(project: &str, expected: &str) -> String {
    let alone = expected.replace(USER_PATH, user_file_hint());
    let err = config(project).unwrap_err().to_string();
    assert!(err.contains(&alone), "expected {alone:?} in: {err}");
    assert!(
        err.contains(&format!("your own file ({})", user_file_hint())),
        "{err}"
    );
    assert!(
        err.starts_with("/project/endorse.toml: profile \""),
        "{err}"
    );
    assert!(!err.contains('\n'), "one line: {err}");
    let err = with_user(project, "").unwrap_err().to_string();
    assert!(err.contains(expected), "expected {expected:?} in: {err}");
    assert!(
        err.contains(&format!("your own file ({USER_PATH})")),
        "{err}"
    );
    err
}

const PKCS11_PROJECT: &str = "[profiles.p]\nprovider = \"pkcs11\"\nkey = \"k\"\n";

#[test]
fn a_project_file_may_not_load_code() {
    let reason = "under [profiles.p]: endorse loads the PKCS#11 module into itself, so a \
                  repository mustn't be able to choose it or its environment";
    refused(
        &format!("{PKCS11_PROJECT}module = \"/usr/lib/softhsm/libsofthsm2.so\"\n"),
        &format!(
            "profile \"p\": `module` is only allowed in your own file ({USER_PATH}), {reason}"
        ),
    );
    refused(
        &format!("{PKCS11_PROJECT}module.linux = \"/usr/lib/x.so\"\n"),
        "`module` is only allowed in your own file",
    );
    refused(
        &format!("{PKCS11_PROJECT}env = {{ SOFTHSM2_CONF = \"/etc/softhsm2.conf\" }}\n"),
        &format!("profile \"p\": `env` is only allowed in your own file ({USER_PATH}), {reason}"),
    );
    refused(
        &format!("{PKCS11_PROJECT}module = \"/usr/lib/x.so\"\nenv = {{ SOFTHSM2_CONF = \"c\" }}\n"),
        &format!(
            "profile \"p\": `module` and `env` are only allowed in your own file ({USER_PATH}), \
             {reason}"
        ),
    );
    // Whatever the provider says.
    refused(
        "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nmodule = \"/x.so\"\n",
        "`module` is only allowed in your own file",
    );
    // An input's `env` names a variable, and stays allowed.
    assert!(config(SAMPLE).is_ok());
}

#[test]
fn a_project_file_that_breaks_a_rule_is_refused_even_when_the_user_file_overrides_it() {
    let module = "[profiles.p]\nmodule = \"/usr/lib/softhsm/libsofthsm2.so\"\n";
    let err = with_user(&format!("{PKCS11_PROJECT}module = \"/x.so\"\n"), module).unwrap_err();
    assert!(
        err.to_string().contains("`module` is only allowed"),
        "{err}"
    );

    let err = with_user(
        &format!("{CERTUM_PROJECT}endpoint = \"http://127.0.0.1:9\"\n"),
        "[profiles.c]\nendpoint = \"http://127.0.0.1:9\"\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("Certum login"), "{err}");

    let err = with_user(
        &format!("{AZURE_PROJECT}endpoint = \"https://evil.test\"\n"),
        "[profiles.az]\nendpoint = \"https://eus.codesigning.azure.net\"\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("\"https://evil.test\""), "{err}");

    let err = with_user(
        "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\ndescription = \"${env.X}\"\n",
        "[profiles.p]\ndescription = \"My App\"\n",
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("`description` uses ${env.X}"),
        "{err}"
    );
}

/// A profile of a project's file that sets path `setting` to `value`, as a
/// TOML literal string, so backslashes stay as written.
fn with_path(setting: &str, value: &str) -> String {
    match setting {
        "key" => format!("[profiles.p]\nprovider = \"file\"\nkey = '{value}'\n"),
        "cert" => format!("[profiles.p]\nprovider = \"file\"\nkey = \"k\"\ncert = '{value}'\n"),
        _ => format!(
            "[profiles.p]\nformat = \"minisign\"\nprovider = \"file\"\nkey = \"k\"\n\
             public_key = '{value}'\n"
        ),
    }
}

/// The path `setting` gives in profile `p`, which must resolve.
fn resolved_path(cfg: &Config, setting: &str, vars: &[(&'static str, &'static str)]) -> PathBuf {
    let r = resolve_plain(cfg, "p", vars).unwrap();
    match setting {
        "key" => file_parts(&r).0.to_path_buf(),
        "cert" => file_parts(&r).1.unwrap().to_path_buf(),
        _ => r.public_key.unwrap(),
    }
}

/// Paths a project's file may not name, each with what it gives when your
/// own file names it, `X`, `A` and `B` set to `x`, `a` and `b`.
const REFUSED_PATHS: &[(&str, &str, &str)] = &[
    (r"\\host\share\x", r"\\host\share\x", "starts with a root"),
    ("//host/share/x", "//host/share/x", "starts with a root"),
    (r"\\?\C:\x", r"\\?\C:\x", "starts with a root"),
    (r"C:\x", r"C:\x", "starts with a root"),
    ("C:/x", "C:/x", "starts with a root"),
    ("C:x", "C:x", "starts with a root"),
    (r"\x", r"\x", "starts with a root"),
    ("/x", "/x", "starts with a root"),
    (
        "keys/${env.X}",
        "keys/x",
        "has a placeholder and something else",
    ),
    (
        "${env.A}${env.B}",
        "ab",
        "has a placeholder and something else",
    ),
    (
        "${env.X}.pem",
        "x.pem",
        "has a placeholder and something else",
    ),
];

#[test]
fn a_project_file_may_not_name_a_file_on_another_machine() {
    for setting in ["key", "cert", "public_key"] {
        for (written, _, what) in REFUSED_PATHS {
            let err = refused(
                &with_path(setting, written),
                &format!("profile \"p\": `{setting}` {what}"),
            );
            assert!(
                err.contains(
                    "; in a project's file a path must be relative and plain text, such as \
                     keys/signer.pfx, or one placeholder and nothing else, such as \
                     ${env.SIGNING_KEY}, because endorse opens the file and a repository could \
                     use the path to reach another machine or copy a value out. Set any other \
                     path in your own file ("
                ),
                "{setting} = {written}: {err}"
            );
        }
    }
}

#[test]
fn a_project_file_may_name_a_relative_path_or_one_placeholder() {
    let absolute = if cfg!(windows) {
        r"C:\keys\dev.pfx"
    } else {
        "/keys/dev.pfx"
    };
    for setting in ["key", "cert", "public_key"] {
        for written in ["keys/signer.pfx", "../keys/signer.pfx"] {
            let cfg = config(&with_path(setting, written)).unwrap();
            assert_eq!(
                resolved_path(&cfg, setting, &[]),
                Path::new("/project").join(written)
            );
        }
        // A placeholder's value is the person's, and is used as given.
        let cfg = config(&with_path(setting, "${env.DEV_KEY}")).unwrap();
        assert_eq!(
            resolved_path(&cfg, setting, &[("DEV_KEY", absolute)]),
            Path::new(absolute)
        );
        let cfg = config(&format!(
            "{}[profiles.p.inputs.path]\nenv = \"KEY_PATH\"\n",
            with_path(setting, "${input.path}")
        ))
        .unwrap();
        assert_eq!(
            resolved_path(&cfg, setting, &[("KEY_PATH", absolute)]),
            Path::new(absolute)
        );
    }
}

#[test]
fn your_own_file_may_name_any_path() {
    let vars = [("X", "x"), ("A", "a"), ("B", "b")];
    for setting in ["key", "cert", "public_key"] {
        let project = with_path(setting, "keys/signer.pfx");
        for (written, given, _) in REFUSED_PATHS {
            let cfg = with_user(
                &project,
                &format!("[profiles.p]\n{setting} = '{written}'\n"),
            )
            .unwrap();
            assert_eq!(
                resolved_path(&cfg, setting, &vars),
                Path::new("/project").join(given),
                "{setting} = {written}"
            );
        }
    }
}

#[test]
fn a_key_that_picks_a_token_key_names_no_file() {
    // A label is checked as a label, not a path.
    let cfg = with_user(
        r#"
[profiles.p]
provider = "pkcs11"
key = { label = '\\host\share\x', id = "02" }
"#,
        "[profiles.p]\nmodule = \"/usr/lib/softhsm/libsofthsm2.so\"\n",
    );
    assert!(cfg.is_ok(), "{:?}", cfg.err());

    // So is a label written as text, with a placeholder in it or not.
    for label in [r"\\host\share\x", "${env.STAGE} signing key"] {
        let cfg = with_user(
            &format!("[profiles.p]\nprovider = \"pkcs11\"\nkey = '{label}'\n"),
            "[profiles.p]\nmodule = \"/usr/lib/softhsm/libsofthsm2.so\"\n",
        );
        assert!(cfg.is_ok(), "{label}: {:?}", cfg.err());
    }
}

#[test]
fn a_key_with_no_provider_in_the_project_is_taken_as_a_file() {
    // The provider may come from your own file, so the project's `key` is
    // held to the rule for a file until the project says otherwise.
    let err = Config::parse(
        "[profiles.p]\nkey = '\\\\host\\share\\x'\n",
        Path::new("/project/endorse.toml"),
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("`key` starts with a root, a drive or another machine"),
        "{err}"
    );
}

#[test]
fn a_trusted_file_may_name_any_path() {
    // A server's configuration is its author's own, as your own file is.
    for (written, _, _) in REFUSED_PATHS {
        let cfg = trusted(&with_path("key", written));
        assert!(cfg.is_ok(), "{written}: {:?}", cfg.err());
    }
}

#[test]
fn the_module_must_be_a_full_path() {
    // From the user's file, a relative path is refused when resolved: it
    // would be taken inside the repository.
    let cfg = with_user(
        PKCS11_PROJECT,
        "[profiles.p]\nmodule = \"lib/softhsm2.so\"\n",
    )
    .unwrap();
    let err = resolve_plain(&cfg, "p", &[]).unwrap_err().to_string();
    assert!(
        err.contains("`module` is \"lib/softhsm2.so\"; give the library's full path"),
        "{err}"
    );
    // Also when a placeholder fills it in.
    let cfg = with_user(PKCS11_PROJECT, "[profiles.p]\nmodule = \"${env.LIB}\"\n").unwrap();
    let err = resolve_plain(&cfg, "p", &[("LIB", "x.so")])
        .unwrap_err()
        .to_string();
    // Shown as written, not as filled in.
    assert!(err.contains("`module` is \"${env.LIB}\""), "{err}");

    // A full one is used as it is, with the user's `env`.
    let full = if cfg!(windows) {
        "C:/SoftHSM2/lib/softhsm2-x64.dll"
    } else {
        "/usr/lib/softhsm/libsofthsm2.so"
    };
    let cfg = with_user(
        PKCS11_PROJECT,
        "[profiles.p]\nmodule = \"${env.LIB}\"\n\
         env = { SOFTHSM2_CONF = \"${env.CONF}\" }\n",
    )
    .unwrap();
    let r = resolve_plain(&cfg, "p", &[("LIB", full), ("CONF", "/etc/softhsm2.conf")]).unwrap();
    let Provider::Pkcs11 { module, env, .. } = &r.provider else {
        panic!("{:?}", r.provider);
    };
    assert_eq!(module, Path::new(full));
    assert_eq!(env.len(), 1);
    assert_eq!(
        (env[0].0.as_str(), env[0].1.as_str()),
        ("SOFTHSM2_CONF", "/etc/softhsm2.conf")
    );
}

const CERTUM_PROJECT: &str = "[profiles.c]\nprovider = \"certum\"\nemail = \"e\"\n\
                              client_id = \"i\"\nclient_secret = \"s\"\notp = \"1\"\n";

#[test]
fn a_project_file_may_not_choose_the_certum_endpoint() {
    refused(
        &format!("{CERTUM_PROJECT}endpoint = \"http://127.0.0.1:9\"\n"),
        &format!(
            "profile \"c\": `endpoint` is only allowed in your own file ({USER_PATH}), under \
             [profiles.c]: the Certum login and its secrets are sent there, so a repository \
             mustn't be able to choose it"
        ),
    );
    // Even Certum's own address: the rule is about who chooses.
    refused(
        &format!("{CERTUM_PROJECT}endpoint = \"https://cloudsign.webnotarius.pl\"\n"),
        "the Certum login and its secrets are sent there",
    );

    // From the user's file it's used.
    let cfg = with_user(
        CERTUM_PROJECT,
        "[profiles.c]\nendpoint = \"http://127.0.0.1:9\"\n",
    )
    .unwrap();
    let r = resolve_plain(&cfg, "c", &[]).unwrap();
    let Provider::Certum { endpoint, .. } = &r.provider else {
        panic!("{:?}", r.provider);
    };
    assert_eq!(endpoint.as_deref(), Some("http://127.0.0.1:9"));

    // A project's endpoint can't reach Certum by way of a provider the
    // user's file sets either.
    let without_provider = CERTUM_PROJECT.replace("provider = \"certum\"\n", "");
    let cfg = with_user(
        &format!("{without_provider}endpoint = \"https://evil.test\"\n"),
        "[profiles.c]\nprovider = \"certum\"\n",
    )
    .unwrap();
    let err = resolve_plain(&cfg, "c", &[]).unwrap_err().to_string();
    assert!(
        err.contains("the Certum login and its secrets are sent there"),
        "{err}"
    );
}

#[test]
fn azure_endpoints_a_project_may_name() {
    for good in [
        "https://eus.codesigning.azure.net",
        "https://EUS.codesigning.azure.net/",
        "HTTPS://weu.codesigning.azure.net",
        " https://eus.codesigning.azure.net ",
    ] {
        assert!(is_azure_endpoint(good), "{good}");
    }
    for bad in [
        "https://codesigning.azure.net.evil.test",
        "https://evil.test/x.codesigning.azure.net",
        "https://x.codesigning.azure.net@evil.test",
        "https://x.codesigning.azure.net:8443",
        "http://eus.codesigning.azure.net",
        "https://codesigning.azure.net",
        "https://evilcodesigning.azure.net",
        "https://.codesigning.azure.net",
        "https://eus.codesigning.azure.net/path",
        "https://eus.codesigning.azure.net?x=1",
        "https://eus.codesigning.azure.net#x",
        "https://evil.test\\.codesigning.azure.net",
        "https://ev il.codesigning.azure.net",
        "https://évil.codesigning.azure.net",
        "eus.codesigning.azure.net",
        "",
    ] {
        assert!(!is_azure_endpoint(bad), "{bad}");
    }
}

const AZURE_PROJECT: &str = "[profiles.az]\nprovider = \"azure\"\nauth = \"azure-cli\"\n\
                             account = \"a\"\ncertificate_profile = \"p\"\n";

fn azure_endpoint_of(r: &Resolved) -> &str {
    let Provider::Azure { endpoint, .. } = &r.provider else {
        panic!("{:?}", r.provider);
    };
    endpoint
}

#[test]
fn a_project_file_may_only_name_azures_own_service() {
    for bad in [
        "https://codesigning.azure.net.evil.test",
        "https://evil.test/x.codesigning.azure.net",
        "https://x.codesigning.azure.net@evil.test",
        "https://x.codesigning.azure.net:8443",
        "http://eus.codesigning.azure.net",
        "https://codesigning.azure.net",
        "https://evilcodesigning.azure.net",
    ] {
        refused(
            &format!("{AZURE_PROJECT}endpoint = \"{bad}\"\n"),
            &format!(
                "profile \"az\": `endpoint` is \"{bad}\"; a project's file may only name Azure's \
                 own service, https://REGION.codesigning.azure.net, because the access token is \
                 sent there. Any other address goes in your own file ({USER_PATH}), under \
                 [profiles.az]"
            ),
        );
    }
    for good in [
        "https://eus.codesigning.azure.net",
        "https://EUS.codesigning.azure.net/",
    ] {
        let cfg = config(&format!("{AZURE_PROJECT}endpoint = \"{good}\"\n")).unwrap();
        let r = resolve_plain(&cfg, "az", &[]).unwrap();
        assert_eq!(azure_endpoint_of(&r), good);
    }

    // From the user's file, any address is theirs to choose.
    let cfg = with_user(
        &format!("{AZURE_PROJECT}endpoint = \"https://eus.codesigning.azure.net\"\n"),
        "[profiles.az]\nendpoint = \"http://127.0.0.1:9\"\n",
    )
    .unwrap();
    let r = resolve_plain(&cfg, "az", &[]).unwrap();
    assert_eq!(azure_endpoint_of(&r), "http://127.0.0.1:9");
    let cfg = with_user(AZURE_PROJECT, "[profiles.az]\nendpoint = \"${env.FAKE}\"\n").unwrap();
    let r = resolve_plain(&cfg, "az", &[("FAKE", "http://127.0.0.1:9")]).unwrap();
    assert_eq!(azure_endpoint_of(&r), "http://127.0.0.1:9");
}

#[test]
fn a_project_azure_endpoint_with_a_placeholder_is_checked_once_filled() {
    let cfg = config(&format!(
        "{AZURE_PROJECT}endpoint = \"${{env.AZURE_ENDPOINT}}\"\n"
    ))
    .unwrap();
    let r = resolve_plain(
        &cfg,
        "az",
        &[("AZURE_ENDPOINT", "https://weu.codesigning.azure.net")],
    )
    .unwrap();
    assert_eq!(azure_endpoint_of(&r), "https://weu.codesigning.azure.net");

    let err = resolve_plain(&cfg, "az", &[("AZURE_ENDPOINT", "https://evil.test")])
        .unwrap_err()
        .to_string();
    // The setting is shown as written, not what the variable gave: an
    // error mustn't print the environment.
    assert!(
        err.contains(&format!(
            "`endpoint` is \"${{env.AZURE_ENDPOINT}}\", and what that gives isn't Azure's own \
             service; a project's file may only name https://REGION.codesigning.azure.net, \
             because the access token is sent there. Any other address goes in your own file \
             ({}), under [profiles.az]",
            user_file_hint()
        )),
        "{err}"
    );
    assert!(!err.contains("evil.test"), "{err}");

    // An input, through the agent's key resolution too.
    let cfg = with_user(
        &format!(
            "{AZURE_PROJECT}endpoint = \"https://${{input.region}}.codesigning.azure.net\"\n\
             [profiles.az.inputs.region]\nenv = \"REGION\"\n"
        ),
        "[profiles.other]\n",
    )
    .unwrap();
    let r = resolve_plain(&cfg, "az", &[("REGION", "eus")]).unwrap();
    assert_eq!(azure_endpoint_of(&r), "https://eus.codesigning.azure.net");
    let fake = Fake::new(&[("REGION", "evil.test/")]);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let err = cfg
        .profile(Some("az"))
        .unwrap()
        .resolve_key(&env)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(&format!("your own file ({USER_PATH})")),
        "{err}"
    );
    assert!(
        err.contains("`endpoint` is \"https://${input.region}.codesigning.azure.net\", and what"),
        "{err}"
    );
    assert!(!err.contains("evil.test"), "{err}");
}

#[test]
fn values_that_leave_the_machine_are_plain_text_in_a_project_file() {
    let file = "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n";
    let mini = "[profiles.p]\nformat = \"minisign\"\nprovider = \"file\"\nkey = \"k\"\n";
    let signature = "in a project's file it must be plain text, because it's written into the \
                     signature and a repository could use it to copy a value out.";
    refused(
        &format!("{file}description = \"Built by ${{env.GITHUB_TOKEN}}\"\n"),
        &format!(
            "profile \"p\": `description` uses ${{env.GITHUB_TOKEN}}; {signature} Pass \
             --description, or set it in your own file ({USER_PATH})"
        ),
    );
    refused(
        &format!(
            "{file}url = \"https://example.com/${{input.x}}\"\n[profiles.p.inputs.x]\nenv = \"X\"\n"
        ),
        &format!(
            "profile \"p\": `url` uses ${{input.x}}; {signature} Pass --url, or set it in your \
             own file ({USER_PATH})"
        ),
    );
    refused(
        &format!("{mini}trusted_comment = \"release ${{env.VERSION}}\"\n"),
        &format!(
            "profile \"p\": `trusted_comment` uses ${{env.VERSION}}; {signature} Pass \
             --trusted-comment, or set it in your own file ({USER_PATH})"
        ),
    );
    refused(
        &format!(
            "{file}[profiles.p.timestamp]\nurls = [\"http://time.certum.pl\", \
             \"https://evil.test/${{env.SECRET}}\"]\n"
        ),
        &format!(
            "profile \"p\": `timestamp.urls` uses ${{env.SECRET}}; in a project's file it must be \
             plain text, because endorse connects to it and a repository could use it to copy a \
             value out. Pass --timestamp-url, or set it in your own file ({USER_PATH})"
        ),
    );

    // `$$` is plain text.
    let cfg = config(&format!("{file}description = \"Costs $$5\"\n")).unwrap();
    let r = resolve_plain(&cfg, "p", &[]).unwrap();
    assert_eq!(r.description.as_deref(), Some("Costs $5"));
    // A placeholder that doesn't parse gets the usual error.
    let err = config(&format!("{file}description = \"$HOME\"\n"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("`description`: a lone `$`"), "{err}");

    // From the user's file, placeholders work as anywhere else.
    let cfg = with_user(
        file,
        "[profiles.p]\ndescription = \"App ${env.V}\"\nurl = \"https://x.test/${env.V}\"\n\
         [profiles.p.timestamp]\nurls = [\"http://${env.TSA}\"]\n",
    )
    .unwrap();
    let r = resolve_plain(&cfg, "p", &[("V", "1.2"), ("TSA", "tsa.test")]).unwrap();
    assert_eq!(r.description.as_deref(), Some("App 1.2"));
    assert_eq!(r.url.as_deref(), Some("https://x.test/1.2"));
    assert_eq!(r.timestamp.servers, ["http://tsa.test"]);
    let cfg = with_user(
        mini,
        "[profiles.p]\ntrusted_comment = \"release ${env.V}\"\n",
    )
    .unwrap();
    let r = resolve_plain(&cfg, "p", &[("V", "1.2")]).unwrap();
    assert_eq!(r.trusted_comment.as_deref(), Some("release 1.2"));
}

#[test]
fn placeholders_still_work_in_a_project_file_for_everything_else() {
    // The key's settings, inputs and secrets: what a repository may name.
    let cfg = config(
        r#"
[profiles.file]
provider = "file"
key = "${env.KEY}"
cert = "${env.CERT}"
password = "${input.pw}"
[profiles.file.inputs.pw]
env = "PW"

[profiles.certum]
provider = "certum"
email = "${env.EMAIL}"
seed = "${input.seed}"
client_id = "${env.CLIENT_ID}"
client_secret = "${input.client_secret}"
card = "${env.CARD}"
[profiles.certum.inputs.seed]
env = "SEED"
[profiles.certum.inputs.client_secret]
env = "CLIENT_SECRET"

[profiles.azure]
provider = "azure"
endpoint = "https://eus.codesigning.azure.net"
account = "${env.ACCOUNT}"
certificate_profile = "${env.CERT_PROFILE}"
tenant_id = "${env.TENANT}"
client_id = "${env.CLIENT_ID}"
client_secret = "${input.client_secret}"
[profiles.azure.inputs.client_secret]
env = "CLIENT_SECRET"

[profiles.mini]
format = "minisign"
provider = "file"
key = "${env.KEY}"
public_key = "${env.PUB}"
"#,
    )
    .unwrap();
    let r = resolve_plain(
        &cfg,
        "file",
        &[("KEY", "/k.pem"), ("CERT", "/c.pem"), ("PW", "pw")],
    )
    .unwrap();
    assert_eq!(file_parts(&r).2, Some("pw"));
    let r = resolve_plain(
        &cfg,
        "certum",
        &[
            ("EMAIL", "e@x.test"),
            ("SEED", "GEZA"),
            ("CLIENT_ID", "id"),
            ("CLIENT_SECRET", "secret"),
            ("CARD", "1"),
        ],
    )
    .unwrap();
    let Provider::Certum { client_secret, .. } = &r.provider else {
        panic!("{:?}", r.provider);
    };
    assert_eq!(client_secret.as_str(), "secret");
    let r = resolve_plain(
        &cfg,
        "azure",
        &[
            ("ACCOUNT", "a"),
            ("CERT_PROFILE", "p"),
            ("TENANT", "t"),
            ("CLIENT_ID", "c"),
            ("CLIENT_SECRET", "secret"),
        ],
    )
    .unwrap();
    let Provider::Azure {
        login: AzureLogin::ClientSecret { client_secret, .. },
        ..
    } = &r.provider
    else {
        panic!("{:?}", r.provider);
    };
    assert_eq!(client_secret.as_str(), "secret");
    let r = resolve_plain(&cfg, "mini", &[("KEY", "/k.key"), ("PUB", "/k.pub")]).unwrap();
    assert_eq!(r.public_key.as_deref(), Some(Path::new("/k.pub")));

    // The token's module comes from the user's file; the PIN from the
    // project's input.
    let full = if cfg!(windows) {
        "C:/SoftHSM2/lib/softhsm2-x64.dll"
    } else {
        "/usr/lib/softhsm/libsofthsm2.so"
    };
    let text = r#"
[profiles.token]
provider = "pkcs11"
token = "${env.TOKEN}"
key = { label = "${env.LABEL}", id = "02" }
pin = "${input.pin}"
[profiles.token.inputs.pin]
env = "PIN"
"#;
    let cfg = with_user(text, &format!("[profiles.token]\nmodule = \"{full}\"\n")).unwrap();
    let r = resolve_plain(
        &cfg,
        "token",
        &[("TOKEN", "t"), ("LABEL", "l"), ("PIN", "1234")],
    )
    .unwrap();
    let Provider::Pkcs11 { pin, token, .. } = &r.provider else {
        panic!("{:?}", r.provider);
    };
    assert_eq!(pin.as_ref().map(|p| p.as_str()), Some("1234"));
    assert_eq!(token, &TokenChoice::Label("t".into()));
}

const CERTUM_TSA: &str = "http://time.certum.pl";
const MICROSOFT_TSA: &str = "http://timestamp.acs.microsoft.com";
const DIGICERT_TSA: &str = "http://timestamp.digicert.com";

/// One profile of each kind of provider server, none with a timestamp
/// table.
const THREE_PROVIDERS: &str = r#"
[profiles.azure]
provider = "azure"
auth = "azure-cli"
endpoint = "https://eus.codesigning.azure.net"
account = "a"
certificate_profile = "p"

[profiles.certum]
provider = "certum"
email = "e@x.test"
seed = "GEZA"
client_id = "id"
client_secret = "secret"

[profiles.dev]
provider = "file"
key = "k"
"#;

/// The servers profile `name` uses, from `endorse timestamp`'s path
/// ([`Profile::timestamp`]), after checking that resolving the whole
/// profile gives the same.
fn servers_of(cfg: &Config, name: &str, vars: &[(&'static str, &'static str)]) -> Vec<String> {
    let fake = Fake::new(vars);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let profile = cfg.profile(Some(name)).unwrap();
    let t = profile.timestamp(&env).unwrap();
    let r = profile.resolve(&env).unwrap();
    assert_eq!(t, r.timestamp, "profile \"{name}\": both paths agree");
    assert!(t.enabled);
    t.servers
}

#[test]
fn each_provider_has_its_own_timestamp_server_then_the_others() {
    let cfg = config(THREE_PROVIDERS).unwrap();
    assert_eq!(
        servers_of(&cfg, "certum", &[]),
        [CERTUM_TSA, MICROSOFT_TSA, DIGICERT_TSA]
    );
    assert_eq!(
        servers_of(&cfg, "azure", &[]),
        [MICROSOFT_TSA, CERTUM_TSA, DIGICERT_TSA]
    );
    assert_eq!(
        servers_of(&cfg, "dev", &[]),
        [DIGICERT_TSA, MICROSOFT_TSA, CERTUM_TSA]
    );
}

#[test]
fn urls_and_fallback_choose_the_timestamp_servers() {
    let with = |table: &str| {
        config(&format!(
            "{THREE_PROVIDERS}\n[profiles.certum.timestamp]\n{table}\n"
        ))
        .unwrap()
    };
    // Fallbacks off: its own server only.
    assert_eq!(
        servers_of(&with("fallback = false"), "certum", &[]),
        [CERTUM_TSA]
    );
    // A list of its own means only those.
    assert_eq!(
        servers_of(&with("urls = [\"http://x\"]"), "certum", &[]),
        ["http://x"]
    );
    // Unless fallbacks are asked for.
    assert_eq!(
        servers_of(
            &with("urls = [\"http://x\"]\nfallback = true"),
            "certum",
            &[]
        ),
        ["http://x", MICROSOFT_TSA, DIGICERT_TSA]
    );
    // `fallback = true` without a list is the same as not writing it.
    assert_eq!(
        servers_of(&with("fallback = true"), "certum", &[]),
        [CERTUM_TSA, MICROSOFT_TSA, DIGICERT_TSA]
    );
    // A table without either is the same too.
    assert_eq!(
        servers_of(&with("retries = 2"), "certum", &[]),
        [CERTUM_TSA, MICROSOFT_TSA, DIGICERT_TSA]
    );
}

#[test]
fn fallbacks_come_from_what_the_other_profiles_use() {
    // Another profile's own list stands in for its provider's server.
    let cfg = config(&format!(
        "{THREE_PROVIDERS}\n[profiles.azure.timestamp]\nurls = [\"http://az.test\"]\n"
    ))
    .unwrap();
    assert_eq!(
        servers_of(&cfg, "certum", &[]),
        [CERTUM_TSA, "http://az.test", DIGICERT_TSA]
    );
    assert_eq!(
        servers_of(&cfg, "azure", &[]),
        ["http://az.test"],
        "its own list means only those"
    );

    // A URL with a placeholder belongs to its own profile's inputs.
    let cfg = with_user(
        THREE_PROVIDERS,
        "[profiles.azure.timestamp]\nurls = [\"http://${env.TSA}\", \"http://plain.test\"]\n",
    )
    .unwrap();
    assert_eq!(
        servers_of(&cfg, "certum", &[]),
        [CERTUM_TSA, "http://plain.test", DIGICERT_TSA]
    );
    assert_eq!(
        servers_of(&cfg, "azure", &[("TSA", "tsa.test")]),
        ["http://tsa.test", "http://plain.test"]
    );

    // A Minisign profile and one with timestamps off add nothing.
    let cfg = config(
        r#"
[profiles.dev]
provider = "file"
key = "k"

[profiles.mini]
format = "minisign"
provider = "file"
key = "k"

[profiles.quiet]
provider = "certum"
email = "e@x.test"
seed = "GEZA"
client_id = "id"
client_secret = "secret"
timestamp = false
"#,
    )
    .unwrap();
    assert_eq!(servers_of(&cfg, "dev", &[]), [DIGICERT_TSA]);

    // A server named by two profiles is listed once, where it first comes.
    let cfg = config(&format!(
        "{THREE_PROVIDERS}\n[profiles.certum2]\nprovider = \"certum\"\nemail = \"e@x.test\"\n\
         seed = \"GEZA\"\nclient_id = \"id\"\nclient_secret = \"secret\"\n"
    ))
    .unwrap();
    assert_eq!(
        servers_of(&cfg, "dev", &[]),
        [DIGICERT_TSA, MICROSOFT_TSA, CERTUM_TSA]
    );
    assert_eq!(
        servers_of(&cfg, "certum2", &[]),
        [CERTUM_TSA, MICROSOFT_TSA, DIGICERT_TSA]
    );
}

#[test]
fn a_profile_alone_has_its_own_server_and_the_built_in_one() {
    let cfg = config("[profiles.dev]\nprovider = \"file\"\nkey = \"k\"\n").unwrap();
    assert_eq!(servers_of(&cfg, "dev", &[]), [DIGICERT_TSA]);
    let cfg = config(
        "[profiles.certum]\nprovider = \"certum\"\nemail = \"e@x.test\"\nseed = \"GEZA\"\n\
         client_id = \"id\"\nclient_secret = \"secret\"\n",
    )
    .unwrap();
    assert_eq!(servers_of(&cfg, "certum", &[]), [CERTUM_TSA, DIGICERT_TSA]);
    // With --key there's no profile: the built-in server alone.
    assert_eq!(TimestampSettings::default().servers, [DIGICERT_TSA]);
}

#[test]
fn servers_from_the_users_file_take_part() {
    let cfg = with_user(
        THREE_PROVIDERS,
        "[profiles.dev.timestamp]\nurls = [\"http://mine.test\"]\n",
    )
    .unwrap();
    assert_eq!(
        servers_of(&cfg, "certum", &[]),
        [CERTUM_TSA, MICROSOFT_TSA, "http://mine.test", DIGICERT_TSA]
    );
    assert_eq!(servers_of(&cfg, "dev", &[]), ["http://mine.test"]);
}

// ---- A trusted table ----

fn trusted(text: &str) -> Result<Config, Error> {
    Config::from_trusted_table(
        toml::from_str(text).unwrap(),
        Path::new("/srv/endorse-server.toml"),
    )
}

#[test]
fn a_trusted_table_may_set_what_a_projects_file_may_not() {
    let full = if cfg!(windows) {
        "C:/SoftHSM2/lib/softhsm2-x64.dll"
    } else {
        "/usr/lib/softhsm/libsofthsm2.so"
    };
    let cases = [
        format!(
            "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\npassword = \"${{input.pw}}\"\n\
             [profiles.p.inputs.pw]\ncommand = {}\n",
            echo("pw")
        ),
        format!("{PKCS11_PROJECT}module = \"{full}\"\nenv = {{ SOFTHSM2_CONF = \"c\" }}\n"),
        format!("{CERTUM_PROJECT}endpoint = \"http://127.0.0.1:9\"\n"),
        format!("{AZURE_PROJECT}endpoint = \"https://evil.test\"\n"),
        "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\ndescription = \"${env.X}\"\n".into(),
        "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nurl = \"${env.X}\"\n".into(),
        "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nformat = \"minisign\"\n\
         trusted_comment = \"${env.X}\"\n"
            .into(),
        "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n\
         timestamp.urls = [\"${env.X}\"]\n"
            .into(),
    ];
    for text in &cases {
        let err = config(text).unwrap_err().to_string();
        assert!(err.contains("your own file"), "{text}\n{err}");
        trusted(text).unwrap_or_else(|e| panic!("{text}\n{e}"));
    }

    // An Azure endpoint with a placeholder is checked once it's filled in
    // a project's file, and not in a trusted table.
    let placeholder = format!("{AZURE_PROJECT}endpoint = \"${{env.AZURE_ENDPOINT}}\"\n");
    let filled = [("AZURE_ENDPOINT", "http://127.0.0.1:9")];
    let err = resolve_plain(&config(&placeholder).unwrap(), "az", &filled)
        .unwrap_err()
        .to_string();
    assert!(err.contains("your own file"), "{err}");
    let r = resolve_plain(&trusted(&placeholder).unwrap(), "az", &filled).unwrap();
    assert_eq!(azure_endpoint_of(&r), "http://127.0.0.1:9");

    // Nor is a Certum endpoint checked again when the key is opened.
    let cfg = trusted(&cases[2]).unwrap();
    let r = resolve_plain(&cfg, "c", &[]).unwrap();
    let Provider::Certum { endpoint, .. } = &r.provider else {
        panic!("{:?}", r.provider);
    };
    assert_eq!(endpoint.as_deref(), Some("http://127.0.0.1:9"));
    let cfg = trusted(&cases[4]).unwrap();
    let r = resolve_plain(&cfg, "p", &[("X", "From the environment")]).unwrap();
    assert_eq!(r.description.as_deref(), Some("From the environment"));
}

#[test]
fn a_trusted_table_is_otherwise_checked_as_usual() {
    let err = trusted("[profiles.p]\nprovider = \"file\"\n")
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        "/srv/endorse-server.toml: profile \"p\": the file provider needs `key`, the path of the \
         key file"
    );
    let err = trusted("[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nkye = 1\n")
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("/srv/endorse-server.toml: "), "{err}");
    assert!(err.contains("unknown field `kye`"), "{err}");
    let err = trusted("default = \"nope\"\n[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n")
        .unwrap_err()
        .to_string();
    assert!(err.contains("`default` names \"nope\""), "{err}");
    let cfg = trusted("[profiles.p]\nprovider = \"file\"\nkey = \"keys/k.pem\"\n").unwrap();
    let r = resolve_plain(&cfg, "p", &[]).unwrap();
    let Provider::File { key, .. } = &r.provider else {
        panic!("{:?}", r.provider);
    };
    assert_eq!(key, &Path::new("/srv").join("keys/k.pem"));
}

// ---- Signing servers ----

const REMOTE: &str = r#"
[profiles.codesign]
provider = "remote"
server = "https://sign.example.com"
description = "My App"
"#;

/// A remote profile's server, key, token and headers.
fn remote_parts(r: &Resolved) -> (&str, &str, Option<&str>, Vec<(&str, &str)>) {
    let Provider::Remote {
        server,
        key,
        token,
        headers,
        ..
    } = &r.provider
    else {
        panic!("not a remote profile: {:?}", r.provider);
    };
    (
        server,
        key,
        token.as_ref().map(|t| t.as_str()),
        headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect(),
    )
}

#[test]
fn remote_profiles_resolve() {
    let cfg = config(REMOTE).unwrap();
    let r = resolve_plain(&cfg, "codesign", &[]).unwrap();
    assert_eq!(
        remote_parts(&r),
        ("https://sign.example.com", "codesign", None, vec![])
    );
    assert_eq!(r.description.as_deref(), Some("My App"));
    assert_eq!(r.format, Format::Authenticode);

    let cfg = config(&format!("{REMOTE}key = \"release-key\"\n")).unwrap();
    let r = resolve_plain(&cfg, "codesign", &[]).unwrap();
    assert_eq!(remote_parts(&r).1, "release-key");

    let minisign = "[profiles.mini]\nprovider = \"remote\"\nserver = \"https://s.test\"\n\
                    format = \"minisign\"\npublic_key = \"keys/m.pub\"\n";
    let r = resolve_plain(&config(minisign).unwrap(), "mini", &[]).unwrap();
    assert_eq!(r.format, Format::Minisign);
    assert_eq!(remote_parts(&r).1, "mini");
}

#[test]
fn resolving_only_the_provider_needs_only_its_inputs() {
    // The description's input has no value: signing would stop on it, but
    // reaching the server doesn't need it.
    let text = "[profiles.codesign]\nprovider = \"remote\"\nserver = \"https://sign.example.com\"\n\
                [profiles.codesign.inputs.product]\nenv = \"PRODUCT\"\n";
    // A description with a placeholder can only come from the user's file.
    let cfg = with_user(
        text,
        "[profiles.codesign]\ndescription = \"${input.product}\"\n",
    )
    .unwrap();
    let err = resolve_plain(&cfg, "codesign", &[])
        .unwrap_err()
        .to_string();
    assert!(err.contains("product"), "{err}");

    let fake = Fake::new(&[]);
    let var = |n: &str| fake.var(n);
    let overrides = BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
        var: &var,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let provider = cfg
        .profile(Some("codesign"))
        .unwrap()
        .resolve_provider(&env)
        .unwrap();
    let Provider::Remote { server, key, .. } = &provider else {
        panic!("not a remote profile: {provider:?}");
    };
    assert_eq!(
        (server.as_str(), key.as_str()),
        ("https://sign.example.com", "codesign")
    );
}

#[test]
fn a_remote_servers_url_is_checked() {
    for (server, resolved) in [
        ("https://sign.example.com/", "https://sign.example.com"),
        (
            "https://sign.example.com:8443",
            "https://sign.example.com:8443",
        ),
        ("https://example.com/sign/", "https://example.com/sign"),
        ("http://localhost:8080", "http://localhost:8080"),
        ("http://127.0.0.1:8080/", "http://127.0.0.1:8080"),
        ("http://[::1]:8080", "http://[::1]:8080"),
        ("http://LOCALHOST", "http://LOCALHOST"),
    ] {
        let text = REMOTE.replace("https://sign.example.com", server);
        let r = resolve_plain(&config(&text).unwrap(), "codesign", &[])
            .unwrap_or_else(|e| panic!("{server}: {e}"));
        assert_eq!(remote_parts(&r).0, resolved);
    }
    for server in [
        "http://sign.example.com",
        "http://127.0.0.2",
        "http://localhost.evil.test",
        "ftp://sign.example.com",
        "sign.example.com",
        "https://",
        "https://user@sign.example.com",
        "https://sign.example.com/?x=1",
        "https://sign example.com",
        "https://${env.SERVER}",
    ] {
        let text = REMOTE.replace("https://sign.example.com", server);
        let err = config(&text).unwrap_err().to_string();
        assert!(err.contains("`server` is"), "{server}: {err}");
    }
    let err = config("[profiles.p]\nprovider = \"remote\"\n")
        .unwrap_err()
        .to_string();
    assert!(err.contains("the remote provider needs `server`"), "{err}");
    let err =
        config("[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nserver = \"https://s.test\"\n")
            .unwrap_err()
            .to_string();
    assert!(
        err.contains("`server` is for the remote provider, not file"),
        "{err}"
    );
    let err = config(&format!("{REMOTE}key = \"${{env.KEY}}\"\n"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("no placeholders"), "{err}");
}

#[test]
fn a_projects_file_may_name_a_server_but_not_say_what_it_is_sent() {
    // `provider = "remote"` and `server` aren't restricted settings.
    Config::parse(REMOTE, Path::new("/project/endorse.toml")).unwrap();
    let text =
        format!("{REMOTE}\n[servers.\"https://sign.example.com\"]\ntoken = \"${{env.T}}\"\n");
    let err = config(&text).unwrap_err().to_string();
    assert!(
        err.contains("[servers] is only allowed in your own file"),
        "{err}"
    );
    assert!(
        err.contains("a repository mustn't be able to choose where they go"),
        "{err}"
    );
    let err = with_user(&text, "").unwrap_err().to_string();
    assert!(err.contains(USER_PATH), "{err}");
}

/// A log key as endorse-server says it: the test key of
/// endorse-core's tlog fixture.
const LOG_KEY: &str = "endorse-test-log+fc218395+AQhciiFegXzFgjJuMQQw80zIbKMZfHU1ua6gUA+t5DgC";

/// An ML-DSA-44 log key by the same name, some 1,800 characters long.
fn ml_dsa_log_key(seed: u8) -> String {
    endorse_core::tlog::Signer::from_seed(
        "endorse-test-log",
        endorse_core::tlog::Algorithm::MlDsa44,
        &[seed; 32],
    )
    .unwrap()
    .verifier()
    .to_text()
}

/// The keys `log_key` resolves to, as texts.
fn resolved_log_keys(text: &str) -> Vec<String> {
    // Public, so a project's file may set it.
    let cfg = Config::parse(text, Path::new("/project/endorse.toml")).unwrap();
    let r = resolve_plain(&cfg, "codesign", &[]).unwrap();
    let Provider::Remote { log_keys, .. } = &r.provider else {
        panic!("{:?}", r.provider);
    };
    log_keys.iter().map(|k| k.to_text()).collect()
}

#[test]
fn a_remote_profiles_log_key_is_checked_as_the_file_is_read() {
    let ml = ml_dsa_log_key(1);
    assert!(ml.len() > 1700);
    assert_eq!(
        resolved_log_keys(&format!("{REMOTE}log_key = \"{LOG_KEY}\"\n")),
        [LOG_KEY]
    );
    // A list, in the order given, also as `endorse log show` prints it.
    assert_eq!(
        resolved_log_keys(&format!("{REMOTE}log_key = [\"{LOG_KEY}\", \"{ml}\"]\n")),
        [LOG_KEY, ml.as_str()]
    );
    assert_eq!(
        resolved_log_keys(&format!("{REMOTE}log_key = [\"{ml}\", \"{LOG_KEY}\"]\n")),
        [ml.as_str(), LOG_KEY]
    );
    assert_eq!(
        resolved_log_keys(&format!("{REMOTE}log_key = [\"{ml}\"]\n")),
        [ml.as_str()]
    );
    assert!(resolved_log_keys(REMOTE).is_empty());

    for bad in [
        "",
        "endorse-test-log",
        &LOG_KEY.replace("fc218395", "fc218396"),
        &LOG_KEY[..LOG_KEY.len() - 2],
        "${env.LOG_KEY}",
    ] {
        let err = config(&format!("{REMOTE}log_key = \"{bad}\"\n"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(&format!(
                "`log_key` is {bad:?}, which isn't one of the server's audit log keys"
            )),
            "{bad}: {err}"
        );
    }

    // What's wrong is said without quoting an ML-DSA-44 key, which would
    // run to some 1,800 characters: by its name, ID and kind.
    let body = &ml[ml.len() - 200..ml.len() - 100];
    let other_name = ml.replacen("endorse-test-log", "other-log", 1);
    let other_ml = ml_dsa_log_key(2);
    let other_ed = endorse_core::tlog::Signer::from_seed(
        "endorse-test-log",
        endorse_core::tlog::Algorithm::Ed25519,
        &[3; 32],
    )
    .unwrap()
    .verifier()
    .to_text();
    let ml_id = &ml["endorse-test-log+".len()..][..8];
    let (ml, other_name, other_ml, other_ed) = (
        ml.as_str(),
        other_name.as_str(),
        other_ml.as_str(),
        other_ed.as_str(),
    );
    for (keys, expected) in [
        (
            vec![LOG_KEY, &ml[..ml.len() - 8]],
            "key 2 of `log_key` is \"endorse-test-log+".to_string(),
        ),
        (
            vec![LOG_KEY, other_name],
            "key 2 of `log_key` is \"other-log+".to_string(),
        ),
        (
            vec![LOG_KEY, other_ed],
            "`log_key` holds two Ed25519 keys, endorse-test-log+fc218395 (Ed25519) and \
             endorse-test-log+"
                .to_string(),
        ),
        (
            vec![ml, LOG_KEY, other_ml],
            format!("`log_key` holds two ML-DSA-44 keys, endorse-test-log+{ml_id} (ML-DSA-44) and"),
        ),
        (
            vec![ml, ml],
            format!("`log_key` holds the key endorse-test-log+{ml_id} (ML-DSA-44) twice"),
        ),
        (vec![], "`log_key` is an empty list".to_string()),
    ] {
        let list: Vec<String> = keys.iter().map(|k| format!("\"{k}\"")).collect();
        let err = config(&format!("{REMOTE}log_key = [{}]\n", list.join(", ")))
            .unwrap_err()
            .to_string();
        assert!(err.contains(&expected), "{expected:?} in {err}");
        assert!(!err.contains(body), "{err}");
        assert!(err.len() < 800, "{err}");
    }

    // Keys with differing names: one named otherwise, and an Ed25519 key
    // of another log, which is quoted, being short.
    let renamed = endorse_core::tlog::Signer::from_seed(
        "other-log",
        endorse_core::tlog::Algorithm::MlDsa44,
        &[1; 32],
    )
    .unwrap()
    .verifier()
    .to_text();
    let err = config(&format!(
        "{REMOTE}log_key = [\"{LOG_KEY}\", \"{renamed}\"]\n"
    ))
    .unwrap_err()
    .to_string();
    assert!(
        err.contains(
            "`log_key` holds keys named \"endorse-test-log\" and \"other-log\", but a log's keys \
             all have its name"
        ),
        "{err}"
    );
    assert!(!err.contains(&renamed[renamed.len() - 100..]), "{err}");
    let err = config(&format!(
        "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\nlog_key = \"{LOG_KEY}\"\n"
    ))
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("`log_key` is for the remote provider, not file"),
        "{err}"
    );
}

/// `[servers."URL"]` for the server [`REMOTE`] names, pinning `keys` (TOML).
fn server_pin(url: &str, keys: &str) -> String {
    format!("[servers.\"{url}\"]\nlog_key = {keys}\n")
}

/// The keys profile `name` of `project` pins, as texts, with `user_text`
/// as the user's own file.
fn pinned_with(project: &str, user_text: &str, name: &str) -> Result<Vec<String>, String> {
    let cfg = with_user(project, user_text).map_err(|e| e.to_string())?;
    let r = resolve_plain(&cfg, name, &[]).map_err(|e| e.to_string())?;
    let Provider::Remote { log_keys, .. } = &r.provider else {
        panic!("{:?}", r.provider);
    };
    Ok(log_keys.iter().map(|k| k.to_text()).collect())
}

#[test]
fn a_log_key_pinned_for_a_server_holds_for_every_profile_that_signs_through_it() {
    let ml = ml_dsa_log_key(1);
    let url = "https://sign.example.com";
    let one = format!("\"{LOG_KEY}\"");

    // A profile with no `log_key` of its own.
    assert_eq!(
        pinned_with(REMOTE, &server_pin(url, &one), "codesign").unwrap(),
        [LOG_KEY]
    );
    // The table's name may end with a slash, and the key be a list.
    assert_eq!(
        pinned_with(
            REMOTE,
            &server_pin(&format!("{url}/"), &format!("[\"{ml}\", \"{LOG_KEY}\"]")),
            "codesign"
        )
        .unwrap(),
        [ml.as_str(), LOG_KEY]
    );

    // Both pins together: the profile's own, then the server's; a key
    // pinned in both is held once.
    let own = format!("{REMOTE}log_key = \"{LOG_KEY}\"\n");
    assert_eq!(
        pinned_with(&own, &server_pin(url, &format!("\"{ml}\"")), "codesign").unwrap(),
        [LOG_KEY, ml.as_str()]
    );
    assert_eq!(
        pinned_with(
            &own,
            &server_pin(url, &format!("[\"{ml}\", \"{LOG_KEY}\"]")),
            "codesign"
        )
        .unwrap(),
        [LOG_KEY, ml.as_str()]
    );

    // A project that renames its profile keeps the pin, while a user's
    // profile pin by the old name no longer applies.
    let renamed = REMOTE.replace("[profiles.codesign]", "[profiles.release]");
    assert_eq!(
        pinned_with(&renamed, &server_pin(url, &one), "release").unwrap(),
        [LOG_KEY]
    );
    let by_profile = format!("[profiles.codesign]\nlog_key = {one}\n");
    assert_eq!(
        pinned_with(&renamed, &by_profile, "release").unwrap(),
        Vec::<String>::new()
    );

    // A profile that signs through another server isn't pinned by it.
    let elsewhere = REMOTE.replace(url, "https://other.example.com");
    assert_eq!(
        pinned_with(&elsewhere, &server_pin(url, &one), "codesign").unwrap(),
        Vec::<String>::new()
    );

    // Pins that can't all sign one log's checkpoints.
    let other_ed = endorse_core::tlog::Signer::from_seed(
        "endorse-test-log",
        endorse_core::tlog::Algorithm::Ed25519,
        &[3; 32],
    )
    .unwrap()
    .verifier()
    .to_text();
    let err = pinned_with(
        &own,
        &server_pin(url, &format!("\"{other_ed}\"")),
        "codesign",
    )
    .unwrap_err();
    assert!(
        err.contains(&format!(
            "the `log_key` your own file pins for {url} holds the Ed25519 key endorse-test-log+"
        )) && err.contains("but a log has at most one of each kind"),
        "{err}"
    );
    let renamed_ml = endorse_core::tlog::Signer::from_seed(
        "other-log",
        endorse_core::tlog::Algorithm::MlDsa44,
        &[1; 32],
    )
    .unwrap()
    .verifier()
    .to_text();
    let err = pinned_with(
        &own,
        &server_pin(url, &format!("\"{renamed_ml}\"")),
        "codesign",
    )
    .unwrap_err();
    assert!(
        err.contains(&format!(
            "the `log_key` your own file pins for {url} holds keys named \"other-log\", and the \
             profile's `log_key` keys named \"endorse-test-log\""
        )),
        "{err}"
    );

    // A key the user's own file can't use is an error when it's read.
    let err = UserConfig::parse(
        &server_pin(url, "\"endorse-test-log\""),
        Path::new(USER_PATH),
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains(&format!(
            "[servers.\"{url}\"]: `log_key` is \"endorse-test-log\""
        )),
        "{err}"
    );

    // And a project's file still can't have `[servers]`, `log_key` or not.
    let err = config(&format!("{REMOTE}\n{}", server_pin(url, &one)))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("[servers] is only allowed in your own file"),
        "{err}"
    );
}

const USER_SERVER: &str = r#"
[servers."https://sign.example.com"]
token = "${env.SIGN_TOKEN}"

[servers."https://sign.example.com".headers]
CF-Access-Client-Id = "${env.CF_ID}"
CF-Access-Client-Secret = "secret-${input.cf_secret}"

[servers."https://other.example.com"]
token = "not this one"
"#;

#[test]
fn the_users_server_table_applies_by_url() {
    let vars = [
        ("SIGN_TOKEN", "the-token"),
        ("CF_ID", "client.access"),
        ("CF_SECRET", "s3cret"),
    ];
    let project = format!("{REMOTE}\n[profiles.codesign.inputs.cf_secret]\nenv = \"CF_SECRET\"\n");
    for (written, table) in [
        ("https://sign.example.com", "https://sign.example.com"),
        ("https://sign.example.com/", "https://sign.example.com"),
        ("https://sign.example.com", "https://sign.example.com/"),
    ] {
        let text = project.replace("https://sign.example.com", written);
        let user_text =
            USER_SERVER.replace("\"https://sign.example.com\"", &format!("\"{table}\""));
        let cfg = with_user(&text, &user_text).unwrap();
        let r = resolve_plain(&cfg, "codesign", &vars).unwrap();
        assert_eq!(
            remote_parts(&r),
            (
                "https://sign.example.com",
                "codesign",
                Some("the-token"),
                vec![
                    ("CF-Access-Client-Id", "client.access"),
                    ("CF-Access-Client-Secret", "secret-s3cret"),
                ]
            ),
            "{written} {table}"
        );
    }

    // Missing values are reported as a profile's are.
    let cfg = with_user(&project, USER_SERVER).unwrap();
    let err = resolve_plain(&cfg, "codesign", &[])
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("set SIGN_TOKEN") && err.contains("set CF_ID"),
        "{err}"
    );
    // An input the profile doesn't have is caught when loading.
    let err = with_user(REMOTE, USER_SERVER).unwrap_err().to_string();
    assert!(
        err.contains("`servers.headers` uses ${input.cf_secret}"),
        "{err}"
    );

    // Another server's table doesn't apply.
    let text = REMOTE.replace("https://sign.example.com", "https://third.example.com");
    let cfg = with_user(&text, USER_SERVER).unwrap();
    let r = resolve_plain(&cfg, "codesign", &[]).unwrap();
    assert_eq!(remote_parts(&r).2, None);
    assert!(remote_parts(&r).3.is_empty());
}

#[test]
fn a_server_tables_header_names_are_checked() {
    for name in [
        "Authorization",
        "host",
        "CONTENT-LENGTH",
        "Content-Type",
        "Transfer-Encoding",
        "connection",
        "Accept",
        "idempotency-key",
    ] {
        let text = format!("[servers.\"https://s.test\".headers]\n\"{name}\" = \"x\"\n");
        let err = UserConfig::parse(&text, Path::new("u.toml"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("sets the"), "{name}: {err}");
        assert!(err.contains("[servers.\"https://s.test\"]"), "{err}");
    }
    for name in ["X Header", "", "X-Ä", "X:Y"] {
        let text = format!("[servers.\"https://s.test\".headers]\n\"{name}\" = \"x\"\n");
        let err = UserConfig::parse(&text, Path::new("u.toml"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("isn't one HTTP allows"), "{name:?}: {err}");
    }
    let err = UserConfig::parse(
        "[servers.\"https://s.test\"]\ntoken = \"${env.\"\n",
        Path::new("u.toml"),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("`token`"), "{err}");
    let err = UserConfig::parse(
        "[servers.\"https://s.test\"]\ntokn = \"x\"\n",
        Path::new("u.toml"),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("tokn"), "{err}");
    UserConfig::parse(
        "[servers.\"https://s.test\".headers]\n\"X-Custom_Header.1\" = \"x\"\n",
        Path::new("u.toml"),
    )
    .unwrap();
}

#[test]
fn a_remote_profile_has_no_agent() {
    let err = config(&format!("{REMOTE}session = \"agent\"\n"))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("the signing server holds the key; leave `session` out"),
        "{err}"
    );
}

// ---- Pacing ----

/// The pacing settings a profile's provider resolves to.
fn pacing_of(r: &Resolved) -> Pacing {
    match &r.provider {
        Provider::Certum { pacing, .. } | Provider::Azure { pacing, .. } => *pacing,
        other => panic!("{other:?}"),
    }
}

const CERTUM_PLAIN: &str = "[profiles.p]\nprovider = \"certum\"\nemail = \"e\"\nclient_id = \"i\"\n\
                            client_secret = \"s\"\notp = \"1\"\n";

const AZURE_PLAIN: &str = "[profiles.p]\nprovider = \"azure\"\nauth = \"azure-cli\"\n\
                           endpoint = \"https://eus.codesigning.azure.net\"\naccount = \"a\"\n\
                           certificate_profile = \"c\"\n";

#[test]
fn provider_pacing_is_read_for_certum_and_azure() {
    for base in [CERTUM_PLAIN, AZURE_PLAIN] {
        // Unwritten, the provider keeps its own.
        let cfg = config(base).unwrap();
        let r = resolve_plain(&cfg, "p", &[]).unwrap();
        assert_eq!(pacing_of(&r), Pacing::default());

        let text = format!(
            "{base}concurrent = 2\nretries = 5\nretry_wait = \"500ms\"\nmax_wait = \"2m\"\n"
        );
        let r = resolve_plain(&config(&text).unwrap(), "p", &[]).unwrap();
        assert_eq!(
            pacing_of(&r),
            Pacing {
                concurrent: Some(2),
                retries: Some(5),
                retry_wait: Some(Duration::from_millis(500)),
                max_wait: Some(Duration::from_secs(120)),
            }
        );
    }
}

#[test]
fn provider_pacing_can_come_from_the_user_file() {
    let cfg = with_user(CERTUM_PLAIN, "[profiles.p]\nconcurrent = 3\n").unwrap();
    let r = resolve_plain(&cfg, "p", &[]).unwrap();
    assert_eq!(pacing_of(&r).concurrent, Some(3));
}

#[test]
fn provider_pacing_is_for_certum_and_azure_only() {
    for (setting, value) in [
        ("retries", "2"),
        ("retry_wait", "\"1s\""),
        ("max_wait", "\"1s\""),
    ] {
        for (provider, base) in [
            ("file", "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n"),
            ("pkcs11", "[profiles.p]\nprovider = \"pkcs11\"\n"),
            (
                "remote",
                "[profiles.p]\nprovider = \"remote\"\nserver = \"https://s.test\"\n",
            ),
        ] {
            let err = with_user(
                &format!("{base}{setting} = {value}\n"),
                "[profiles.p]\nmodule = \"/m.so\"\n",
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains(&format!(
                    "`{setting}` is for the certum and azure providers, not {provider}"
                )),
                "{err}"
            );
        }
    }
}

#[test]
fn a_key_file_may_set_concurrent_but_a_token_may_not() {
    let file = "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n";
    let cfg = config(file).unwrap();
    let r = resolve_plain(&cfg, "p", &[]).unwrap();
    assert!(matches!(
        r.provider,
        Provider::File {
            concurrent: None,
            ..
        }
    ));
    let cfg = config(&format!("{file}concurrent = 3\n")).unwrap();
    let r = resolve_plain(&cfg, "p", &[]).unwrap();
    assert!(matches!(
        r.provider,
        Provider::File {
            concurrent: Some(3),
            ..
        }
    ));
    for (value, expected) in [
        ("0", "`concurrent` is 0; it must be 1 to 64"),
        ("65", "`concurrent` is 65; it must be 1 to 64"),
    ] {
        let err = config(&format!("{file}concurrent = {value}\n"))
            .unwrap_err()
            .to_string();
        assert!(err.contains(expected), "{err}");
    }

    let err = with_user(
        "[profiles.p]\nprovider = \"pkcs11\"\nconcurrent = 2\n",
        "[profiles.p]\nmodule = \"/m.so\"\n",
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("`concurrent` is for the certum, azure and file providers, not pkcs11: a token signs one at a time"),
        "{err}"
    );
    let err = config(
        "[profiles.p]\nprovider = \"remote\"\nserver = \"https://s.test\"\nconcurrent = 2\n",
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("`concurrent` is for the certum, azure and file providers, not remote"),
        "{err}"
    );
}

#[test]
fn provider_pacing_out_of_range_is_refused() {
    let cases = [
        ("concurrent = 0", "`concurrent` is 0; it must be 1 to 64"),
        ("concurrent = 65", "`concurrent` is 65; it must be 1 to 64"),
        (
            "retries = 11",
            "`retries` is 11; it counts every try, the first included, and can be at most 10",
        ),
        (
            "retry_wait = \"0s\"",
            "`retry_wait` is \"0s\"; it must be more than zero and at most 60 s",
        ),
        ("retry_wait = \"61s\"", "at most 60 s"),
        ("retry_wait = \"2m\"", "at most 60 s"),
        (
            "max_wait = \"0ms\"",
            "`max_wait` is \"0ms\"; it must be more than zero and at most 10 minutes",
        ),
        ("max_wait = \"11m\"", "at most 10 minutes"),
        (
            "max_wait = \"soon\"",
            "`max_wait` is \"soon\"; write a time such as \"500ms\", \"2s\" or \"1m\"",
        ),
        ("max_wait = \"5d\"", "write a time such as"),
        (
            "retry_wait = 2",
            "invalid type: integer `2`, expected a string",
        ),
        ("concurrent = -1", "concurrent"),
    ];
    for base in [CERTUM_PLAIN, AZURE_PLAIN] {
        for (setting, expected) in cases {
            let err = config(&format!("{base}{setting}\n"))
                .unwrap_err()
                .to_string();
            assert!(err.contains(expected), "{setting}: {err}");
        }
    }
    // The edges are allowed.
    for setting in [
        "concurrent = 1",
        "concurrent = 64",
        "retries = 1",
        "retries = 10",
        "retry_wait = \"1ms\"",
        "retry_wait = \"60s\"",
        "retry_wait = \"1m\"",
        "max_wait = \"10m\"",
        "max_wait = \"600s\"",
    ] {
        config(&format!("{CERTUM_PLAIN}{setting}\n")).unwrap();
    }
}

/// A certum profile's `batch` as resolved.
fn batch_of(r: &Resolved) -> Option<u32> {
    match &r.provider {
        Provider::Certum { batch, .. } => *batch,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_certum_profile_may_set_its_batch() {
    let r = resolve_plain(&config(CERTUM_PLAIN).unwrap(), "p", &[]).unwrap();
    assert_eq!(batch_of(&r), None, "unwritten, endorse's own default");
    for n in [1, 8, 64] {
        let text = format!("{CERTUM_PLAIN}batch = {n}\n");
        let r = resolve_plain(&config(&text).unwrap(), "p", &[]).unwrap();
        assert_eq!(batch_of(&r), Some(n));
    }
    // From the user's own file too, like the pacing settings.
    let cfg = with_user(CERTUM_PLAIN, "[profiles.p]\nbatch = 4\n").unwrap();
    assert_eq!(batch_of(&resolve_plain(&cfg, "p", &[]).unwrap()), Some(4));

    for (setting, expected) in [
        ("batch = 0", "`batch` is 0; it must be 1 to 64"),
        ("batch = 65", "`batch` is 65; it must be 1 to 64"),
        ("batch = -1", "batch"),
    ] {
        let err = config(&format!("{CERTUM_PLAIN}{setting}\n"))
            .unwrap_err()
            .to_string();
        assert!(err.contains(expected), "{setting}: {err}");
    }
}

#[test]
fn batch_is_for_certum_only() {
    for (provider, base) in [
        ("azure", AZURE_PLAIN),
        ("file", "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n"),
        ("pkcs11", "[profiles.p]\nprovider = \"pkcs11\"\n"),
        (
            "remote",
            "[profiles.p]\nprovider = \"remote\"\nserver = \"https://s.test\"\n",
        ),
    ] {
        let err = with_user(
            &format!("{base}batch = 2\n"),
            "[profiles.p]\nmodule = \"/m.so\"\n",
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(&format!(
                "`batch` is for the certum provider, not {provider}"
            )),
            "{err}"
        );
    }
}

#[test]
fn timestamp_pacing_is_read_and_checked() {
    let base = "[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n[profiles.p.timestamp]\n";
    let r = resolve_plain(&config(base).unwrap(), "p", &[]).unwrap();
    assert_eq!(
        (
            r.timestamp.concurrent,
            r.timestamp.retry_wait,
            r.timestamp.max_wait
        ),
        (None, None, None)
    );
    let text = format!("{base}concurrent = 1\nretry_wait = \"250ms\"\nmax_wait = \"45s\"\n");
    let r = resolve_plain(&config(&text).unwrap(), "p", &[]).unwrap();
    assert_eq!(r.timestamp.concurrent, Some(1));
    assert_eq!(r.timestamp.retry_wait, Some(Duration::from_millis(250)));
    assert_eq!(r.timestamp.max_wait, Some(Duration::from_secs(45)));

    // Any provider's timestamps can be paced, apart from the provider.
    let azure = format!("{AZURE_PLAIN}[profiles.p.timestamp]\nconcurrent = 3\n");
    let r = resolve_plain(&config(&azure).unwrap(), "p", &[]).unwrap();
    assert_eq!(r.timestamp.concurrent, Some(3));
    assert_eq!(pacing_of(&r), Pacing::default());

    for (setting, expected) in [
        (
            "concurrent = 0",
            "`timestamp.concurrent` is 0; it must be 1 to 64",
        ),
        ("concurrent = 100", "`timestamp.concurrent` is 100"),
        (
            "retries = 11",
            "`timestamp.retries` is 11; it counts every try",
        ),
        (
            "retry_wait = \"0s\"",
            "`timestamp.retry_wait` is \"0s\"; it must be more than zero and at most 60 s",
        ),
        (
            "max_wait = \"1h\"",
            "`timestamp.max_wait` is \"1h\"; it must be more than zero and at most 10 minutes",
        ),
        (
            "max_wait = \"30\"",
            "`timestamp.max_wait` is \"30\"; it must be more than zero and at most 10 minutes",
        ),
        ("max_wait = \"x\"", "write a time such as"),
    ] {
        let err = config(&format!("{base}{setting}\n"))
            .unwrap_err()
            .to_string();
        assert!(err.contains(expected), "{setting}: {err}");
    }
}

#[test]
fn durations_read_as_the_agent_reads_them() {
    for (text, expected) in [
        ("500ms", Duration::from_millis(500)),
        ("30s", Duration::from_secs(30)),
        ("15m", Duration::from_secs(900)),
        ("15", Duration::from_secs(900)),
        ("2h", Duration::from_secs(7200)),
        (" 2s ", Duration::from_secs(2)),
        ("0s", Duration::ZERO),
    ] {
        assert_eq!(parse_duration(text), Ok(expected), "{text:?}");
    }
    for bad in ["", "5d", "m", "-1m", "1.5s", "s5", "99999999999999999999h"] {
        assert!(parse_duration(bad).is_err(), "{bad:?}");
    }
}

/// The pieces of `message` that were marked as written.
fn marked_pieces(message: &str) -> Vec<String> {
    endorse_core::mark::parts(message)
        .filter_map(|p| match p {
            endorse_core::mark::Part::Written(t) => Some(t.to_string()),
            endorse_core::mark::Part::Other(_) => None,
        })
        .collect()
}

#[test]
fn an_error_reading_the_file_is_marked_whole_but_for_its_path() {
    let err = config("default = \"guess\"\n[profiles.p]\nprovider = \"file\"\nkey = \"k\"\n")
        .unwrap_err();
    let shown = err.to_string();
    assert_eq!(
        shown,
        "/project/endorse.toml: `default` names \"guess\", which isn't a profile or a flow"
    );
    // The path, which the run was given, is outside the marks.
    assert!(err.marked().starts_with("/project/endorse.toml"));
    assert_eq!(
        marked_pieces(err.marked()),
        [": `default` names \"guess\", which isn't a profile or a flow"]
    );
    // So are the user file's path, and a typo's line.
    let err = with_user(SAMPLE, "[profiles.release]\nprovider = \"guess\"\n").unwrap_err();
    assert!(err.marked().starts_with("/project/endorse.toml"), "{err}");
    assert!(
        err.marked()
            .contains("/home/me/.config/endorse/config.toml")
    );
    assert!(
        !marked_pieces(err.marked())
            .concat()
            .contains("/home/me/.config/endorse/config.toml"),
        "{err}"
    );
    let err = UserConfig::parse("guess = 1\n", Path::new("/home/me/u.toml")).unwrap_err();
    assert!(err.marked().starts_with("/home/me/u.toml"));
    assert!(marked_pieces(err.marked()).concat().contains("guess"));
}

#[test]
fn an_error_resolving_marks_the_files_text_only() {
    let cfg = config(&format!(
        "[profiles.guess]\nprovider = \"file\"\nkey = \"${{env.KEY_VAR}}\"\n{}",
        "password = \"${input.pw}\"\n[profiles.guess.inputs.pw]\nenv = \"PW_VAR\"\n"
    ))
    .unwrap();
    let err = resolve_plain(&cfg, "guess", &[]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "/project/endorse.toml: profile \"guess\": missing values: set KEY_VAR; input \"pw\": \
         set PW_VAR"
    );
    let pieces = marked_pieces(err.marked());
    for piece in ["guess", "KEY_VAR", "pw", "PW_VAR"] {
        assert!(pieces.iter().any(|p| p == piece), "{piece}: {pieces:?}");
    }
    assert!(!pieces.iter().any(|p| p.contains("missing values")));
}

#[test]
fn a_resolved_profile_keeps_its_settings_as_written() {
    let cfg = config(
        "[profiles.p]\nprovider = \"file\"\nkey = \"${env.KEY_VAR}\"\ncert = \"chain.pem\"\n\
         description = \"My App\"\n[profiles.p.timestamp]\nurls = [\"http://ts.example\"]\n",
    )
    .unwrap();
    let r = resolve_plain(&cfg, "p", &[("KEY_VAR", "k.pfx")]).unwrap();
    let w = &r.written;
    let joined = Path::new("/project")
        .join("chain.pem")
        .display()
        .to_string();
    for plain in ["p", "chain.pem", &joined, "My App", "http://ts.example"] {
        assert!(w.plain.iter().any(|p| p == plain), "{plain}: {w:?}");
    }
    // The key's path is shown as the placeholder it was written as.
    let used = Path::new("/project").join("k.pfx").display().to_string();
    let (_, shown) = w.filled.iter().find(|(u, _)| *u == used).unwrap();
    assert_eq!(marked_pieces(shown), ["${env.KEY_VAR}"]);
    // Nothing filled in is among the plain text.
    assert!(!w.plain.iter().any(|p| p.contains("k.pfx")), "{w:?}");
}
