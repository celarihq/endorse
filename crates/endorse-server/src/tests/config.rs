use std::path::Path;

use super::*;
use crate::config::Settings;

const PATH: &str = "/srv/endorse-server.toml";

/// The test configuration with `from` replaced by `to`, which must occur.
fn changed(from: &str, to: &str) -> String {
    let text = config_text();
    assert!(text.contains(from), "{from}");
    text.replacen(from, to, 1)
}

fn parse(text: &str) -> Result<Settings, Error> {
    Settings::parse(text, Path::new(PATH))
}

/// The error for `text`, which must start with the file's path and hold
/// `expected`.
fn refused(text: &str, expected: &str) {
    let err = parse(text).err().expect("refused").to_string();
    assert!(err.starts_with(&format!("{PATH}: ")), "{err}");
    assert!(err.contains(expected), "expected {expected:?} in: {err}");
    // toml's own errors show the line they are about beneath them.
    if !err.contains("TOML parse error") {
        assert!(!err.contains('\n'), "one line: {err}");
    }
}

#[test]
fn a_good_file_loads_and_starts() {
    let settings = parse(&config_text()).unwrap();
    assert_eq!(settings.url, "https://sign.example.com");
    assert_eq!(settings.log, Path::new("/srv").join("audit.jsonl"));
    assert_eq!(
        settings.listen,
        [Listen {
            address: "127.0.0.1:8080".parse().unwrap(),
            trusted_proxy: Some("10.0.0.1".parse().unwrap()),
            client_address_header: None,
        }]
    );
    let workload = &settings.workloads["release-ci"];
    assert_eq!(workload.issuer, "test");
    // An integer is kept as its decimal text.
    assert!(
        workload
            .claims
            .contains(&("repository_id".into(), "812345678".into()))
    );
    assert_eq!(
        settings.groups_of["release-ci"],
        BTreeSet::from(["release".to_string()])
    );

    let setup = Setup::new("good-file");
    let server = setup.start(&config_text()).unwrap();
    assert_eq!(server.listeners(), settings.listen.as_slice());
    let notes = setup.notes.lock().unwrap().clone();
    for key in ["ec", "mini", "rsa"] {
        assert!(
            notes.contains(&format!("opened the key of profile \"{key}\"")),
            "{notes:?}"
        );
    }
}

#[test]
fn the_server_table_is_checked() {
    refused(
        &changed(
            "url = \"https://sign.example.com\"",
            "url = \"http://sign.example.com\"",
        ),
        "[server]: `url` is \"http://sign.example.com\"; it must start with https://",
    );
    refused(
        &changed(
            "url = \"https://sign.example.com\"",
            "url = \"https://sign.example.com/\"",
        ),
        "[server]: `url` is \"https://sign.example.com/\"; leave out the slash at the end",
    );
    refused(
        &changed("log = \"audit.jsonl\"", "log = \"\""),
        "[server]: `log` is empty",
    );
    refused(
        &changed("log = \"audit.jsonl\"\n", ""),
        "missing field `log`",
    );
    refused(
        &changed("log = \"audit.jsonl\"\n", "log = \"a\"\nport = 1\n"),
        "unknown field `port`",
    );
}

#[test]
fn the_servers_own_limit_is_checked() {
    assert_eq!(parse(&config_text()).unwrap().concurrent, 16);
    let with = |n: &str| {
        changed(
            "log = \"audit.jsonl\"\n",
            &format!("log = \"audit.jsonl\"\nconcurrent = {n}\n"),
        )
    };
    for n in [1, 40, 256] {
        assert_eq!(parse(&with(&n.to_string())).unwrap().concurrent, n);
    }
    for n in ["0", "257", "-1"] {
        refused(
            &with(n),
            &format!(
                "[server]: `concurrent` is {n}; it must be 1 to 256, the signatures in progress \
                 at once across all keys"
            ),
        );
    }
    refused(&with("\"4\""), "invalid type");
}

#[test]
fn the_logs_name_is_checked() {
    assert_eq!(parse(&config_text()).unwrap().log_name, None);
    let with = |name: &str| {
        changed(
            "log = \"audit.jsonl\"\n",
            &format!("log = \"audit.jsonl\"\nlog_name = \"{name}\"\n"),
        )
    };
    for name in ["audit.example.org", "example.org/log", &"a".repeat(128)] {
        assert_eq!(parse(&with(name)).unwrap().log_name.as_deref(), Some(name));
    }
    for (name, shown) in [
        ("", "\"\""),
        ("sign example", "\"sign example\""),
        ("sign+example", "\"sign+example\""),
        ("sign\\texample", "\"sign\\texample\""),
        ("sign\\nexample", "\"sign\\nexample\""),
    ] {
        refused(
            &with(name),
            &format!(
                "[server]: `log_name` can't name the log: {shown} can't be a key's name: it must \
                 be one or more characters with no spaces and no +"
            ),
        );
    }
    // 128 characters, but too many bytes for an ML-DSA-44 key's name.
    refused(
        &with(&"é".repeat(128)),
        "[server]: `log_name` can't name the log: the key's name is 256 bytes, but an ML-DSA-44 \
         key's name is at most 255",
    );
    refused(
        &with(&"a".repeat(129)),
        "[server]: `log_name` is 129 characters long; it must be at most 128",
    );
    refused(
        &changed(
            "log = \"audit.jsonl\"\n",
            "log = \"audit.jsonl\"\nlog_name = 1\n",
        ),
        "invalid type",
    );
}

#[test]
fn listeners_are_checked() {
    let listen = "[[listen]]\naddress = \"127.0.0.1:8080\"\ntls = \"off\"\n\
                  trusted_proxy = \"10.0.0.1\"\n";
    refused(&changed(listen, ""), "there's no [[listen]]");
    refused(
        &changed("address = \"127.0.0.1:8080\"", "address = \"localhost\""),
        "[[listen]] number 1: `address` is \"localhost\", which isn't a socket address",
    );
    refused(
        &changed("tls = \"off\"\n", ""),
        "[[listen]] number 1: `tls` is missing; this version serves plain HTTP behind a proxy \
         that ends TLS, so write tls = \"off\"",
    );
    refused(
        &changed("tls = \"off\"", "tls = \"on\""),
        "[[listen]] number 1: `tls` is \"on\"; this version serves only plain HTTP",
    );
    refused(
        &changed(
            "trusted_proxy = \"10.0.0.1\"",
            "trusted_proxy = \"10.0.0.0/8\"",
        ),
        "[[listen]] number 1: `trusted_proxy` is \"10.0.0.0/8\", which isn't an IP address",
    );
    // A second listener is numbered.
    refused(
        &changed(
            listen,
            &format!("{listen}[[listen]]\naddress = \"[::1]:9\"\n"),
        ),
        "[[listen]] number 2: `tls` is missing",
    );
}

#[test]
fn a_client_address_header_needs_a_trusted_proxy() {
    let proxy = "trusted_proxy = \"10.0.0.1\"\n";
    let with_header =
        |name: &str| changed(proxy, &format!("{proxy}client_address_header = {name}\n"));
    let settings = parse(&with_header("\"CF-Connecting-IP\"")).unwrap();
    assert_eq!(
        settings.listen[0].client_address_header.as_deref(),
        Some("cf-connecting-ip")
    );
    refused(
        &changed(proxy, "client_address_header = \"CF-Connecting-IP\"\n"),
        "[[listen]] number 1: `client_address_header` is set but `trusted_proxy` isn't; the \
         header is taken only from the proxy named there, so name it",
    );
    refused(
        &with_header("\"CF Connecting IP\""),
        "[[listen]] number 1: `client_address_header` is \"CF Connecting IP\", which isn't a \
         header's name",
    );
}

#[test]
fn issuers_and_workloads_are_checked() {
    refused(
        &changed(
            &format!("url = \"{ISSUER}\""),
            "url = \"http://issuer.example\"",
        ),
        "[issuers.test]: `url` is \"http://issuer.example\"; it must start with https://",
    );
    refused(
        &changed("issuer = \"test\"", "issuer = \"github\""),
        "[workloads.release-ci]: `issuer` is \"github\", which isn't an issuer; defined: test",
    );
    refused(
        &changed(
            "claims = { repository_id = 812345678, ref = \"refs/tags/v*\", environment = \
             \"release\" }",
            "claims = {}",
        ),
        "[workloads.release-ci]: `claims` is empty",
    );
    refused(
        &changed("repository_id = 812345678", "repository_id = true"),
        "expected a string or an integer",
    );
}

#[test]
fn a_github_workload_must_name_its_repository_by_number() {
    let github = changed(
        &format!("url = \"{ISSUER}\""),
        "url = \"https://token.actions.githubusercontent.com\"",
    );
    let claims = "claims = { repository_id = 812345678, ref = \"refs/tags/v*\", environment = \
                  \"release\" }";
    assert!(parse(&github).is_ok());
    let expected = "[workloads.release-ci]: a GitHub Actions workload must match \
                    `repository_id` or `repository_owner_id` exactly, with no *";
    for bad in [
        "claims = { repository = \"example/app\" }",
        "claims = { repository_id = \"8123*\" }",
        "claims = { repository_owner = \"example\", ref = \"refs/tags/v*\" }",
    ] {
        refused(&github.replace(claims, bad), expected);
    }
    for good in [
        "claims = { repository_owner_id = 1234567 }\nany_repository = true",
        "claims = { repository_owner_id = \"1234567\", repository = \"example/*\" }\n\
         any_repository = true",
    ] {
        assert!(parse(&github.replace(claims, good)).is_ok(), "{good}");
    }
    // Another issuer isn't held to it.
    assert!(
        parse(&changed(
            claims,
            "claims = { repository = \"example/app\" }"
        ))
        .is_ok()
    );
}

#[test]
fn every_github_issuer_is_held_to_the_github_rules() {
    let claims = "claims = { repository_id = 812345678, ref = \"refs/tags/v*\", environment = \
                  \"release\" }";
    let issuer = format!("url = \"{ISSUER}\"");
    let expected = "[workloads.release-ci]: a GitHub Actions workload must match \
                    `repository_id` or `repository_owner_id` exactly, with no *";
    for github in [
        // An enterprise's own issuer under GitHub's.
        changed(
            &issuer,
            "url = \"https://token.actions.githubusercontent.com/example-enterprise\"",
        ),
        // GitHub Enterprise Server's, which says what it is.
        changed(
            &issuer,
            "url = \"https://github.example.com/_services/token\"\nkind = \"github\"",
        ),
    ] {
        assert!(parse(&github).is_ok());
        refused(
            &github.replace(claims, "claims = { repository = \"example/app\" }"),
            expected,
        );
    }
    // A URL that only starts the same isn't GitHub's.
    assert!(
        parse(
            &changed(
                &issuer,
                "url = \"https://token.actions.githubusercontent.com.example\""
            )
            .replace(claims, "claims = { repository = \"example/app\" }")
        )
        .is_ok()
    );
    refused(
        &changed(&issuer, &format!("{issuer}\nkind = \"gitlab\"")),
        "[issuers.test]: `kind` is \"gitlab\"; the only kind there is yet is \"github\", for \
         GitHub Enterprise Server's issuer",
    );
}

#[test]
fn a_github_workload_for_every_repository_of_an_owner_says_so() {
    let github = changed(
        &format!("url = \"{ISSUER}\""),
        "url = \"https://token.actions.githubusercontent.com\"",
    );
    let claims = "claims = { repository_id = 812345678, ref = \"refs/tags/v*\", environment = \
                  \"release\" }";
    let owner = "claims = { repository_owner_id = 1234567, environment = \"release\" }";
    refused(
        &github.replace(claims, owner),
        "[workloads.release-ci]: this workload matches `repository_owner_id` but not \
         `repository_id`, so it matches every repository of that owner, and any of them can set \
         the other claims (an environment, a ref) to what it asks for; match `repository_id` \
         too, or if every repository of the owner is meant, add any_repository = true",
    );
    // A repository_id with a * doesn't pin one either.
    refused(
        &github.replace(
            claims,
            "claims = { repository_owner_id = 1234567, repository_id = \"8123*\" }",
        ),
        "matches every repository of that owner",
    );
    refused(
        &github.replace(claims, &format!("{owner}\nany_repository = false")),
        "matches every repository of that owner",
    );
    assert!(parse(&github.replace(claims, &format!("{owner}\nany_repository = true"))).is_ok());
    refused(
        &github.replace(claims, &format!("{claims}\nany_repository = true")),
        "[workloads.release-ci]: `any_repository = true` is for a workload that matches every \
         repository of an owner, but this one matches `repository_id` exactly; leave it out",
    );
    // It means nothing for another issuer.
    refused(
        &changed(claims, &format!("{claims}\nany_repository = true")),
        "[workloads.release-ci]: `any_repository` is only for a workload of a GitHub Actions \
         issuer, and \"test\" isn't one",
    );
}

#[test]
fn groups_and_policies_are_checked() {
    refused(
        &format!("{}[groups.release-ci]\nmembers = []\n", config_text()),
        "[groups.release-ci]: \"release-ci\" is the name of both a workload and a group",
    );
    refused(
        &changed("members = [\"release-ci\"]", "members = [\"nobody\"]"),
        "[groups.release]: `members` lists \"nobody\", which isn't a workload or a group",
    );
    refused(
        &changed(
            "members = [\"release-ci\"]",
            "members = [\"release-ci\", \"outer\"]\n[groups.outer]\nmembers = [\"release\"]",
        ),
        "the groups contain each other in a circle (outer → release → outer)",
    );
    refused(
        &changed(
            "members = [\"release-ci\"]",
            "members = [\"release-ci\"]\npolicy = \"careful\"",
        ),
        "[groups.release]: `policy` is \"careful\", which isn't a policy; defined: none",
    );
    refused(
        &changed(
            "description = \"My App\"",
            "description = \"My App\"\npolicy = \"careful\"",
        ),
        "[profiles.rsa]: `policy` is \"careful\", which isn't a policy",
    );
    refused(
        &changed(
            "description = \"My App\"",
            "description = \"My App\"\npolicy = 1",
        ),
        "[profiles.rsa]: `policy` is 1; it must be the name of a policy",
    );
    refused(
        &format!("{}[policies.careful]\nworkloads = \"ask\"\n", config_text()),
        "[policies.careful]: `workloads` is \"ask\"; use \"allow\" (the default), \"deny\" or \
         \"approve\"",
    );
    refused(
        &format!("{}[policies.careful]\napprovers = 2\n", config_text()),
        "unknown field `approvers`",
    );
    let nested = changed(
        "members = [\"release-ci\"]",
        "members = [\"inner\"]\npolicy = \"careful\"\n[groups.inner]\nmembers = [\"release-ci\"]\n\
         [policies.careful]\nworkloads = \"deny\"",
    );
    let settings = parse(&nested).unwrap();
    assert_eq!(
        settings.groups_of["release-ci"],
        BTreeSet::from(["inner".to_string(), "release".to_string()])
    );
    assert_eq!(settings.group_policies["release"], Strictness::Deny);
}

#[test]
fn grants_are_checked() {
    refused(
        &changed("who = [\"release\"]", "who = [\"nobody\"]"),
        "[[allow]] number 1: `who` lists \"nobody\", which isn't a workload or a group",
    );
    refused(
        &changed(
            "keys = [\"rsa\", \"ec\", \"mini\"]",
            "keys = [\"rsa\", \"other\"]",
        ),
        "[[allow]] number 1: `keys` lists \"other\", which isn't a profile; defined: ec, mini, rsa",
    );
    refused(
        &changed(
            "keys = [\"rsa\", \"ec\", \"mini\"]",
            "keys = [\"rsa\"]\ncan = [\"sign\", \"approve\"]",
        ),
        "[[allow]] number 1: `can` lists \"approve\", which isn't supported yet",
    );
    refused(
        &changed("who = [\"release\"]", "who = []"),
        "[[allow]] number 1: `who` and `keys` must each name at least one",
    );
    let text = changed(
        "keys = [\"rsa\", \"ec\", \"mini\"]",
        "keys = [\"rsa\"]\ncan = [\"sign\"]",
    );
    let settings = parse(&text).unwrap();
    assert_eq!(settings.granted_keys, BTreeSet::from(["rsa".to_string()]));
}

#[test]
fn settings_this_version_doesnt_have_are_refused() {
    refused(
        &format!("{}[flows]\nall = [\"rsa\", \"ec\"]\n", config_text()),
        "unknown field `flows`",
    );
    refused(
        &format!("default = \"rsa\"\n{}", config_text()),
        "unknown field `default`",
    );
    refused(
        &changed("tls = \"off\"", "tls = \"off\"\ncert = \"tls.pem\""),
        "unknown field `cert`",
    );
    // A syntax error has its line.
    let err = parse("[server\nurl = 1\n").err().unwrap().to_string();
    assert!(err.contains("line 1"), "{err}");
}

#[test]
fn profiles_are_read_as_trusted_but_not_for_the_agent() {
    // An input `command`, which a project's file may not have.
    let command = if cfg!(windows) {
        r#"["cmd", "/C", "echo x"]"#
    } else {
        r#"["sh", "-c", "echo x"]"#
    };
    let text = format!(
        "{}[profiles.other]\nprovider = \"file\"\nkey = \"k.pem\"\npassword = \"${{input.pw}}\"\n\
         [profiles.other.inputs.pw]\ncommand = {command}\n",
        config_text()
    );
    assert!(parse(&text).is_ok());

    refused(
        &changed(
            "description = \"My App\"",
            "description = \"My App\"\nsession = \"agent\"",
        ),
        "[profiles.rsa]: `session = \"agent\"` hands the key to an agent, but the server holds \
         its keys itself",
    );
    // endorse.toml's own checks still apply.
    refused(
        &changed("format = \"minisign\"", "format = \"other\""),
        "profile \"mini\": `format` is \"other\"",
    );
}

#[test]
fn a_profile_no_grant_names_is_left_unopened() {
    let setup = Setup::new("unopened");
    let text = format!(
        "{}[profiles.missing]\nprovider = \"file\"\nkey = 'no-such-key.pem'\n",
        config_text()
    );
    let server = setup.start(&text).unwrap();
    let who = principal(&server);
    let names: Vec<String> = server.keys(&who).into_iter().map(|k| k.name).collect();
    assert_eq!(names, ["ec", "mini", "rsa"]);

    // Granted, it can't be opened, and the error names it.
    drop(server);
    let text = text.replace(
        "keys = [\"rsa\", \"ec\", \"mini\"]",
        "keys = [\"rsa\", \"missing\"]",
    );
    let err = setup.start(&text).err().unwrap().to_string();
    assert!(
        err.contains("can't open the key of profile \"missing\""),
        "{err}"
    );
}

#[test]
fn a_profile_may_not_sign_through_another_server() {
    refused(
        &changed(
            "description = \"My App\"",
            "description = \"My App\"\n\n[profiles.far]\nprovider = \"remote\"\nserver = \"https://other.example\"",
        ),
        "[profiles.far]: `provider = \"remote\"` signs through another server",
    );
}

#[test]
fn a_profile_may_not_set_timestamp() {
    refused(
        &changed(
            "description = \"My App\"",
            "description = \"My App\"\ntimestamp = false",
        ),
        "[profiles.rsa]: the server doesn't use `timestamp`, so leave it out: the client \
         timestamps its signatures",
    );
    refused(
        &changed(
            "description = \"My App\"",
            "description = \"My App\"\n[profiles.rsa.timestamp]\nurls = [\"http://t.test\"]",
        ),
        "[profiles.rsa]: the server doesn't use `timestamp`",
    );
}

#[test]
fn a_cloud_key_may_be_paced_but_not_its_timestamps() {
    use endorse_config::{Environment, Pacing, Provider};

    let paced = changed(
        "description = \"My App\"",
        "description = \"My App\"\n\n[profiles.certum]\nprovider = \"certum\"\nemail = \"e\"\n\
         client_id = \"i\"\nclient_secret = \"s\"\nseed = \"GEZA\"\nconcurrent = 2\nretries = 4\n\
         retry_wait = \"2s\"\nmax_wait = \"1m\"\n\n[profiles.azure]\nprovider = \"azure\"\n\
         auth = \"azure-cli\"\nendpoint = \"https://eus.codesigning.azure.net\"\naccount = \"a\"\n\
         certificate_profile = \"c\"\nconcurrent = 8\n",
    );
    let settings = parse(&paced).unwrap();
    let overrides = std::collections::BTreeMap::new();
    let env = Environment {
        note: &|_, _| {},
        var: &|_| None,
        interactive: false,
        prompter: None,
        overrides: &overrides,
    };
    let resolve = |name: &str| {
        let profile = settings.profiles.profile(Some(name)).unwrap();
        profile.resolve_key(&env).unwrap().provider
    };
    let Provider::Certum { pacing, .. } = resolve("certum") else {
        panic!("not certum");
    };
    assert_eq!(
        pacing,
        Pacing {
            concurrent: Some(2),
            retries: Some(4),
            retry_wait: Some(std::time::Duration::from_secs(2)),
            max_wait: Some(std::time::Duration::from_secs(60)),
        }
    );
    let Provider::Azure { pacing, .. } = resolve("azure") else {
        panic!("not azure");
    };
    assert_eq!(pacing.concurrent, Some(8));

    // As in endorse.toml, only for the providers they pace; a key file
    // takes `concurrent` alone.
    refused(
        &changed(
            "description = \"My App\"",
            "description = \"My App\"\nretries = 2",
        ),
        "profile \"rsa\": `retries` is for the certum and azure providers, not file",
    );
    assert!(
        parse(&changed(
            "description = \"My App\"",
            "description = \"My App\"\nconcurrent = 2",
        ))
        .is_ok()
    );
    // The timestamp table's are the client's, as the rest of it is.
    refused(
        &changed(
            "description = \"My App\"",
            "description = \"My App\"\n[profiles.rsa.timestamp]\nconcurrent = 2",
        ),
        "[profiles.rsa]: the server doesn't use `timestamp`",
    );
}

#[test]
fn a_profile_may_not_set_if_signed() {
    refused(
        &changed(
            "description = \"My App\"",
            "description = \"My App\"\nif_signed = \"skip\"",
        ),
        "[profiles.rsa]: the server doesn't use `if_signed`, so leave it out: what to do with a \
         signed file is the client's to decide",
    );
}

#[test]
fn anchors_are_files_of_their_own() {
    let with = |anchors: &str| format!("{}\n{anchors}", config_text());
    let anchor = |path: &str| format!("[[anchors]]\ntype = \"file\"\npath = \"{path}\"\n");

    let settings = parse(&with(&format!(
        "{}{}",
        anchor("/mnt/backup/endorse.checkpoint"),
        anchor("copies/endorse.checkpoint")
    )))
    .unwrap();
    assert_eq!(
        settings.anchors,
        [
            // A path from the root stays as it is.
            Path::new("/mnt/backup/endorse.checkpoint").to_path_buf(),
            Path::new("/srv").join("copies/endorse.checkpoint"),
        ]
    );
    assert!(parse(&config_text()).unwrap().anchors.is_empty());

    refused(
        &with("[[anchors]]\ntype = \"s3\"\npath = \"x\"\n"),
        "[[anchors]] number 1: `type` is \"s3\"; only \"file\" is supported yet",
    );
    for anchors in ["[[anchors]]\ntype = \"file\"\n".to_string(), anchor("")] {
        refused(
            &with(&anchors),
            "[[anchors]] number 1: `path` is missing or empty",
        );
    }
    refused(
        &with(&format!(
            "{}{}",
            anchor("a.checkpoint"),
            anchor("a.checkpoint")
        )),
        "[[anchors]] number 2: `path` is /srv",
    );
    for (path, what) in [
        ("audit.jsonl", "the audit log itself"),
        ("audit.jsonl.checkpoint", "the log's own checkpoint file"),
        ("audit.jsonl.key", "the log's key file"),
    ] {
        refused(&with(&anchor(path)), &format!("which is {what}"));
    }
    refused(
        &with("[[anchors]]\ntype = \"file\"\npath = \"x\"\nfsync = true\n"),
        "unknown field `fsync`",
    );
}

#[test]
fn an_anchor_is_found_to_be_the_log_by_any_spelling() {
    // Real folders, which the check resolves.
    let dir = TempDir::new("anchor-spellings");
    std::fs::create_dir_all(dir.0.join("sub")).unwrap();
    let path = dir.0.join("endorse-server.toml");
    let with = |anchors: &str| format!("{}\n{anchors}", config_text());
    let anchor = |path: &str| format!("[[anchors]]\ntype = \"file\"\npath = \"{path}\"\n");
    let refused_here = |text: &str, expected: &str| {
        let err = Settings::parse(text, &path)
            .err()
            .expect("refused")
            .to_string();
        assert!(err.contains(expected), "expected {expected:?} in: {err}");
    };
    for (spelling, what) in [
        ("sub/../audit.jsonl", "the audit log itself"),
        (
            "./sub/../audit.jsonl.checkpoint",
            "the log's own checkpoint file",
        ),
        ("sub/./../audit.jsonl.key", "the log's key file"),
    ] {
        refused_here(&with(&anchor(spelling)), &format!("which is {what}"));
    }
    refused_here(
        &with(&format!(
            "{}{}",
            anchor("a.checkpoint"),
            anchor("sub/../a.checkpoint")
        )),
        "[[anchors]] number 2: `path` is",
    );
    // A file of its own in the folder below is fine, and kept as written.
    let settings = Settings::parse(&with(&anchor("sub/audit.jsonl")), &path).unwrap();
    assert_eq!(settings.anchors, [dir.0.join("sub/audit.jsonl")]);
}

#[test]
fn a_profile_may_not_set_trusted_comment() {
    refused(
        &changed(
            "format = \"minisign\"",
            "format = \"minisign\"\ntrusted_comment = \"release\"",
        ),
        "[profiles.mini]: the server doesn't use `trusted_comment`, so leave it out",
    );
}
