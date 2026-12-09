//! Profiles for endorse.
//!
//! A project keeps an `endorse.toml` saying how it signs: where the key
//! comes from, which inputs (PINs, passwords) it needs and where they come
//! from, and how to timestamp. The file holds no secrets; values come from
//! the environment or, at a terminal outside CI, a prompt.
//!
//! ```toml
//! default = "release"
//!
//! [profiles.release]
//! provider = "file"
//! key = "keys/signer.pfx"
//! password = "${input.pfx_password}"
//!
//! [profiles.release.inputs.pfx_password]
//! env = "SIGN_PFX_PASSWORD"
//! prompt = "Password for signer.pfx"
//! secret = true
//! ```
//!
//! A flow names a list of profiles that one run signs with, in order:
//! `[flows]` with `release = ["codesign", "updates"]`. A flow's name can be
//! used wherever a profile's can, `default` included, and the order of its
//! profiles is checked ([`check_flow`]) when the file is read. Flows go in
//! the project's file only.
//!
//! A project's file may be read in a job that holds signing credentials
//! while the repository's content isn't trusted, so it mustn't be able to
//! make endorse run a program or load code, send a credential to a server
//! of its choosing, or write an environment variable into a signature or a
//! timestamp request. It may not give an input a `command`, set `module`
//! or `env`, set a Certum `endpoint` or an Azure `endpoint` that isn't
//! Microsoft's service, or use placeholders in `description`, `url`,
//! `trusted_comment` or `timestamp.urls`, or have a `[servers]` table. A
//! file it names (`key`, `cert`, `public_key`) must be a relative path with
//! no placeholders, or one placeholder and nothing else, since Windows
//! opens a network path by logging in to its host.
//! Those belong in the user's own file ([`UserConfig`]). Every such rule is
//! in one function, `check_project_file`, apart from the Azure endpoint,
//! which is checked again once its placeholders are filled.
//!
//! A project's file may name a signing server (`provider = "remote"`,
//! `server = "https://…"`), since nothing secret follows the name there: a
//! token or header for a server comes only from the user's own
//! `[servers."URL"]`, and GitHub Actions' ID token is made out to the URL
//! the profile names, so a file that points elsewhere gets a token only that
//! other server could use.

mod model;
mod template;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use endorse_core::DigestAlgorithm;
use endorse_core::mark::written;
use zeroize::Zeroizing;

use model::{
    FileModel, InputModel, KeyModel, ModuleModel, ProfileModel, ServerModel, TimestampModel,
};
use template::Part;

/// The file looked for in the current folder and those above it.
pub const FILE_NAME: &str = "endorse.toml";

/// Providers this version understands.
const PROVIDERS: &[&str] = &["file", "pkcs11", "certum", "azure", "remote"];

/// Headers endorse sets itself on a signing server's requests, so a
/// `[servers]` table may not.
const OWN_HEADERS: &[&str] = &[
    "Authorization",
    "Host",
    "Content-Length",
    "Content-Type",
    "Transfer-Encoding",
    "Connection",
    "Accept",
    "Idempotency-Key",
];

/// The timestamp server a provider's profiles use by default, if it has
/// one: Certum's for `certum`, and for `azure` the one Microsoft's
/// documentation for Artifact Signing recommends. The others use the
/// built-in server ([`endorse_core::timestamp::DEFAULT_SERVERS`]).
fn provider_timestamp_server(provider: &str) -> Option<&'static str> {
    match provider {
        "certum" => Some("http://time.certum.pl"),
        "azure" => Some("http://timestamp.acs.microsoft.com"),
        _ => None,
    }
}

/// A problem with the configuration, worded for the person reading it.
///
/// The text a file wrote is marked in it ([`endorse_core::mark`]), so that
/// a program printing [`marked`](Error::marked) through
/// `endorse_keys::redact` shows it as written. [`Display`](fmt::Display)
/// gives the same message without the marks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    /// The message, with the files' own text between marks: for a message
    /// that is printed through `endorse_keys::redact`, and nothing else.
    pub fn marked(&self) -> &str {
        &self.0
    }

    /// This error with all of its message marked, apart from each of `keep`
    /// (the paths of the files, which the run was given, not the files'
    /// text): for an error from reading and checking a file, which is made
    /// of the file's text and fixed words alone.
    fn written_but(self, keep: &[String]) -> Self {
        let mut out = String::new();
        let mut from = 0;
        let mut at = 0;
        let text = self.0.as_str();
        while at < text.len() {
            let found = keep
                .iter()
                .filter(|k| !k.is_empty() && text[at..].starts_with(k.as_str()))
                .max_by_key(|k| k.len());
            match found {
                Some(k) => {
                    out.push_str(&written(&text[from..at]));
                    out.push_str(k);
                    at += k.len();
                    from = at;
                }
                None => at += text[at..].chars().next().map_or(1, char::len_utf8),
            }
        }
        out.push_str(&written(&text[from..]));
        Self(out)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&endorse_core::mark::plain(&self.0))
    }
}

impl std::error::Error for Error {}

/// Each of `names` marked, joined by ", ".
fn written_list<'n>(names: impl IntoIterator<Item = &'n str>) -> String {
    names
        .into_iter()
        .map(written)
        .collect::<Vec<_>>()
        .join(", ")
}

/// A user's own file, outside any project: per-machine settings that
/// override single settings of the same-named profile in every project.
///
/// It's the only place for what a project's file may not set: an input's
/// `command`, a PKCS#11 `module` and its `env`, a Certum `endpoint`, an
/// Azure `endpoint` other than Microsoft's service, and placeholders in
/// `description`, `url`, `trusted_comment` and `timestamp.urls`. Nothing
/// in it is restricted.
///
/// ```toml
/// [profiles.certum]
/// seed = "${input.seed}"
///
/// [profiles.certum.inputs.seed]
/// command = ["op", "read", "op://Private/Certum/seed"]
/// secret = true
///
/// [profiles.yubikey]
/// module.windows = "C:/Program Files/Yubico/Yubico PIV Tool/bin/libykcs11.dll"
/// ```
///
/// It also holds what to send each signing server a profile names: a
/// `token`, and `headers` for a proxy in front of it. They go only to the
/// server whose URL is the table's name, so a project's file can't send
/// them anywhere else. Its `log_key` pins the server's audit log keys for
/// every profile that signs through it, whatever the profile is named.
///
/// ```toml
/// [servers."https://sign.example.com"]
/// token = "${env.SIGN_TOKEN}"
///
/// [servers."https://sign.example.com".headers]
/// CF-Access-Client-Id = "${env.CF_ACCESS_CLIENT_ID}"
/// ```
#[derive(Debug, Clone)]
pub struct UserConfig {
    path: PathBuf,
    /// The `profiles` table as written, merged into a project's.
    profiles: toml::Table,
    /// `[servers]`, by URL as written.
    servers: BTreeMap<String, ServerModel>,
}

impl UserConfig {
    /// Where the user's file is: `ENDORSE_USER_CONFIG`, else
    /// `%APPDATA%\endorse\config.toml` on Windows,
    /// `~/Library/Application Support/endorse/config.toml` on macOS, and
    /// `$XDG_CONFIG_HOME/endorse/config.toml` (or `~/.config/…`) elsewhere.
    pub fn default_path(var: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
        if let Some(p) = var("ENDORSE_USER_CONFIG") {
            return Some(PathBuf::from(p));
        }
        let base = if cfg!(windows) {
            PathBuf::from(var("APPDATA")?)
        } else if cfg!(target_os = "macos") {
            PathBuf::from(var("HOME")?).join("Library/Application Support")
        } else {
            match var("XDG_CONFIG_HOME") {
                Some(x) => PathBuf::from(x),
                None => PathBuf::from(var("HOME")?).join(".config"),
            }
        };
        Some(base.join("endorse").join("config.toml"))
    }

    /// Reads the file at `path`; `None` when there's no such file.
    pub fn load(path: &Path) -> Result<Option<Self>, Error> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text, path).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error(format!("reading {}: {e}", path.display()))),
        }
    }

    /// Parses `text` as if read from `path`. An error is made of the file's
    /// text and fixed words, and is marked whole but for the path.
    pub fn parse(text: &str, path: &Path) -> Result<Self, Error> {
        Self::parse_unmarked(text, path).map_err(|e| e.written_but(&[path.display().to_string()]))
    }

    fn parse_unmarked(text: &str, path: &Path) -> Result<Self, Error> {
        let err = |e: toml::de::Error| Error(format!("{}: {e}", path.display()));
        // Typed first, so a typo gets its line number.
        let typed: model::UserFileModel = toml::from_str(text).map_err(err)?;
        for (url, server) in &typed.servers {
            check_server_table(server)
                .map_err(|e| Error(format!("{}: [servers.\"{url}\"]: {e}", path.display())))?;
        }
        let mut table: toml::Table = toml::from_str(text).map_err(err)?;
        let profiles = match table.remove("profiles") {
            Some(toml::Value::Table(t)) => t,
            _ => toml::Table::new(),
        };
        Ok(Self {
            path: path.to_path_buf(),
            profiles,
            servers: typed.servers,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Merges `over` into `base`: tables key by key, anything else replaced.
fn merge(base: &mut toml::Table, over: &toml::Table) {
    for (key, value) in over {
        match (base.get_mut(key), value) {
            (Some(toml::Value::Table(b)), toml::Value::Table(o)) => merge(b, o),
            _ => {
                base.insert(key.clone(), value.clone());
            }
        }
    }
}

/// Checks a `[servers."URL"]` table: its header names, its `log_key`, and
/// that its values' placeholders parse.
fn check_server_table(server: &ServerModel) -> Result<(), String> {
    for name in server.headers.keys() {
        check_header_name(name)?;
    }
    if let Some(keys) = &server.log_key {
        log_keys(keys)?;
    }
    let values = server
        .token
        .iter()
        .map(|t| ("token", t))
        .chain(server.headers.values().map(|v| ("headers", v)));
    for (setting, value) in values {
        template::parse(value).map_err(|e| format!("`{setting}`: {e}"))?;
    }
    Ok(())
}

/// A header a `[servers]` table may send: HTTP token characters, and none
/// of those endorse sets itself.
fn check_header_name(name: &str) -> Result<(), String> {
    let token_char = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if name.is_empty() || !name.bytes().all(token_char) {
        return Err(format!(
            "the header name {name:?} isn't one HTTP allows: use letters, digits and - (no \
             spaces)"
        ));
    }
    if let Some(own) = OWN_HEADERS.iter().find(|h| h.eq_ignore_ascii_case(name)) {
        return Err(format!(
            "endorse sets the {own} header itself, so a [servers] table may not; the token goes \
             in `token`"
        ));
    }
    Ok(())
}

/// A profile's `server`, without a slash at the end: `https://`, or
/// `http://` to this machine (`localhost`, `127.0.0.1` or `[::1]`), with
/// no placeholders, user, query or fragment. Errors quote the setting as
/// the file wrote it, marked.
fn server_url(text: &str) -> Result<String, String> {
    let shown = written(&format!("{text:?}"));
    let plain = plain_text(text).filter(|p| p == text).ok_or_else(|| {
        format!("`server` is {shown}; it takes no placeholders, only the server's URL")
    })?;
    let url = plain.strip_suffix('/').unwrap_or(&plain);
    let bad = |why: &str| format!("`server` is {shown}; {why}");
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| bad("give the server's URL, such as https://sign.example.com"))?;
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| !b.is_ascii_graphic() || b"?#@\\".contains(&b))
    {
        return Err(bad(
            "give the server's URL, such as https://sign.example.com, with no user, query or \
             fragment",
        ));
    }
    let authority = rest.split('/').next().unwrap_or_default();
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().map(|h| format!("[{h}]")),
        None => authority.split(':').next().map(str::to_string),
    }
    .unwrap_or_default()
    .to_ascii_lowercase();
    if host.is_empty() || host == "[]" {
        return Err(bad("it has no host"));
    }
    match scheme {
        "https" => {}
        "http" if ["localhost", "127.0.0.1", "[::1]"].contains(&host.as_str()) => {}
        _ => {
            return Err(bad(
                "it must start with https://, since the token goes there; http:// is only for a \
                 server on this machine (localhost, 127.0.0.1 or [::1])",
            ));
        }
    }
    Ok(url.to_string())
}

/// What a project's file may not set, checked on the file as written,
/// before a user's file is merged in. This is the whole trust boundary:
/// reading a project's file must be safe in a job that holds signing
/// credentials even when the repository's content isn't trusted (a pull
/// request, say). So the file mustn't be able to make endorse run a program
/// or load code, send a credential to a server of its choosing (a network
/// path included), or write an environment variable into a signature or a
/// timestamp request. Everything refused here may be set in the user's own
/// file, which `user` names.
///
/// An Azure `endpoint` with placeholders can't be checked until they're
/// filled; [`Profile::resolve`] checks it then.
fn check_project_file(table: &toml::Table, path: &Path, user: &str) -> Result<(), Error> {
    // A token or header value would go to whatever address this file names.
    if table.contains_key("servers") {
        return Err(Error(format!(
            "{}: [servers] is only allowed in your own file ({user}): its tokens and headers are \
             sent to the server each table names, so a repository mustn't be able to choose \
             where they go",
            path.display()
        )));
    }
    let Some(toml::Value::Table(profiles)) = table.get("profiles") else {
        return Ok(());
    };
    for (name, profile) in profiles {
        let Some(profile) = profile.as_table() else {
            continue;
        };
        let refuse = |msg: String| {
            Err(Error(format!(
                "{}: profile \"{name}\": {msg}",
                path.display()
            )))
        };

        // Nothing that runs programs.
        if let Some(toml::Value::Table(inputs)) = profile.get("inputs") {
            for (input, spec) in inputs {
                if spec.get("command").is_some() {
                    return refuse(format!(
                        "input \"{input}\" has a `command`; commands are only allowed in your own \
                         file ({user}), so a repository can't make endorse run programs"
                    ));
                }
            }
        }

        // Nothing that loads code. (This `env` is the PKCS#11 table; an
        // input's `env` names a variable to read, and stays allowed.)
        let what = match (profile.contains_key("module"), profile.contains_key("env")) {
            (true, true) => Some("`module` and `env` are"),
            (true, false) => Some("`module` is"),
            (false, true) => Some("`env` is"),
            (false, false) => None,
        };
        if let Some(what) = what {
            return refuse(format!(
                "{what} only allowed in your own file ({user}), under [profiles.{name}]: endorse \
                 loads the PKCS#11 module into itself, so a repository mustn't be able to choose \
                 it or its environment"
            ));
        }

        // No credential sent to a server the repository chooses.
        if let Some(endpoint) = profile.get("endpoint") {
            match profile.get("provider").and_then(toml::Value::as_str) {
                Some("certum") => return refuse(certum_endpoint_refused(user, name)),
                Some("azure") => {
                    if let Some(text) = endpoint.as_str().and_then(plain_text)
                        && !is_azure_endpoint(&text)
                    {
                        return refuse(azure_endpoint_refused(&text, false, user, name));
                    }
                }
                _ => {}
            }
        }

        // No file opened on another machine. Windows reaches a network
        // path (`\\host\share\…`) by logging in to the host, and a
        // placeholder inside the path would carry its value there.
        // `key` names a file only for a key file: as a table it picks a
        // token's key, and as text for another provider it is a token's
        // label or a key's name on a server. A profile that leaves its
        // provider to your own file is taken to mean a key file.
        let key_is_a_file = matches!(
            profile.get("provider").and_then(toml::Value::as_str),
            None | Some("file")
        );
        for setting in ["key", "cert", "public_key"] {
            if setting == "key" && !key_is_a_file {
                continue;
            }
            if let Some(what) = profile
                .get(setting)
                .and_then(toml::Value::as_str)
                .and_then(project_path_refused)
            {
                return refuse(format!(
                    "`{setting}` {what}; in a project's file a path must be relative and plain \
                     text, such as keys/signer.pfx, or one placeholder and nothing else, such as \
                     ${{env.SIGNING_KEY}}, because endorse opens the file and a repository could \
                     use the path to reach another machine or copy a value out. Set any other \
                     path in your own file ({user})"
                ));
            }
        }

        // No environment copied into what leaves the machine.
        for (setting, flag) in [
            ("description", "--description"),
            ("url", "--url"),
            ("trusted_comment", "--trusted-comment"),
        ] {
            if let Some(placeholder) = profile
                .get(setting)
                .and_then(toml::Value::as_str)
                .and_then(first_placeholder)
            {
                return refuse(format!(
                    "`{setting}` uses {placeholder}; in a project's file it must be plain text, \
                     because it's written into the signature and a repository could use it to \
                     copy a value out. Pass {flag}, or set it in your own file ({user})"
                ));
            }
        }
        if let Some(toml::Value::Table(timestamp)) = profile.get("timestamp")
            && let Some(toml::Value::Array(urls)) = timestamp.get("urls")
            && let Some(placeholder) = urls
                .iter()
                .filter_map(toml::Value::as_str)
                .find_map(first_placeholder)
        {
            return refuse(format!(
                "`timestamp.urls` uses {placeholder}; in a project's file it must be plain text, \
                 because endorse connects to it and a repository could use it to copy a value \
                 out. Pass --timestamp-url, or set it in your own file ({user})"
            ));
        }
    }
    Ok(())
}

/// Why a project's file may not name the file at `value`, or `None` when it
/// may: a relative path with no placeholders, or one placeholder and
/// nothing else, whose value is the person's and is used as given. The
/// text alone decides, the same on every system, so a file Windows would
/// read from another machine is refused everywhere. `..` stays allowed: it
/// can't leave this machine. A value that doesn't parse is left for
/// [`Profile::check`] to report.
fn project_path_refused(value: &str) -> Option<&'static str> {
    match template::parse(value).ok()?.as_slice() {
        [] | [Part::Input(_) | Part::Env(_)] => None,
        [Part::Text(text)] => {
            let b = text.as_bytes();
            // `/x`, `\x`, and so `//host`, `\\host`, `\\?\` and `\\.\`;
            // `C:\x`, `C:/x` and the drive-relative `C:x`.
            let rooted = text.starts_with(['/', '\\'])
                || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':');
            rooted.then_some("starts with a root, a drive or another machine")
        }
        _ => Some("has a placeholder and something else"),
    }
}

/// The first `${env.NAME}` or `${input.name}` in `value`, as written. A
/// value that doesn't parse is left for [`Profile::check`] to report.
fn first_placeholder(value: &str) -> Option<String> {
    template::parse(value)
        .ok()?
        .into_iter()
        .find_map(|part| match part {
            Part::Text(_) => None,
            Part::Input(name) => Some(format!("${{input.{name}}}")),
            Part::Env(name) => Some(format!("${{env.{name}}}")),
        })
}

/// A remote profile's `log_key`: the server's audit log keys, as
/// `endorse-server` says them at start and `GET /v1/log` gives them, one
/// key or a list. They share the log's name, and there is at most one of
/// each kind. No error quotes more of a key than its name and ID: an
/// ML-DSA-44 key runs to some 1,800 characters.
fn log_keys(given: &model::LogKeyModel) -> Result<Vec<endorse_core::tlog::Verifier>, String> {
    use endorse_core::tlog::Verifier;
    let texts: Vec<&str> = match given {
        model::LogKeyModel::One(text) => vec![text],
        model::LogKeyModel::Many(texts) => texts.iter().map(String::as_str).collect(),
    };
    if texts.is_empty() {
        return Err(
            "`log_key` is an empty list; give the keys `endorse log show` prints, or leave it out"
                .into(),
        );
    }
    let mut keys: Vec<Verifier> = Vec::new();
    for (i, text) in texts.iter().enumerate() {
        let which = match given {
            model::LogKeyModel::One(_) => "`log_key`".to_string(),
            model::LogKeyModel::Many(_) => format!("key {} of `log_key`", i + 1),
        };
        let key = Verifier::parse(text).map_err(|e| {
            format!(
                "{which} is {}, which isn't one of the server's audit log keys, as endorse-server \
                 says them at start and GET /v1/log gives them ({e})",
                shown_key(text)
            )
        })?;
        if let Some(first) = keys.first()
            && key.name() != first.name()
        {
            return Err(format!(
                "`log_key` holds keys named {:?} and {:?}, but a log's keys all have its name",
                first.name(),
                key.name()
            ));
        }
        if keys.contains(&key) {
            return Err(format!("`log_key` holds the key {} twice", key.describe()));
        }
        if let Some(same) = keys.iter().find(|k| k.algorithm() == key.algorithm()) {
            return Err(format!(
                "`log_key` holds two {} keys, {} and {}, but a log has at most one of each kind",
                key.algorithm(),
                same.describe(),
                key.describe()
            ));
        }
        keys.push(key);
    }
    Ok(keys)
}

/// A key's text for a message: as it is when short, else only the part
/// before its key, as `name+ID+…`.
fn shown_key(text: &str) -> String {
    if text.chars().count() <= 100 {
        return format!("{text:?}");
    }
    let mut parts = text.splitn(3, '+');
    let start: String = match (parts.next(), parts.next()) {
        (Some(name), Some(id)) if name.len() + id.len() <= 80 => format!("{name}+{id}+"),
        _ => text.chars().take(20).collect(),
    };
    format!("{:?}", format!("{start}\u{2026}"))
}

/// `value` with `$$` made `$`, when it has no placeholders (and parses).
fn plain_text(value: &str) -> Option<String> {
    template::parse(value)
        .ok()?
        .into_iter()
        .map(|part| match part {
            Part::Text(t) => Some(t),
            Part::Input(_) | Part::Env(_) => None,
        })
        .collect()
}

/// Whether `endpoint` is Azure Artifact Signing's own service,
/// `https://REGION.codesigning.azure.net`: https, and a host under
/// `.codesigning.azure.net` with no path, user or port.
fn is_azure_endpoint(endpoint: &str) -> bool {
    const SUFFIX: &str = ".codesigning.azure.net";
    let endpoint = endpoint.trim().trim_end_matches('/');
    let Some((scheme, host)) = endpoint.split_once("://") else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    scheme.eq_ignore_ascii_case("https")
        && host
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"/?#@\\:".contains(&b))
        && host.len() > SUFFIX.len()
        && host.ends_with(SUFFIX)
}

fn certum_endpoint_refused(user: &str, profile: &str) -> String {
    let profile = written(profile);
    format!(
        "`endpoint` is only allowed in your own file ({user}), under [profiles.{profile}]: the \
         Certum login and its secrets are sent there, so a repository mustn't be able to choose it"
    )
}

/// `text` is the setting as it is in the file, which is what's shown. When
/// `filled` (it has placeholders, and what they gave was refused), that
/// value isn't shown: an error mustn't print the environment.
fn azure_endpoint_refused(text: &str, filled: bool, user: &str, profile: &str) -> String {
    let shown = written(&format!("{text:?}"));
    let profile = written(profile);
    let what = if filled {
        format!(
            "`endpoint` is {shown}, and what that gives isn't Azure's own service; a \
             project's file may only name https://REGION.codesigning.azure.net"
        )
    } else {
        format!(
            "`endpoint` is {shown}; a project's file may only name Azure's own service, \
             https://REGION.codesigning.azure.net"
        )
    };
    format!(
        "{what}, because the access token is sent there. Any other address goes in your own \
         file ({user}), under [profiles.{profile}]"
    )
}

fn user_file_hint() -> &'static str {
    if cfg!(windows) {
        "%APPDATA%\\endorse\\config.toml"
    } else if cfg!(target_os = "macos") {
        "~/Library/Application Support/endorse/config.toml"
    } else {
        "~/.config/endorse/config.toml"
    }
}

/// A loaded `endorse.toml`: its profiles, its flows (each a list of
/// profiles), and which of them `default` names.
#[derive(Debug)]
pub struct Config {
    path: PathBuf,
    dir: PathBuf,
    model: FileModel,
    /// The user's file, when it changed one of this file's profiles.
    user_path: Option<PathBuf>,
    /// The profiles it changed.
    overridden: std::collections::BTreeSet<String>,
    /// The user's file, as named in errors: its path when one was loaded,
    /// else where it usually is.
    user_file: String,
    /// The profiles whose `endpoint` is this file's, not replaced by the
    /// user's: checked again once their placeholders are filled.
    project_endpoints: std::collections::BTreeSet<String>,
    /// The user's `[servers]`, by URL as written.
    servers: BTreeMap<String, ServerModel>,
}

impl Config {
    /// Reads and checks the file at `path`.
    pub fn load(path: &Path) -> Result<Self, Error> {
        Self::load_with_user(path, None)
    }

    /// Reads the file at `path` with a user's overrides, and checks the
    /// result.
    pub fn load_with_user(path: &Path, user: Option<&UserConfig>) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error(format!("reading {}: {e}", path.display())))?;
        Self::parse_with_user(&text, path, user)
    }

    /// Parses `text` as if read from `path` (which locates relative paths).
    pub fn parse(text: &str, path: &Path) -> Result<Self, Error> {
        Self::parse_with_user(text, path, None)
    }

    /// As [`Config::parse`], with the settings of `user`'s same-named
    /// profiles put over this file's. Profiles this file doesn't have are
    /// ignored: they're for other projects.
    ///
    /// Nothing here reads a variable, an input or a command's output, so an
    /// error is made of the files' text and fixed words alone, and is
    /// marked whole but for the files' paths.
    pub fn parse_with_user(
        text: &str,
        path: &Path,
        user: Option<&UserConfig>,
    ) -> Result<Self, Error> {
        let mut keep = vec![path.display().to_string()];
        keep.extend(user.map(|u| u.path.display().to_string()));
        Self::parse_unmarked(text, path, user).map_err(|e| e.written_but(&keep))
    }

    fn parse_unmarked(text: &str, path: &Path, user: Option<&UserConfig>) -> Result<Self, Error> {
        let err = |e: toml::de::Error| Error(format!("{}: {e}", path.display()));
        let user_file = match user {
            Some(u) => u.path.display().to_string(),
            None => user_file_hint().to_string(),
        };
        // `[servers]` is refused with its reason before the typed parse
        // would call it unknown.
        let mut table: toml::Table = toml::from_str(text).map_err(err)?;
        if table.contains_key("servers") {
            check_project_file(&table, path, &user_file)?;
        }
        // Typed first, so a typo gets its line number.
        let mut model: FileModel = toml::from_str(text).map_err(err)?;
        let mut overridden = std::collections::BTreeSet::new();
        check_project_file(&table, path, &user_file)?;
        let project_endpoints = match table.get("profiles") {
            Some(toml::Value::Table(profiles)) => profiles
                .iter()
                .filter(|(name, profile)| {
                    profile.get("endpoint").is_some()
                        && !user
                            .and_then(|u| u.profiles.get(*name))
                            .is_some_and(|over| over.get("endpoint").is_some())
                })
                .map(|(name, _)| name.clone())
                .collect(),
            _ => std::collections::BTreeSet::new(),
        };
        if let Some(user) = user {
            if let Some(toml::Value::Table(profiles)) = table.get_mut("profiles") {
                for (name, over) in &user.profiles {
                    if let (Some(toml::Value::Table(base)), toml::Value::Table(over)) =
                        (profiles.get_mut(name), over)
                    {
                        merge(base, over);
                        overridden.insert(name.clone());
                    }
                }
            }
            if !overridden.is_empty() {
                model = toml::Value::Table(table).try_into().map_err(|e| {
                    Error(format!(
                        "{} with settings from {}: {e}",
                        path.display(),
                        user.path.display()
                    ))
                })?;
            }
        }
        Self {
            path: path.to_path_buf(),
            dir: dir_of(path),
            model,
            user_path: user
                .filter(|_| !overridden.is_empty())
                .map(|u| u.path.clone()),
            overridden,
            user_file,
            project_endpoints,
            servers: user.map(|u| u.servers.clone()).unwrap_or_default(),
        }
        .checked()
    }

    /// A configuration from a table already parsed, whose author is trusted
    /// as the user's own file is: none of the rules for a project's file
    /// apply (see [`UserConfig`]), so it may run input commands, load a
    /// PKCS#11 module and choose any endpoint. Everything else is checked as
    /// usual. `path` locates relative paths and names the file in errors.
    pub fn from_trusted_table(table: toml::Table, path: &Path) -> Result<Self, Error> {
        Self::trusted_unmarked(table, path)
            .map_err(|e| e.written_but(&[path.display().to_string()]))
    }

    fn trusted_unmarked(table: toml::Table, path: &Path) -> Result<Self, Error> {
        let model: FileModel = toml::Value::Table(table)
            .try_into()
            .map_err(|e| Error(format!("{}: {e}", path.display())))?;
        Self {
            path: path.to_path_buf(),
            dir: dir_of(path),
            model,
            user_path: None,
            overridden: std::collections::BTreeSet::new(),
            // The file is its author's own, so it is where a setting that
            // belongs in "your own file" goes.
            user_file: path.display().to_string(),
            // No endpoint here is a project's, so none is checked again.
            project_endpoints: std::collections::BTreeSet::new(),
            servers: BTreeMap::new(),
        }
        .checked()
    }

    /// Checks every profile, the flows and `default`.
    fn checked(self) -> Result<Self, Error> {
        for name in self.model.profiles.keys() {
            if let Some(profile) = self.named_profile(name) {
                profile.check()?;
            }
        }
        self.check_flows()?;
        if let Some(name) = &self.model.default
            && !self.model.profiles.contains_key(name)
            && !self.model.flows.contains_key(name)
        {
            return Err(self.error(format!(
                "`default` names \"{name}\", which isn't a profile or a flow"
            )));
        }
        Ok(self)
    }

    /// Checks the flows once every profile has been checked: names shared
    /// with a profile, then each flow's list and the order of its profiles.
    fn check_flows(&self) -> Result<(), Error> {
        let flows = &self.model.flows;
        let profiles = &self.model.profiles;
        if let Some(name) = flows.keys().find(|f| profiles.contains_key(*f)) {
            return Err(self.error(format!(
                "\"{name}\" is the name of both a profile and a flow; rename one of them"
            )));
        }
        for (flow, entries) in flows {
            if entries.is_empty() {
                return Err(self.error(format!(
                    "flow \"{flow}\" has no profiles; list the ones it signs with, as in \
                     {flow} = [\"codesign\", \"updates\"]"
                )));
            }
            if let Some(entry) = entries.iter().find(|e| flows.contains_key(*e)) {
                return Err(self.error(format!(
                    "flow \"{flow}\" lists \"{entry}\", which is a flow; a flow lists profiles"
                )));
            }
            if let Some(entry) = entries.iter().find(|e| !profiles.contains_key(*e)) {
                return Err(self.error(format!(
                    "flow \"{flow}\" lists \"{entry}\", which isn't a profile; defined: {}",
                    list_or_none(&self.profile_names())
                )));
            }
            let steps: Vec<(&str, Format)> = entries
                .iter()
                .filter_map(|e| self.named_profile(e))
                .map(|p| (p.name(), p.format()))
                .collect();
            check_flow(&steps).map_err(|e| self.error(format!("flow \"{flow}\": {e}")))?;
        }
        Ok(())
    }

    /// Looks for [`FILE_NAME`] in `start` and each folder above it.
    pub fn find_from(start: &Path) -> Option<PathBuf> {
        start
            .ancestors()
            .map(|dir| dir.join(FILE_NAME))
            .find(|p| p.is_file())
    }

    /// The configuration for this run: `explicit` (`--config`), then
    /// `from_env` (`ENDORSE_CONFIG`), then the nearest [`FILE_NAME`] from
    /// `cwd` up. `None` when there is none.
    pub fn discover(
        explicit: Option<&Path>,
        from_env: Option<&Path>,
        cwd: &Path,
        user: Option<&UserConfig>,
    ) -> Result<Option<Self>, Error> {
        match explicit.or(from_env) {
            Some(path) => Self::load_with_user(path, user).map(Some),
            None => Self::find_from(cwd)
                .map(|p| Self::load_with_user(&p, user))
                .transpose(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn profile_names(&self) -> Vec<&str> {
        self.model.profiles.keys().map(String::as_str).collect()
    }

    pub fn flow_names(&self) -> Vec<&str> {
        self.model.flows.keys().map(String::as_str).collect()
    }

    /// The profiles a run signs with, in order. Each of `names` is a
    /// profile, which gives itself, or a flow, which gives its profiles in
    /// order. Without names: what `default` names, else the file's only
    /// profile. The order of the result isn't checked here: the caller runs
    /// [`check_flow`] on it.
    pub fn steps(&self, names: &[&str]) -> Result<Vec<Profile<'_>>, Error> {
        if names.is_empty() {
            let chosen = match self.model.default.as_deref() {
                Some(name) => name,
                None => {
                    let profiles = self.profile_names();
                    let flows = self.flow_names();
                    return match profiles.as_slice() {
                        [only] => self.expand(only),
                        [] => Err(self.error("no profiles defined".to_string())),
                        _ if flows.is_empty() => Err(self.error(format!(
                            "several profiles ({}); choose one with --profile or set `default`",
                            written_list(profiles)
                        ))),
                        _ => Err(self.error(format!(
                            "several profiles ({}) and flows ({}); choose one with --profile or \
                             set `default`",
                            written_list(profiles),
                            written_list(flows)
                        ))),
                    };
                }
            };
            return self.expand(chosen);
        }
        let mut steps = Vec::new();
        for name in names {
            steps.extend(self.expand(name)?);
        }
        Ok(steps)
    }

    /// The one profile for a command that works with one: the profile named
    /// `name`, or a flow of one profile; without a name, what `default`
    /// names or the file's only profile.
    pub fn profile(&self, name: Option<&str>) -> Result<Profile<'_>, Error> {
        let names: Vec<&str> = name.into_iter().collect();
        let mut steps = self.steps(&names)?;
        if steps.len() == 1 {
            return Ok(steps.remove(0));
        }
        // A name the run gave is its own; `default` is the file's text.
        let flow = match name {
            Some(name) => name.to_string(),
            None => written(self.model.default.as_deref().unwrap_or_default()),
        };
        Err(self.error(format!(
            "flow \"{flow}\" signs with several profiles ({}); this command works with one \
             profile, so name one of them with --profile",
            written_list(steps.iter().map(Profile::name))
        )))
    }

    /// The profiles `name` stands for: itself, or a flow's.
    fn expand(&self, name: &str) -> Result<Vec<Profile<'_>>, Error> {
        if let Some(profile) = self.named_profile(name) {
            return Ok(vec![profile]);
        }
        // `name` is the run's own here: `default` and the only profile
        // were checked to be there when the file was read.
        let Some(entries) = self.model.flows.get(name) else {
            let profiles = list_or_none(&self.profile_names());
            return Err(self.error(if self.model.flows.is_empty() {
                format!("no profile \"{name}\"; defined: {profiles}")
            } else {
                format!(
                    "no profile or flow \"{name}\"; profiles: {profiles}; flows: {}",
                    written_list(self.flow_names())
                )
            }));
        };
        // Every entry was checked to be a profile when the file was read.
        entries
            .iter()
            .map(|entry| {
                self.named_profile(entry).ok_or_else(|| {
                    self.error(format!(
                        "flow \"{}\" lists \"{}\", which isn't a profile",
                        written(name),
                        written(entry)
                    ))
                })
            })
            .collect()
    }

    /// The profile called `name`, if there is one.
    fn named_profile(&self, name: &str) -> Option<Profile<'_>> {
        self.model
            .profiles
            .get_key_value(name)
            .map(|(name, model)| Profile {
                name,
                model,
                config: self,
            })
    }

    fn error(&self, msg: String) -> Error {
        Error(format!("{}: {msg}", self.path.display()))
    }

    /// The user's `[servers]` table for `server`, a slash at the end of
    /// either aside.
    fn server_table(&self, server: &str) -> Option<&ServerModel> {
        let want = server.strip_suffix('/').unwrap_or(server);
        self.servers
            .iter()
            .find(|(url, _)| url.strip_suffix('/').unwrap_or(url) == want)
            .map(|(_, table)| table)
    }
}

/// The folder relative paths in the file at `path` are taken from.
fn dir_of(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_path_buf()
}

/// `names`, which a file wrote, each marked and joined by ", ", or "none".
fn list_or_none(names: &[&str]) -> String {
    if names.is_empty() {
        "none".to_string()
    } else {
        written_list(names.iter().copied())
    }
}

/// One profile from the file, not yet resolved.
#[derive(Debug, Clone, Copy)]
pub struct Profile<'a> {
    name: &'a str,
    model: &'a ProfileModel,
    config: &'a Config,
}

/// Where a profile's key comes from, with every value resolved.
#[derive(Debug)]
pub enum Provider {
    /// A PEM or PFX file.
    File {
        key: PathBuf,
        cert: Option<PathBuf>,
        password: Option<Zeroizing<String>>,
        /// Signatures in progress at once with the key; `None` sets no
        /// limit of its own.
        concurrent: Option<u32>,
    },
    /// A key on a PKCS#11 token.
    Pkcs11 {
        /// The module for this operating system.
        module: PathBuf,
        token: TokenChoice,
        key_label: Option<String>,
        key_id: Option<Vec<u8>>,
        /// Extra certificates (PEM): intermediates, or the signing
        /// certificate when the token has none.
        cert: Option<PathBuf>,
        pin: Option<Zeroizing<String>>,
        /// Set in the environment before the module is loaded.
        env: Vec<(String, Zeroizing<String>)>,
    },
    /// The key is held by a running `endorse agent` for this profile
    /// (`session = "agent"`); nothing about it was resolved here.
    Agent,
    /// A Certum SimplySign cloud certificate.
    Certum {
        /// Certum's service, when not the usual one.
        endpoint: Option<String>,
        email: String,
        /// Where the login's one-time code comes from. It's resolved only
        /// when a login happens, with [`Profile::login_code`].
        code: CodeSource,
        session: SessionMode,
        client_id: Zeroizing<String>,
        client_secret: Zeroizing<String>,
        card: Option<String>,
        /// Intermediate certificates (PEM).
        cert: Option<PathBuf>,
        pacing: Pacing,
        /// The most digests one signature task carries; `None` leaves
        /// endorse's own default.
        batch: Option<u32>,
    },
    /// An Azure Artifact Signing certificate profile.
    Azure {
        /// The account's regional endpoint.
        endpoint: String,
        account: String,
        certificate_profile: String,
        login: AzureLogin,
        pacing: Pacing,
    },
    /// A key on a signing server (endorse-server).
    Remote {
        /// The server's URL, without a slash at the end.
        server: String,
        /// The key's name on the server.
        key: String,
        /// From the user's `[servers."URL"]`; without it, endorse presents
        /// GitHub Actions' ID token.
        token: Option<Zeroizing<String>>,
        /// From the user's `[servers."URL".headers]`.
        headers: Vec<(String, Zeroizing<String>)>,
        /// The server's audit log keys: the profile's `log_key`, and the
        /// one in the user's `[servers."URL"]`; empty without either. With
        /// them, every signature must come with a proof that it is in the
        /// log, signed by every one.
        log_keys: Vec<endorse_core::tlog::Verifier>,
    },
}

/// `auth` values for the azure provider.
const CLIENT_SECRET: &str = "client-secret";
const AZURE_CLI: &str = "azure-cli";
const GITHUB_OIDC: &str = "github-oidc";

/// How an Azure profile gets its token.
#[derive(Debug)]
pub enum AzureLogin {
    /// `auth = "client-secret"` (the default): a service principal.
    ClientSecret {
        tenant_id: String,
        client_id: String,
        client_secret: Zeroizing<String>,
    },
    /// `auth = "azure-cli"`: whoever ran `az login`, in `tenant_id` if
    /// given, else the CLI's current tenant.
    AzureCli { tenant_id: Option<String> },
    /// `auth = "github-oidc"`: an app registration that trusts this
    /// GitHub Actions workflow, which proves itself with its ID token.
    GitHubOidc {
        tenant_id: String,
        client_id: String,
    },
}

/// Which setting gives a Certum login its one-time code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeSource {
    /// `otp`: a code someone typed.
    Otp,
    /// `seed`: the TOTP seed, to make the code from.
    Seed,
}

/// How a Certum profile keeps its login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMode {
    /// Log in on every run.
    Login,
    /// Keep the token in the OS keystore until it expires.
    Cache,
}

/// A profile's `session` setting.
fn session_of(m: &ProfileModel) -> &str {
    m.session.as_deref().unwrap_or("login")
}

/// Which token a PKCS#11 profile names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenChoice {
    /// The only token present.
    Only,
    Label(String),
    Serial(String),
    Slot(u64),
}

/// The module path for the operating system this runs on.
fn module_for_this_os(module: &ModuleModel) -> Option<&str> {
    match module {
        ModuleModel::Path(p) => Some(p),
        ModuleModel::PerOs(m) => match std::env::consts::OS {
            "windows" => m.windows.as_deref(),
            "linux" => m.linux.as_deref(),
            "macos" => m.macos.as_deref(),
            _ => None,
        },
    }
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let s: String = s.chars().filter(|c| !matches!(c, ':' | ' ')).collect();
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Timestamp settings from a profile. Flags override them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampSettings {
    /// `timestamp = false` turns timestamping off.
    pub enabled: bool,
    /// The servers to try, in order; never empty when `enabled`. First the
    /// profile's own: its `timestamp.urls`, else its provider's server,
    /// else the built-in one. Then, when fallbacks are on, the servers the
    /// configuration's other profiles use, in profile-name order, and the
    /// built-in server. No server is listed twice.
    pub servers: Vec<String>,
    /// Tries of one request to a server, the first included.
    pub retries: Option<u32>,
    pub preflight: bool,
    pub digest: Option<DigestAlgorithm>,
    /// Requests to one server at once.
    pub concurrent: Option<u32>,
    /// The wait before a server's second try; it doubles after.
    pub retry_wait: Option<Duration>,
    /// The longest wait a server may ask for and still be asked again.
    pub max_wait: Option<Duration>,
}

impl Default for TimestampSettings {
    /// The built-in server alone: for `--key`, and `endorse timestamp`
    /// without a profile.
    fn default() -> Self {
        Self {
            enabled: true,
            servers: builtin_servers(),
            retries: None,
            preflight: true,
            digest: None,
            concurrent: None,
            retry_wait: None,
            max_wait: None,
        }
    }
}

/// How a cloud provider's calls are paced (`concurrent`, `retries`,
/// `retry_wait`, `max_wait` on a certum or azure profile). `None` leaves
/// the provider's own default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pacing {
    /// Signatures in progress at once with the key.
    pub concurrent: Option<u32>,
    /// Tries of one request, the first included, when the service says to
    /// slow down.
    pub retries: Option<u32>,
    /// The wait before the second try; it doubles after.
    pub retry_wait: Option<Duration>,
    /// The longest wait the service may ask for and still be waited for.
    pub max_wait: Option<Duration>,
}

/// The most of anything in progress at once that a setting may ask for.
const MAX_CONCURRENT: u32 = 64;
/// The most digests one Certum task may carry.
const MAX_BATCH: u32 = 64;
/// The most tries of one request a setting may ask for.
const MAX_RETRIES: u32 = 10;
/// The longest `retry_wait`.
const MAX_RETRY_WAIT: Duration = Duration::from_secs(60);
/// The longest `max_wait`.
const MAX_MAX_WAIT: Duration = Duration::from_secs(10 * 60);

/// Parses `500ms`, `30s`, `15m`, `2h`, or a plain number of minutes. Zero
/// is returned as it is, for the caller to refuse in its own words.
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let (number, unit) = match text.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => text.split_at(i),
        None => (text, "m"),
    };
    let wrong = || format!("{text:?} isn't a duration like 15m, 30s or 2h");
    let n: u64 = number.parse().map_err(|_| wrong())?;
    let seconds = |factor: u64| n.checked_mul(factor).map(Duration::from_secs);
    match unit {
        "ms" => Some(Duration::from_millis(n)),
        "s" => seconds(1),
        "m" => seconds(60),
        "h" => seconds(3600),
        _ => None,
    }
    .ok_or_else(wrong)
}

/// Checks the pacing settings as written; `prefix` is put before their
/// names in messages (`timestamp.` for the timestamp table's).
fn check_pacing(
    prefix: &str,
    concurrent: Option<u32>,
    retries: Option<u32>,
    retry_wait: Option<&str>,
    max_wait: Option<&str>,
) -> Result<(), String> {
    if let Some(n) = concurrent
        && !(1..=MAX_CONCURRENT).contains(&n)
    {
        return Err(format!(
            "`{prefix}concurrent` is {n}; it must be 1 to {MAX_CONCURRENT}"
        ));
    }
    // 0 was always taken as one try for timestamps, so it still is.
    if let Some(n) = retries
        && n > MAX_RETRIES
    {
        return Err(format!(
            "`{prefix}retries` is {n}; it counts every try, the first included, and can be at \
             most {MAX_RETRIES}"
        ));
    }
    for (name, value, most, shown) in [
        ("retry_wait", retry_wait, MAX_RETRY_WAIT, "60 s"),
        ("max_wait", max_wait, MAX_MAX_WAIT, "10 minutes"),
    ] {
        let Some(value) = value else { continue };
        let wait = parse_duration(value).map_err(|_| {
            format!(
                "`{prefix}{name}` is {value:?}; write a time such as \"500ms\", \"2s\" or \"1m\""
            )
        })?;
        if wait.is_zero() || wait > most {
            return Err(format!(
                "`{prefix}{name}` is {value:?}; it must be more than zero and at most {shown}"
            ));
        }
    }
    Ok(())
}

/// A pacing setting's time, checked when the file was read.
fn checked_duration(value: Option<&str>) -> Option<Duration> {
    value.and_then(|v| parse_duration(v).ok())
}

/// The built-in timestamp server, as a list.
fn builtin_servers() -> Vec<String> {
    endorse_core::timestamp::DEFAULT_SERVERS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Adds `server` to `servers` unless it's there already.
fn add_server(servers: &mut Vec<String>, server: &str) {
    if !servers.iter().any(|s| s == server) {
        servers.push(server.to_string());
    }
}

/// The kind of signature a profile makes (`format`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    /// Embedded in PE and MSI files (the default).
    #[default]
    Authenticode,
    /// A `.minisig` file beside the signed file, with an Ed25519 key.
    Minisign,
}

const AUTHENTICODE: &str = "authenticode";
const MINISIGN: &str = "minisign";

impl Format {
    /// Parses `authenticode` or `minisign`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            AUTHENTICODE => Some(Self::Authenticode),
            MINISIGN => Some(Self::Minisign),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Authenticode => AUTHENTICODE,
            Self::Minisign => MINISIGN,
        }
    }

    /// Whether signing in this format changes the file's bytes. An
    /// Authenticode signature is written into the file; a Minisign one goes
    /// in a file of its own.
    pub fn changes_file(self) -> bool {
        match self {
            Self::Authenticode => true,
            Self::Minisign => false,
        }
    }

    /// Whether a signature in this format covers every byte of the file, so
    /// that any later change breaks it. Authenticode's hash leaves out the
    /// signature's own place in the file; Minisign's takes in everything.
    pub fn covers_whole_file(self) -> bool {
        match self {
            Self::Authenticode => false,
            Self::Minisign => true,
        }
    }
}

/// Checks the steps of a run that signs with several profiles, in the order
/// given, as (profile name, format). Nothing is reordered: a step that
/// changes the file may not come after one whose signature covers the whole
/// file, since it would break that signature. Several Authenticode profiles
/// may sign, each adding its signature beside the ones before it, but a
/// profile named twice is refused. Two Minisign steps are refused too: both
/// would be written to the same file. It is also run on each flow in the
/// file when the file is read.
pub fn check_flow(steps: &[(&str, Format)]) -> Result<(), Error> {
    for (j, &(later_name, later_format)) in steps.iter().enumerate() {
        // The names are a file's text, and its messages mark them.
        let later = written(later_name);
        for &(earlier_name, earlier_format) in &steps[..j] {
            let earlier = written(earlier_name);
            if earlier_format == later_format {
                match later_format {
                    Format::Authenticode if earlier_name == later_name => {
                        return Err(Error(format!(
                            "profile \"{later}\" is named twice; a run signs with each profile \
                             once"
                        )));
                    }
                    Format::Authenticode => {}
                    Format::Minisign => {
                        let which = if earlier_name == later_name {
                            format!("profile \"{later}\" is named twice")
                        } else {
                            format!(
                                "profiles \"{earlier}\" and \"{later}\" both sign with \
                                 {later_format}"
                            )
                        };
                        return Err(Error(format!(
                            "{which}: both would write the same FILE.minisig; sign with one of \
                             them"
                        )));
                    }
                }
            }
            if later_format.changes_file() && earlier_format.covers_whole_file() {
                return Err(Error(format!(
                    "profile \"{later}\" ({later_format}) changes the file after profile \
                     \"{earlier}\" ({earlier_format}) has signed it; put \"{later}\" before \
                     \"{earlier}\""
                )));
            }
        }
    }
    Ok(())
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What a step does with a file that already has a signature of its
/// format (`if_signed`). Only presence counts: whether that signature is
/// valid, or whose it is, isn't checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IfSigned {
    /// Sign it anyway, replacing the signature (the default).
    #[default]
    Replace,
    /// Fail the run before anything is signed.
    Refuse,
    /// Leave it alone for this step and carry on.
    Skip,
    /// Add the new signature beside the ones the file has, as `signtool
    /// sign /as` does. Authenticode on PE files only: a signed MSI is
    /// refused, and a Minisign profile can't use it.
    Append,
}

const REPLACE: &str = "replace";
const REFUSE: &str = "refuse";
const SKIP: &str = "skip";
const APPEND: &str = "append";

impl IfSigned {
    /// Parses `replace`, `refuse`, `skip` or `append`. The error says what
    /// to use instead.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            REPLACE => Ok(Self::Replace),
            REFUSE => Ok(Self::Refuse),
            SKIP => Ok(Self::Skip),
            APPEND => Ok(Self::Append),
            other => Err(format!(
                "unknown mode \"{other}\"; use \"{REPLACE}\" (the default), \"{REFUSE}\", \
                 \"{SKIP}\" or \"{APPEND}\""
            )),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Replace => REPLACE,
            Self::Refuse => REFUSE,
            Self::Skip => SKIP,
            Self::Append => APPEND,
        }
    }
}

impl fmt::Display for IfSigned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// How a profile's settings read in the messages that quote them: as its
/// files wrote them, never as they were filled in. A program hands it to
/// `endorse_keys::redact::quoted` with a message about the profile's key or
/// timestamp servers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AsWritten {
    /// Text the files wrote, as the program uses it: the profile's name,
    /// and each setting written with no placeholder (`$$` as `$`), a
    /// relative path both as written and joined to the project's folder.
    /// Wherever a message quotes one, it is marked. Settings that hold
    /// secrets (`password`, `pin`, `client_secret`, `otp`, `seed`, the
    /// PKCS#11 `env` and a server's token and headers) aren't here.
    pub plain: Vec<String>,
    /// Each setting a message shows that was written with placeholders
    /// (a path, a timestamp server, a Certum `email`): what it was filled
    /// in to, and in its place the setting as written, marked. A path
    /// written as one placeholder is shown as that placeholder; any other
    /// is joined to the project's folder.
    pub filled: Vec<(String, String)>,
}

impl AsWritten {
    /// Adds what `other` holds.
    pub fn extend(&mut self, other: &AsWritten) {
        self.plain.extend(other.plain.iter().cloned());
        self.filled.extend(other.filled.iter().cloned());
    }

    /// A path setting written as `text`, which a program uses as `used`.
    fn path(&mut self, text: &str, used: &Path, dir: &Path) {
        let shown = used.display().to_string();
        match template::parse(text) {
            Ok(parts) if parts.iter().all(|p| matches!(p, Part::Text(_))) => {
                self.plain.push(shown);
                self.plain.extend(plain_text(text));
            }
            Ok(parts) if parts.len() == 1 => self.filled.push((shown, written(text))),
            _ => self
                .filled
                .push((shown, written(&dir.join(text).display().to_string()))),
        }
    }

    /// A setting other than a path, written as `text` and filled in to
    /// `used`.
    fn value(&mut self, text: &str, used: &str) {
        match plain_text(text) {
            Some(plain) => self.plain.push(plain),
            None => self.filled.push((used.to_string(), written(text))),
        }
    }
}

/// A profile with every value resolved.
#[derive(Debug)]
pub struct Resolved {
    pub name: String,
    pub format: Format,
    /// What to do with a file already signed in `format`.
    pub if_signed: IfSigned,
    pub provider: Provider,
    pub digest: Option<DigestAlgorithm>,
    pub description: Option<String>,
    pub url: Option<String>,
    pub timestamp: TimestampSettings,
    /// Minisign: the `.pub` file, relative paths taken from the
    /// configuration file's folder.
    pub public_key: Option<PathBuf>,
    /// Minisign: the trusted comment; the default when `None`.
    pub trusted_comment: Option<String>,
    /// The profile's settings as written, its timestamp servers among them,
    /// for messages about its key and its servers.
    pub written: AsWritten,
}

/// Asks the person for a value at a terminal.
pub trait Prompter {
    fn ask(&self, question: &str, secret: bool) -> Result<String, String>;
}

/// Where input values come from in this run.
pub struct Environment<'a> {
    /// Told each value an input's `command` gives, with its label
    /// (`${input.name}`), before anything could print it. The program sees
    /// an input's other sources itself (its flags, its prompt, `var`), but
    /// a command runs in here.
    pub note: &'a dyn Fn(&str, &str),
    /// Reads an environment variable.
    pub var: &'a dyn Fn(&str) -> Option<String>,
    /// Whether prompting is allowed: a terminal, and not CI.
    pub interactive: bool,
    pub prompter: Option<&'a dyn Prompter>,
    /// Values given on the command line (`--input name=value`).
    pub overrides: &'a BTreeMap<String, String>,
}

/// Reads a process environment variable; empty counts as unset.
pub fn process_var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Whether this looks like a CI run: `CI` set to anything but `false`/`0`.
/// GitHub Actions, GitLab, Azure Pipelines and others set it.
pub fn is_ci(var: &dyn Fn(&str) -> Option<String>) -> bool {
    var("CI").is_some_and(|v| !matches!(v.to_ascii_lowercase().as_str(), "false" | "0"))
}

impl<'a> Profile<'a> {
    pub fn name(&self) -> &'a str {
        self.name
    }

    fn error(&self, msg: impl fmt::Display) -> Error {
        let with = match &self.config.user_path {
            Some(user) if self.config.overridden.contains(self.name) => {
                format!(" (with settings from {})", user.display())
            }
            _ => String::new(),
        };
        Error(format!(
            "{}: profile \"{}\"{with}: {msg}",
            self.config.path.display(),
            written(self.name)
        ))
    }

    /// The settings that can hold placeholders, with their names.
    fn templated(&self) -> Vec<(&'static str, &'a str)> {
        let mut out = self.key_templated();
        out.extend(self.common_templated());
        out
    }

    /// Settings that don't concern the key: what an agent's client needs.
    fn common_templated(&self) -> Vec<(&'static str, &'a str)> {
        let m = self.model;
        let mut out: Vec<(&'static str, &'a str)> = [
            ("description", m.description.as_deref()),
            ("url", m.url.as_deref()),
            ("public_key", m.public_key.as_deref()),
            ("trusted_comment", m.trusted_comment.as_deref()),
        ]
        .into_iter()
        .filter_map(|(name, v)| v.map(|v| (name, v)))
        .collect();
        if let Some(TimestampModel::On(t)) = &m.timestamp {
            for u in &t.urls {
                out.push(("timestamp.urls", u.as_str()));
            }
        }
        out
    }

    /// The key's settings, apart from a login's one-time code.
    fn key_templated(&self) -> Vec<(&'static str, &'a str)> {
        let m = self.model;
        let mut out = Vec::new();
        let key_text = match &m.key {
            Some(KeyModel::Text(t)) => Some(t),
            Some(KeyModel::Select(k)) => k.label.as_ref(),
            None => None,
        };
        let module = m.module.as_ref().and_then(module_for_this_os);
        for (name, value) in [
            ("key", key_text.map(String::as_str)),
            ("cert", m.cert.as_deref()),
            ("password", m.password.as_deref()),
            ("module", module),
            ("token", m.token.as_deref()),
            ("serial", m.serial.as_deref()),
            ("pin", m.pin.as_deref()),
            ("email", m.email.as_deref()),
            ("client_id", m.client_id.as_deref()),
            ("client_secret", m.client_secret.as_deref()),
            ("card", m.card.as_deref()),
            ("endpoint", m.endpoint.as_deref()),
            ("account", m.account.as_deref()),
            ("certificate_profile", m.certificate_profile.as_deref()),
            ("tenant_id", m.tenant_id.as_deref()),
        ] {
            if let Some(v) = value {
                out.push((name, v));
            }
        }
        for v in m.env.values() {
            out.push(("env", v.as_str()));
        }
        if let Some(table) = self.server_table() {
            if let Some(token) = &table.token {
                out.push(("servers.token", token.as_str()));
            }
            for v in table.headers.values() {
                out.push(("servers.headers", v.as_str()));
            }
        }
        out
    }

    /// The user's `[servers]` table for a remote profile's server.
    fn server_table(&self) -> Option<&'a ServerModel> {
        if self.model.provider != "remote" {
            return None;
        }
        self.config.server_table(self.model.server.as_deref()?)
    }

    /// A remote profile's pinned audit log keys: its own `log_key`, then
    /// those the `log_key` of its server's `[servers."URL"]` in the user's
    /// own file pins that aren't among them. The server's checkpoints must
    /// be signed by every one, so together they must still be one log's
    /// keys, at most one of each kind.
    fn pinned_log_keys(&self) -> Result<Vec<endorse_core::tlog::Verifier>, String> {
        let own = match &self.model.log_key {
            Some(keys) => log_keys(keys)?,
            None => Vec::new(),
        };
        let Some(given) = self.server_table().and_then(|t| t.log_key.as_ref()) else {
            return Ok(own);
        };
        let url = self.model.server.as_deref().unwrap_or_default();
        let theirs =
            log_keys(given).map_err(|e| format!("[servers.\"{url}\"] in your own file: {e}"))?;
        let mut keys = own;
        for key in theirs {
            if keys.contains(&key) {
                continue;
            }
            if let Some(first) = keys.first()
                && key.name() != first.name()
            {
                return Err(format!(
                    "the `log_key` your own file pins for {url} holds keys named {:?}, and the \
                     profile's `log_key` keys named {:?}, but a log's keys all have its name",
                    key.name(),
                    first.name()
                ));
            }
            if let Some(same) = keys.iter().find(|k| k.algorithm() == key.algorithm()) {
                return Err(format!(
                    "the `log_key` your own file pins for {url} holds the {} key {}, and the \
                     profile's `log_key` the {} key {}, but a log has at most one of each kind",
                    key.algorithm(),
                    key.describe(),
                    same.algorithm(),
                    same.describe()
                ));
            }
            keys.push(key);
        }
        Ok(keys)
    }

    /// Settings resolved only when needed: the login's one-time code.
    fn deferred(&self) -> Vec<(&'static str, &'a str)> {
        let m = self.model;
        [("otp", m.otp.as_deref()), ("seed", m.seed.as_deref())]
            .into_iter()
            .filter_map(|(name, v)| v.map(|v| (name, v)))
            .collect()
    }

    /// Checks the profile without resolving anything: a known provider
    /// with its required settings, valid placeholders that name declared
    /// inputs, inputs with somewhere to come from, digest names.
    pub fn check(&self) -> Result<(), Error> {
        let m = self.model;
        if m.provider.is_empty() {
            return Err(self.error(format!(
                "`provider` is missing; this version supports: {}",
                PROVIDERS.join(", ")
            )));
        }
        if !PROVIDERS.contains(&m.provider.as_str()) {
            return Err(self.error(format!(
                "unknown provider \"{}\"; this version supports: {}",
                m.provider,
                PROVIDERS.join(", ")
            )));
        }
        let provider = m.provider.as_str();
        match provider {
            "file" => {
                if !matches!(m.key, Some(KeyModel::Text(_))) {
                    return Err(
                        self.error("the file provider needs `key`, the path of the key file")
                    );
                }
            }
            "pkcs11" => {
                if m.module.is_none() {
                    return Err(self.error(format!(
                        "the pkcs11 provider needs `module`, the token's PKCS#11 library; set it \
                         in your own file ({}), under [profiles.{}]",
                        self.config.user_file, self.name
                    )));
                }
                if m.password.is_some() {
                    return Err(self.error("`password` is for key files; a token uses `pin`"));
                }
                let chosen = [m.token.is_some(), m.serial.is_some(), m.slot.is_some()];
                if chosen.iter().filter(|b| **b).count() > 1 {
                    return Err(self.error("give at most one of `token`, `serial` and `slot`"));
                }
                if let Some(KeyModel::Select(k)) = &m.key {
                    if let Some(id) = &k.id
                        && parse_hex(id).is_none()
                    {
                        return Err(self.error(format!("`key.id` \"{id}\" isn't hex")));
                    }
                    if k.label.is_none() && k.id.is_none() {
                        return Err(self.error("`key` needs `label`, `id` or both"));
                    }
                }
            }
            "certum" => {
                let missing: Vec<&str> = [
                    ("email", m.email.is_none()),
                    ("client_id", m.client_id.is_none()),
                    ("client_secret", m.client_secret.is_none()),
                ]
                .into_iter()
                .filter_map(|(name, absent)| absent.then_some(name))
                .collect();
                if !missing.is_empty() {
                    return Err(self.error(format!(
                        "the certum provider needs `{}`",
                        missing.join("`, `")
                    )));
                }
                if m.otp.is_some() == m.seed.is_some() {
                    return Err(self.error(
                        "the certum provider needs one of `otp` (a one-time code) and `seed` (the TOTP seed)",
                    ));
                }
            }
            "azure" => {
                let auth = m.auth.as_deref().unwrap_or(CLIENT_SECRET);
                if ![CLIENT_SECRET, AZURE_CLI, GITHUB_OIDC].contains(&auth) {
                    return Err(self.error(format!(
                        "`auth` is \"{auth}\"; use \"{CLIENT_SECRET}\" (the default), \
                         \"{AZURE_CLI}\" or \"{GITHUB_OIDC}\""
                    )));
                }
                let cli = auth == AZURE_CLI;
                let mut needed = vec![
                    ("endpoint", m.endpoint.is_none()),
                    ("account", m.account.is_none()),
                    ("certificate_profile", m.certificate_profile.is_none()),
                ];
                if !cli {
                    needed.extend([
                        ("tenant_id", m.tenant_id.is_none()),
                        ("client_id", m.client_id.is_none()),
                    ]);
                }
                if auth == CLIENT_SECRET {
                    needed.push(("client_secret", m.client_secret.is_none()));
                }
                if auth == GITHUB_OIDC && m.client_secret.is_some() {
                    return Err(self.error(format!(
                        "`client_secret` isn't used with `auth = \"{GITHUB_OIDC}\"`, \
                         where the workflow's GitHub token stands in for it"
                    )));
                }
                let missing: Vec<&str> = needed
                    .into_iter()
                    .filter_map(|(name, absent)| absent.then_some(name))
                    .collect();
                if !missing.is_empty() {
                    return Err(self.error(format!(
                        "the azure provider needs `{}`",
                        missing.join("`, `")
                    )));
                }
                if cli && (m.client_id.is_some() || m.client_secret.is_some()) {
                    return Err(self.error(format!(
                        "`client_id` and `client_secret` aren't used with `auth = \"{AZURE_CLI}\"`, \
                         which signs as whoever ran `az login`"
                    )));
                }
                // The certificates last a few days, so without a timestamp
                // the signature would stop being trusted soon after.
                if matches!(m.timestamp, Some(TimestampModel::Off)) {
                    return Err(self.error(
                        "the azure provider's certificates last only days, so it needs timestamps; \
                         remove `timestamp = false`",
                    ));
                }
            }
            "remote" => {
                let Some(server) = &m.server else {
                    return Err(self.error(
                        "the remote provider needs `server`, the signing server's URL, such as \
                         https://sign.example.com",
                    ));
                };
                server_url(server).map_err(|e| self.error(e))?;
                match &m.key {
                    None => {}
                    Some(KeyModel::Text(name)) if plain_text(name).as_ref() == Some(name) => {}
                    Some(_) => {
                        return Err(self.error(
                            "`key` is the key's name on the signing server: plain text, with no \
                             placeholders",
                        ));
                    }
                }
                if session_of(m) == "agent" {
                    return Err(self.error(
                        "`session = \"agent\"` hands the key to an agent, but with the remote \
                         provider the signing server holds the key; leave `session` out",
                    ));
                }
                self.pinned_log_keys().map_err(|e| self.error(e))?;
            }
            _ => {}
        }
        let format = match m.format.as_deref() {
            None => Format::Authenticode,
            Some(name) => Format::from_name(name).ok_or_else(|| {
                self.error(format!(
                    "`format` is \"{name}\"; use \"{AUTHENTICODE}\" (the default) or \"{MINISIGN}\""
                ))
            })?,
        };
        if let Some(name) = m.if_signed.as_deref() {
            let mode =
                IfSigned::parse(name).map_err(|e| self.error(format!("`if_signed`: {e}")))?;
            if mode == IfSigned::Append && format == Format::Minisign {
                return Err(self.error(format!(
                    "`if_signed`: \"{APPEND}\" adds an Authenticode signature beside the ones in \
                     a PE file; a Minisign signature is a file of its own, so there is nothing \
                     to add to. Use \"{REPLACE}\", \"{REFUSE}\" or \"{SKIP}\""
                )));
            }
        }
        if format == Format::Minisign && !matches!(provider, "file" | "remote") {
            return Err(self.error(format!(
                "`format = \"{MINISIGN}\"` works only with the file provider for now (a minisign \
                 secret key file), not {provider}, or through a signing server (the remote \
                 provider)"
            )));
        }
        // Settings that belong to the other format.
        let by_format: &[(&str, bool, Format)] = &[
            ("cert", m.cert.is_some(), Format::Authenticode),
            ("digest", m.digest.is_some(), Format::Authenticode),
            ("description", m.description.is_some(), Format::Authenticode),
            ("url", m.url.is_some(), Format::Authenticode),
            ("timestamp", m.timestamp.is_some(), Format::Authenticode),
            ("public_key", m.public_key.is_some(), Format::Minisign),
            (
                "trusted_comment",
                m.trusted_comment.is_some(),
                Format::Minisign,
            ),
        ];
        let stray: Vec<String> = by_format
            .iter()
            .filter(|(_, set, only)| *set && *only != format)
            .map(|(name, _, only)| format!("`{name}` is for the {only} format"))
            .collect();
        if !stray.is_empty() {
            return Err(self.error(format!("{}, not {format}", stray.join("; "))));
        }
        match session_of(m) {
            "login" | "agent" => {}
            "cache" if provider == "certum" => {}
            "cache" => {
                return Err(self.error(format!(
                    "`session = \"cache\"` is for the certum provider, not {provider}"
                )));
            }
            other => {
                return Err(self.error(format!(
                    "`session` is \"{other}\"; use \"login\", \"agent\" or (certum) \"cache\""
                )));
            }
        }
        if provider == "pkcs11" && m.concurrent.is_some() {
            return Err(self.error(
                "`concurrent` is for the certum, azure and file providers, not pkcs11: a token \
                 signs one at a time, so leave it out",
            ));
        }
        // Settings that belong to other providers.
        let specific: &[(&str, bool, &[&str])] = &[
            ("key", m.key.is_some(), &["file", "pkcs11"]),
            ("password", m.password.is_some(), &["file"]),
            ("module", m.module.is_some(), &["pkcs11"]),
            ("token", m.token.is_some(), &["pkcs11"]),
            ("serial", m.serial.is_some(), &["pkcs11"]),
            ("slot", m.slot.is_some(), &["pkcs11"]),
            ("pin", m.pin.is_some(), &["pkcs11"]),
            ("env", !m.env.is_empty(), &["pkcs11"]),
            ("email", m.email.is_some(), &["certum"]),
            ("otp", m.otp.is_some(), &["certum"]),
            ("seed", m.seed.is_some(), &["certum"]),
            ("client_id", m.client_id.is_some(), &["certum", "azure"]),
            (
                "client_secret",
                m.client_secret.is_some(),
                &["certum", "azure"],
            ),
            ("card", m.card.is_some(), &["certum"]),
            ("endpoint", m.endpoint.is_some(), &["certum", "azure"]),
            ("cert", m.cert.is_some(), &["file", "pkcs11", "certum"]),
            ("account", m.account.is_some(), &["azure"]),
            (
                "certificate_profile",
                m.certificate_profile.is_some(),
                &["azure"],
            ),
            ("tenant_id", m.tenant_id.is_some(), &["azure"]),
            ("auth", m.auth.is_some(), &["azure"]),
            ("server", m.server.is_some(), &["remote"]),
            ("log_key", m.log_key.is_some(), &["remote"]),
            (
                "concurrent",
                m.concurrent.is_some(),
                &["certum", "azure", "file"],
            ),
            ("retries", m.retries.is_some(), &["certum", "azure"]),
            ("retry_wait", m.retry_wait.is_some(), &["certum", "azure"]),
            ("max_wait", m.max_wait.is_some(), &["certum", "azure"]),
            ("batch", m.batch.is_some(), &["certum"]),
        ];
        // A remote profile's `key` is the key's name on the server, checked
        // above; the other providers' messages don't mention it.
        let stray: Vec<String> = specific
            .iter()
            .filter(|(name, _, _)| !(provider == "remote" && *name == "key"))
            .filter(|(_, set, allowed)| *set && !allowed.contains(&provider))
            .map(|(name, _, allowed)| match allowed {
                [one] => format!("`{name}` is for the {one} provider"),
                [rest @ .., last] => {
                    format!(
                        "`{name}` is for the {} and {last} providers",
                        rest.join(", ")
                    )
                }
                [] => unreachable!("every setting names a provider"),
            })
            .collect();
        if !stray.is_empty() {
            return Err(self.error(format!("{}, not {provider}", stray.join("; "))));
        }
        check_pacing(
            "",
            m.concurrent,
            m.retries,
            m.retry_wait.as_deref(),
            m.max_wait.as_deref(),
        )
        .map_err(|e| self.error(e))?;
        if let Some(n) = m.batch
            && !(1..=MAX_BATCH).contains(&n)
        {
            return Err(self.error(format!("`batch` is {n}; it must be 1 to {MAX_BATCH}")));
        }
        if let Some(TimestampModel::On(t)) = &m.timestamp {
            check_pacing(
                "timestamp.",
                t.concurrent,
                t.retries,
                t.retry_wait.as_deref(),
                t.max_wait.as_deref(),
            )
            .map_err(|e| self.error(e))?;
        }
        for (name, input) in &m.inputs {
            if input.env.is_none() && input.prompt.is_none() && input.command.is_none() {
                return Err(self.error(format!(
                    "input \"{name}\" needs `env`, `prompt` or (in your own file) `command`"
                )));
            }
            if input.command.as_ref().is_some_and(|c| c.is_empty()) {
                return Err(self.error(format!(
                    "input \"{name}\": `command` needs at least the program"
                )));
            }
        }
        for (setting, value) in self.templated().into_iter().chain(self.deferred()) {
            let parts =
                template::parse(value).map_err(|e| self.error(format!("`{setting}`: {e}")))?;
            for part in parts {
                if let Part::Input(input) = part
                    && !m.inputs.contains_key(&input)
                {
                    return Err(self.error(format!(
                        "`{setting}` uses ${{input.{input}}}, but there's no [profiles.{}.inputs.{input}]",
                        self.name
                    )));
                }
            }
        }
        let digests = [
            ("digest", m.digest.as_deref()),
            (
                "timestamp.digest",
                match &m.timestamp {
                    Some(TimestampModel::On(t)) => t.digest.as_deref(),
                    _ => None,
                },
            ),
        ];
        for (setting, value) in digests {
            if let Some(v) = value
                && DigestAlgorithm::from_name(v).is_none()
            {
                return Err(self.error(format!(
                    "`{setting}` is \"{v}\"; use sha256, sha384 or sha512"
                )));
            }
        }
        Ok(())
    }

    /// Resolves everything needed to sign. Every input is resolved before
    /// any key is touched; all the missing ones are reported together.
    /// A Certum login's code is resolved later ([`Profile::login_code`]),
    /// but when every run logs in, it's checked for here too.
    ///
    /// With `session = "agent"`, the key is the agent's: only the settings
    /// that don't concern it are resolved, and the provider is
    /// [`Provider::Agent`].
    pub fn resolve(&self, env: &Environment<'_>) -> Result<Resolved, Error> {
        match session_of(self.model) {
            "agent" => self.resolve_for_agent(env),
            "cache" => self.resolve_with(env, false),
            _ => self.resolve_with(env, true),
        }
    }

    /// Resolves the key itself, whatever `session` says: for the agent,
    /// which opens it. A login is certain, so its code is checked for.
    pub fn resolve_key(&self, env: &Environment<'_>) -> Result<Resolved, Error> {
        self.resolve_with(env, true)
    }

    /// Every input the profile uses, asked for now if it has to be: what
    /// `endorse agent start` hands to the agent, which can't prompt.
    pub fn input_values(
        &self,
        env: &Environment<'_>,
    ) -> Result<BTreeMap<String, Zeroizing<String>>, Error> {
        let values = Values::new(self, env);
        values.prefetch(
            self.templated()
                .into_iter()
                .chain(self.deferred())
                .map(|(_, v)| v),
            std::iter::empty(),
        )?;
        Ok(values.inputs.take())
    }

    /// The kind of signature the profile makes (checked when loaded).
    pub fn format(&self) -> Format {
        self.model
            .format
            .as_deref()
            .and_then(Format::from_name)
            .unwrap_or_default()
    }

    /// What the profile does with a file that already has a signature of its
    /// format (checked when loaded).
    pub fn if_signed(&self) -> IfSigned {
        self.model
            .if_signed
            .as_deref()
            .and_then(|name| IfSigned::parse(name).ok())
            .unwrap_or_default()
    }

    /// The provider the profile names, such as `file` or `remote`, before
    /// anything is resolved (checked when loaded).
    pub fn provider(&self) -> &'a str {
        &self.model.provider
    }

    /// Whether the profile's key is held by an agent (`session = "agent"`).
    pub fn uses_agent(&self) -> bool {
        session_of(self.model) == "agent"
    }

    fn resolve_for_agent(&self, env: &Environment<'_>) -> Result<Resolved, Error> {
        let values = Values::new(self, env);
        values.prefetch(
            self.common_templated().into_iter().map(|(_, v)| v),
            std::iter::empty(),
        )?;
        self.finish(Provider::Agent, &values)
    }

    /// As [`resolve`](Self::resolve), without checking that a login's code
    /// could be had: for `endorse logout`, which never logs in.
    pub fn resolve_without_code(&self, env: &Environment<'_>) -> Result<Resolved, Error> {
        self.resolve_with(env, false)
    }

    fn resolve_with(&self, env: &Environment<'_>, check_code: bool) -> Result<Resolved, Error> {
        let values = Values::new(self, env);
        let deferred = if check_code {
            self.deferred()
        } else {
            Vec::new()
        };
        values.prefetch(
            self.templated().into_iter().map(|(_, v)| v),
            deferred.into_iter().map(|(_, v)| v),
        )?;
        let provider = self.provider_from(&values)?;
        self.finish(provider, &values)
    }

    /// Resolves only the provider: the settings that say where the key is
    /// and how to reach it. For commands that sign nothing, such as
    /// `endorse log`, so an input that only the description or a timestamp
    /// URL uses isn't asked for.
    pub fn resolve_provider(&self, env: &Environment<'_>) -> Result<Provider, Error> {
        let values = Values::new(self, env);
        values.prefetch(
            self.key_templated().into_iter().map(|(_, v)| v),
            std::iter::empty(),
        )?;
        self.provider_from(&values)
    }

    fn provider_from(&self, values: &Values<'_, '_>) -> Result<Provider, Error> {
        let m = self.model;
        let text = |setting: &str, v: &Option<String>| -> Result<Option<String>, Error> {
            v.as_deref()
                .map(|v| values.expand(setting, v).map(|z| z.to_string()))
                .transpose()
        };
        let path = |setting: &str, v: &Option<String>| -> Result<Option<PathBuf>, Error> {
            Ok(text(setting, v)?.map(|p| self.config.dir.join(p)))
        };
        let provider = match m.provider.as_str() {
            "file" => Provider::File {
                key: match &m.key {
                    Some(KeyModel::Text(k)) => self.config.dir.join(&*values.expand("key", k)?),
                    _ => unreachable!("checked: the file provider needs a key path"),
                },
                cert: path("cert", &m.cert)?,
                password: m
                    .password
                    .as_deref()
                    .map(|v| values.expand("password", v))
                    .transpose()?,
                concurrent: m.concurrent,
            },
            "pkcs11" => {
                let module = m
                    .module
                    .as_ref()
                    .and_then(module_for_this_os)
                    .ok_or_else(|| {
                        self.error(format!(
                            "`module` has no path for {}; add module.{}",
                            std::env::consts::OS,
                            std::env::consts::OS
                        ))
                    })?;
                // A relative path would be taken inside the repository,
                // which would hand it the choice of library again.
                let template = module;
                let module = values.expand("module", template)?.to_string();
                if !Path::new(&module).is_absolute() {
                    // The setting as written, not what it was filled in to.
                    return Err(self.error(format!(
                        "`module` is {}; give the library's full path",
                        written(&format!("{template:?}"))
                    )));
                }
                let (key_label, key_id) = match &m.key {
                    Some(KeyModel::Text(label)) => {
                        (Some(values.expand("key", label)?.to_string()), None)
                    }
                    Some(KeyModel::Select(k)) => (
                        k.label
                            .as_deref()
                            .map(|l| values.expand("key", l).map(|z| z.to_string()))
                            .transpose()?,
                        k.id.as_deref().and_then(parse_hex),
                    ),
                    None => (None, None),
                };
                let token = if let Some(t) = &m.token {
                    TokenChoice::Label(values.expand("token", t)?.to_string())
                } else if let Some(s) = &m.serial {
                    TokenChoice::Serial(values.expand("serial", s)?.to_string())
                } else if let Some(slot) = m.slot {
                    TokenChoice::Slot(slot)
                } else {
                    TokenChoice::Only
                };
                Provider::Pkcs11 {
                    module: PathBuf::from(module),
                    token,
                    key_label,
                    key_id,
                    cert: path("cert", &m.cert)?,
                    pin: m
                        .pin
                        .as_deref()
                        .map(|v| values.expand("pin", v))
                        .transpose()?,
                    env: m
                        .env
                        .iter()
                        .map(|(k, v)| Ok((k.clone(), values.expand("env", v)?)))
                        .collect::<Result<_, Error>>()?,
                }
            }
            "certum" => {
                let required =
                    |setting: &str, v: &Option<String>| -> Result<Zeroizing<String>, Error> {
                        let v = v
                            .as_deref()
                            .unwrap_or_else(|| unreachable!("checked: {setting}"));
                        values.expand(setting, v)
                    };
                // Refused when the file was read if the project's profile
                // said certum; this catches a provider set in the user's file.
                if self.config.project_endpoints.contains(self.name) {
                    return Err(
                        self.error(certum_endpoint_refused(&self.config.user_file, self.name))
                    );
                }
                Provider::Certum {
                    endpoint: text("endpoint", &m.endpoint)?,
                    email: required("email", &m.email)?.to_string(),
                    code: if m.otp.is_some() {
                        CodeSource::Otp
                    } else {
                        CodeSource::Seed
                    },
                    session: match m.session.as_deref() {
                        Some("cache") => SessionMode::Cache,
                        _ => SessionMode::Login,
                    },
                    client_id: required("client_id", &m.client_id)?,
                    client_secret: required("client_secret", &m.client_secret)?,
                    card: text("card", &m.card)?,
                    cert: path("cert", &m.cert)?,
                    pacing: self.pacing(),
                    batch: m.batch,
                }
            }
            "azure" => {
                let required =
                    |setting: &str, v: &Option<String>| -> Result<Zeroizing<String>, Error> {
                        let v = v
                            .as_deref()
                            .unwrap_or_else(|| unreachable!("checked: {setting}"));
                        values.expand(setting, v)
                    };
                let login = match m.auth.as_deref() {
                    Some(AZURE_CLI) => AzureLogin::AzureCli {
                        tenant_id: text("tenant_id", &m.tenant_id)?,
                    },
                    Some(GITHUB_OIDC) => AzureLogin::GitHubOidc {
                        tenant_id: required("tenant_id", &m.tenant_id)?.to_string(),
                        client_id: required("client_id", &m.client_id)?.to_string(),
                    },
                    _ => AzureLogin::ClientSecret {
                        tenant_id: required("tenant_id", &m.tenant_id)?.to_string(),
                        client_id: required("client_id", &m.client_id)?.to_string(),
                        client_secret: required("client_secret", &m.client_secret)?,
                    },
                };
                // The access token goes to the endpoint, so the project's
                // may only be Azure's own service, once its placeholders
                // are filled. One from the user's file is theirs to choose.
                let endpoint = required("endpoint", &m.endpoint)?.to_string();
                if self.config.project_endpoints.contains(self.name)
                    && !is_azure_endpoint(&endpoint)
                {
                    let as_written = m.endpoint.as_deref().unwrap_or_default();
                    return Err(self.error(azure_endpoint_refused(
                        as_written,
                        plain_text(as_written).is_none(),
                        &self.config.user_file,
                        self.name,
                    )));
                }
                Provider::Azure {
                    endpoint,
                    account: required("account", &m.account)?.to_string(),
                    certificate_profile: required("certificate_profile", &m.certificate_profile)?
                        .to_string(),
                    login,
                    pacing: self.pacing(),
                }
            }
            "remote" => {
                let as_written = m
                    .server
                    .as_deref()
                    .unwrap_or_else(|| unreachable!("checked: the remote provider needs a server"));
                let server = server_url(as_written).map_err(|e| self.error(e))?;
                let key = match &m.key {
                    Some(KeyModel::Text(name)) => name.clone(),
                    _ => self.name.to_string(),
                };
                let table = self.server_table();
                Provider::Remote {
                    server,
                    key,
                    token: table
                        .and_then(|t| t.token.as_deref())
                        .map(|v| values.expand("servers.token", v))
                        .transpose()?,
                    headers: table
                        .map(|t| {
                            t.headers
                                .iter()
                                .map(|(name, v)| {
                                    Ok((name.clone(), values.expand("servers.headers", v)?))
                                })
                                .collect::<Result<_, Error>>()
                        })
                        .transpose()?
                        .unwrap_or_default(),
                    // Made of the files' text (keys, the URL) alone.
                    log_keys: self
                        .pinned_log_keys()
                        .map_err(|e| self.error(written(&e)))?,
                }
            }
            other => return Err(self.error(format!("unknown provider \"{other}\""))),
        };
        Ok(provider)
    }

    /// The resolved profile around `provider`: the settings that don't
    /// concern the key.
    fn finish(&self, provider: Provider, values: &Values<'_, '_>) -> Result<Resolved, Error> {
        let m = self.model;
        let text = |setting: &str, v: &Option<String>| -> Result<Option<String>, Error> {
            v.as_deref()
                .map(|v| values.expand(setting, v).map(|z| z.to_string()))
                .transpose()
        };
        let public_key = text("public_key", &m.public_key)?.map(|p| self.config.dir.join(p));
        let (timestamp, servers) = self.timestamp_with(values)?;
        let mut written = self.as_written(&provider, public_key.as_deref());
        written.extend(&servers);
        Ok(Resolved {
            name: self.name.to_string(),
            format: self.format(),
            if_signed: self.if_signed(),
            provider,
            digest: m.digest.as_deref().and_then(DigestAlgorithm::from_name),
            description: text("description", &m.description)?,
            url: text("url", &m.url)?,
            timestamp,
            public_key,
            trusted_comment: text("trusted_comment", &m.trusted_comment)?,
            written,
        })
    }

    /// The text the files wrote for this profile that the program uses as
    /// it is ([`AsWritten::plain`]), before anything is resolved: for a
    /// command that resolves only part of the profile, such as `endorse
    /// log`. Paths written plainly are joined to the project's folder.
    pub fn written_plainly(&self) -> AsWritten {
        let m = self.model;
        let mut out = AsWritten::default();
        out.plain.push(self.name.to_string());
        // Not the settings that hold secrets: should one be written plainly
        // and quoted, it isn't one the net would have replaced either.
        const SECRETS: &[&str] = &[
            "password",
            "pin",
            "client_secret",
            "env",
            "servers.token",
            "servers.headers",
        ];
        for (setting, text) in self.templated() {
            if SECRETS.contains(&setting) {
                continue;
            }
            if let Some(plain) = plain_text(text) {
                if matches!(setting, "key" | "cert" | "public_key") {
                    out.plain
                        .push(self.config.dir.join(&plain).display().to_string());
                }
                out.plain.push(plain);
            }
        }
        if let Some(server) = &m.server {
            out.plain.push(server.clone());
            out.plain
                .extend(server.strip_suffix('/').map(str::to_string));
        }
        out
    }

    /// The profile's settings as written ([`AsWritten`]), with what the
    /// paths and `email` were filled in to.
    fn as_written(&self, provider: &Provider, public_key: Option<&Path>) -> AsWritten {
        let m = self.model;
        let dir = &self.config.dir;
        let mut out = AsWritten::default();
        let key_text = match &m.key {
            Some(KeyModel::Text(t)) => Some(t.as_str()),
            _ => None,
        };
        match provider {
            Provider::File { key, cert, .. } => {
                if let Some(text) = key_text {
                    out.path(text, key, dir);
                }
                if let (Some(text), Some(cert)) = (&m.cert, cert) {
                    out.path(text, cert, dir);
                }
            }
            Provider::Pkcs11 { module, cert, .. } => {
                if let Some(text) = m.module.as_ref().and_then(module_for_this_os) {
                    out.path(text, module, dir);
                }
                if let (Some(text), Some(cert)) = (&m.cert, cert) {
                    out.path(text, cert, dir);
                }
            }
            Provider::Certum { cert, email, .. } => {
                if let (Some(text), Some(cert)) = (&m.cert, cert) {
                    out.path(text, cert, dir);
                }
                if let Some(text) = &m.email {
                    out.value(text, email);
                }
            }
            Provider::Agent | Provider::Azure { .. } | Provider::Remote { .. } => {}
        }
        if let (Some(text), Some(used)) = (&m.public_key, public_key) {
            out.path(text, used, dir);
        }
        // Everything else written plainly, as the files wrote it.
        out.extend(&self.written_plainly());
        out
    }

    /// Resolves only the timestamp settings, for `endorse timestamp`,
    /// which needs no key and so no key inputs.
    pub fn timestamp(&self, env: &Environment<'_>) -> Result<TimestampSettings, Error> {
        self.timestamp_as_written(env).map(|(settings, _)| settings)
    }

    /// As [`timestamp`](Self::timestamp), with the servers as the files
    /// wrote them, for messages that name a server.
    pub fn timestamp_as_written(
        &self,
        env: &Environment<'_>,
    ) -> Result<(TimestampSettings, AsWritten), Error> {
        let values = Values::new(self, env);
        if let Some(TimestampModel::On(t)) = &self.model.timestamp {
            values.prefetch(t.urls.iter().map(String::as_str), std::iter::empty())?;
        }
        self.timestamp_with(&values)
    }

    /// The one-time code (`otp`) or seed (`seed`) of a Certum profile,
    /// asked for now if it has to be. Called only when a login happens.
    pub fn login_code(&self, env: &Environment<'_>) -> Result<Zeroizing<String>, Error> {
        let (setting, value) = self
            .deferred()
            .into_iter()
            .next()
            .ok_or_else(|| self.error("there's no `otp` or `seed`"))?;
        let values = Values::new(self, env);
        values.prefetch(std::iter::once(value), std::iter::empty())?;
        values.expand(setting, value)
    }

    /// The timestamp settings, and the servers as the files wrote them.
    fn timestamp_with(
        &self,
        values: &Values<'_, '_>,
    ) -> Result<(TimestampSettings, AsWritten), Error> {
        let unwritten = model::TimestampTable::default();
        let t = match &self.model.timestamp {
            Some(TimestampModel::Off) => {
                return Ok((
                    TimestampSettings {
                        enabled: false,
                        ..TimestampSettings::default()
                    },
                    AsWritten::default(),
                ));
            }
            Some(TimestampModel::On(t)) => t,
            None => &unwritten,
        };
        // The profile's own servers.
        let mut servers: Vec<String> = Vec::new();
        let mut written = AsWritten::default();
        for text in &t.urls {
            let url = values.expand("timestamp.urls", text)?;
            written.value(text, &url);
            add_server(&mut servers, &url);
        }
        if servers.is_empty() {
            match provider_timestamp_server(&self.model.provider) {
                Some(server) => servers.push(server.to_string()),
                None => servers = builtin_servers(),
            }
        }
        // An explicit list means only those, unless `fallback` says otherwise.
        if t.fallback.unwrap_or(t.urls.is_empty()) {
            for other in self.config.model.profiles.keys() {
                if other.as_str() == self.name {
                    continue;
                }
                if let Some(other) = self.config.named_profile(other) {
                    for server in other.servers_for_others() {
                        // Another profile's servers are written plainly.
                        written.plain.push(server.clone());
                        add_server(&mut servers, &server);
                    }
                }
            }
            for server in builtin_servers() {
                add_server(&mut servers, &server);
            }
        }
        let settings = TimestampSettings {
            enabled: true,
            servers,
            retries: t.retries,
            preflight: t.preflight.unwrap_or(true),
            digest: t.digest.as_deref().and_then(DigestAlgorithm::from_name),
            concurrent: t.concurrent,
            retry_wait: checked_duration(t.retry_wait.as_deref()),
            max_wait: checked_duration(t.max_wait.as_deref()),
        };
        Ok((settings, written))
    }

    /// The provider's pacing settings, checked when the file was read.
    fn pacing(&self) -> Pacing {
        let m = self.model;
        Pacing {
            concurrent: m.concurrent,
            retries: m.retries,
            retry_wait: checked_duration(m.retry_wait.as_deref()),
            max_wait: checked_duration(m.max_wait.as_deref()),
        }
    }

    /// The servers this profile offers other profiles as fallbacks: its
    /// `timestamp.urls` if it names any, else its provider's server. None
    /// from a Minisign profile or one with `timestamp = false`. A URL with
    /// a placeholder is left out: it needs this profile's inputs.
    fn servers_for_others(&self) -> Vec<String> {
        if self.format() != Format::Authenticode {
            return Vec::new();
        }
        match &self.model.timestamp {
            Some(TimestampModel::Off) => Vec::new(),
            Some(TimestampModel::On(t)) if !t.urls.is_empty() => {
                t.urls.iter().filter_map(|u| plain_text(u)).collect()
            }
            _ => provider_timestamp_server(&self.model.provider)
                .map(str::to_string)
                .into_iter()
                .collect(),
        }
    }
}

/// Input values for one resolution, each looked up (and asked for) once.
struct Values<'p, 'e> {
    profile: &'p Profile<'p>,
    env: &'p Environment<'e>,
    inputs: RefCell<BTreeMap<String, Zeroizing<String>>>,
}

impl<'p, 'e> Values<'p, 'e> {
    fn new(profile: &'p Profile<'p>, env: &'p Environment<'e>) -> Self {
        Self {
            profile,
            env,
            inputs: RefCell::new(BTreeMap::new()),
        }
    }

    /// Resolves every input and environment variable `values` use, and
    /// checks that those `deferred` uses could be resolved later (without
    /// asking yet), reporting all that are missing at once.
    fn prefetch<'v>(
        &self,
        values: impl Iterator<Item = &'v str>,
        deferred: impl Iterator<Item = &'v str>,
    ) -> Result<(), Error> {
        let mut missing = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for value in deferred {
            for part in template::parse(value).map_err(|e| self.profile.error(written(&e)))? {
                match part {
                    Part::Input(name) if seen.insert(format!("input.{name}")) => {
                        if let Err(e) = self.available(&name) {
                            missing.push(e);
                        }
                    }
                    Part::Env(var)
                        if seen.insert(format!("env.{var}")) && (self.env.var)(&var).is_none() =>
                    {
                        missing.push(format!("set {}", written(&var)));
                    }
                    _ => {}
                }
            }
        }
        for value in values {
            for part in template::parse(value).map_err(|e| self.profile.error(written(&e)))? {
                match part {
                    Part::Input(name) if seen.insert(format!("input.{name}")) => {
                        if let Err(e) = self.input(&name) {
                            missing.push(e);
                        }
                    }
                    Part::Env(var)
                        if seen.insert(format!("env.{var}")) && (self.env.var)(&var).is_none() =>
                    {
                        missing.push(format!("set {}", written(&var)));
                    }
                    _ => {}
                }
            }
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(self
                .profile
                .error(format!("missing values: {}", missing.join("; "))))
        }
    }

    /// Whether input `name` could be resolved, without asking for it.
    fn available(&self, name: &str) -> Result<(), String> {
        let spec: &InputModel = &self.profile.model.inputs[name];
        let given = self.env.overrides.contains_key(name)
            || spec
                .env
                .as_deref()
                .and_then(|e| (self.env.var)(e))
                .is_some()
            || spec.command.is_some()
            || (spec.prompt.is_some() && self.env.interactive && self.env.prompter.is_some());
        if given {
            Ok(())
        } else {
            Err(missing_input(name, spec))
        }
    }

    /// The value of input `name`: command line, then environment, then the
    /// user's command, then a prompt when allowed.
    fn input(&self, name: &str) -> Result<(), String> {
        if self.inputs.borrow().contains_key(name) {
            return Ok(());
        }
        let spec: &InputModel = &self.profile.model.inputs[name];
        let value = if let Some(v) = self.env.overrides.get(name) {
            v.clone()
        } else if let Some(v) = spec.env.as_deref().and_then(|e| (self.env.var)(e)) {
            v
        } else if let Some(argv) = &spec.command {
            let v = run_command(argv).map_err(|e| format!("input \"{}\": {e}", written(name)))?;
            (self.env.note)(&format!("${{input.{name}}}"), &v);
            self.inputs.borrow_mut().insert(name.to_string(), v);
            return Ok(());
        } else {
            match (&spec.prompt, self.env.prompter) {
                (Some(question), Some(prompter)) if self.env.interactive => prompter
                    .ask(question, spec.secret)
                    .map_err(|e| format!("input \"{}\": {e}", written(name)))?,
                _ => return Err(missing_input(name, spec)),
            }
        };
        self.inputs
            .borrow_mut()
            .insert(name.to_string(), Zeroizing::new(value));
        Ok(())
    }

    /// Fills in a value's placeholders. Everything it uses was prefetched.
    fn expand(&self, setting: &str, value: &str) -> Result<Zeroizing<String>, Error> {
        let mut out = Zeroizing::new(String::new());
        for part in template::parse(value).map_err(|e| self.profile.error(written(&e)))? {
            match part {
                Part::Text(t) => out.push_str(&t),
                Part::Input(name) => {
                    self.input(&name).map_err(|e| self.profile.error(e))?;
                    out.push_str(&self.inputs.borrow()[&name]);
                }
                Part::Env(var) => {
                    let v = (self.env.var)(&var).ok_or_else(|| {
                        self.profile
                            .error(format!("`{setting}` uses {}", missing_var(&var)))
                    })?;
                    out.push_str(&v);
                }
            }
        }
        Ok(out)
    }
}

/// Runs a user's input command and returns what it printed, without the
/// final line break. Standard input and error stay the terminal's, so a
/// password manager can ask for approval; the output is never shown.
fn run_command(argv: &[String]) -> Result<Zeroizing<String>, String> {
    let (program, args) = argv
        .split_first()
        .ok_or("`command` needs at least the program")?;
    // Your own file wrote the program's name.
    let shown = written(program);
    let out = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|e| format!("running `{shown}`: {e}"))?;
    let stdout = Zeroizing::new(out.stdout);
    if !out.status.success() {
        return Err(format!("`{shown}` failed ({})", out.status));
    }
    let text = std::str::from_utf8(&stdout).map_err(|_| format!("`{shown}` printed non-UTF-8"))?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if text.is_empty() {
        return Err(format!("`{shown}` printed nothing"));
    }
    Ok(Zeroizing::new(text.to_string()))
}

/// What to do about input `name` having no value. The names are the
/// files' text, and are marked.
fn missing_input(name: &str, spec: &InputModel) -> String {
    let name = written(name);
    match &spec.env {
        Some(var) if spec.prompt.is_some() => format!(
            "input \"{name}\": set {} (there's no prompt without a terminal, or in CI)",
            written(var)
        ),
        Some(var) => format!("input \"{name}\": set {}", written(var)),
        None => format!(
            "input \"{name}\": it can only be asked for at a terminal; pass --input {name}=VALUE"
        ),
    }
}

/// `${env.NAME}; set NAME`, for a variable a setting uses that isn't set.
fn missing_var(var: &str) -> String {
    format!(
        "{}; set {}",
        written(&format!("${{env.{var}}}")),
        written(var)
    )
}

#[cfg(test)]
mod tests;
