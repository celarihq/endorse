//! `endorse-server.toml`: the server's own tables, checked here, and its
//! `[profiles]`, which are endorse.toml's profiles written by someone the
//! server trusts, so nothing in them is restricted.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use endorse_config::Config;
use endorse_core::tlog;
use serde::Deserialize;
use serde::de::{self, Visitor};

use crate::audit::beside;
use crate::{Error, Listen};

/// GitHub Actions' issuer, whose workloads must name a repository by number;
/// an enterprise's own issuer is this followed by `/` and its name.
const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";
/// Signatures in progress at once across all keys, unless `[server]` says.
const DEFAULT_CONCURRENT: usize = 16;
const MAX_CONCURRENT: usize = 256;
/// The longest `log_name`, in characters.
const MAX_LOG_NAME: usize = 128;

/// The file as written. Every table refuses keys it doesn't know, so a
/// setting this version doesn't enforce is an error with its line.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileModel {
    server: ServerModel,
    #[serde(default)]
    listen: Vec<ListenModel>,
    #[serde(default)]
    issuers: BTreeMap<String, IssuerModel>,
    #[serde(default)]
    workloads: BTreeMap<String, WorkloadModel>,
    #[serde(default)]
    groups: BTreeMap<String, GroupModel>,
    #[serde(default)]
    policies: BTreeMap<String, PolicyModel>,
    /// endorse.toml's profiles, each with an optional `policy`, which is
    /// taken out before the rest is read as endorse.toml's.
    #[serde(default)]
    profiles: toml::Table,
    #[serde(default)]
    allow: Vec<AllowModel>,
    #[serde(default)]
    anchors: Vec<AnchorModel>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorModel {
    #[serde(rename = "type")]
    kind: String,
    path: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerModel {
    url: String,
    log: String,
    concurrent: Option<i64>,
    log_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListenModel {
    address: String,
    tls: Option<String>,
    trusted_proxy: Option<String>,
    client_address_header: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerModel {
    url: String,
    kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadModel {
    issuer: String,
    claims: BTreeMap<String, ClaimValue>,
    any_repository: Option<bool>,
}

/// A claim's pattern: a string, or an integer compared as its decimal text.
struct ClaimValue(String);

// By hand rather than `#[serde(untagged)]`, so a wrong type is named
// rather than "did not match any variant".
impl<'de> Deserialize<'de> for ClaimValue {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = ClaimValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string or an integer")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<ClaimValue, E> {
                Ok(ClaimValue(v.to_string()))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<ClaimValue, E> {
                Ok(ClaimValue(v.to_string()))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<ClaimValue, E> {
                Ok(ClaimValue(v.to_string()))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupModel {
    members: Vec<String>,
    policy: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyModel {
    workloads: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowModel {
    who: Vec<String>,
    keys: Vec<String>,
    can: Option<Vec<String>>,
}

/// What a policy lets workloads do with a key, least strict first, so the
/// strictest of several is the greatest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Strictness {
    Allow,
    Approve,
    Deny,
}

impl Strictness {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "allow" => Some(Self::Allow),
            "approve" => Some(Self::Approve),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

pub(crate) struct Workload {
    pub issuer: String,
    /// Claim name and pattern.
    pub claims: Vec<(String, String)>,
}

/// A checked `endorse-server.toml`.
pub(crate) struct Settings {
    pub path: PathBuf,
    pub url: String,
    pub log: PathBuf,
    /// The name the log's keys are made with, when it isn't to be taken
    /// from `url`.
    pub log_name: Option<String>,
    /// Signatures in progress at once across all keys.
    pub concurrent: usize,
    /// The files each checkpoint is copied to, besides `<log>.checkpoint`.
    pub anchors: Vec<PathBuf>,
    pub listen: Vec<Listen>,
    /// Issuer name to URL.
    pub issuers: BTreeMap<String, String>,
    pub workloads: BTreeMap<String, Workload>,
    /// For each workload, the groups it is in, directly or through others.
    pub groups_of: BTreeMap<String, BTreeSet<String>>,
    /// Each group's policy, for those that name one.
    pub group_policies: BTreeMap<String, Strictness>,
    /// Each profile's policy, for those that name one.
    pub key_policies: BTreeMap<String, Strictness>,
    /// Each `[[allow]]` as (who, keys).
    pub grants: Vec<(BTreeSet<String>, BTreeSet<String>)>,
    /// The profiles some `[[allow]]` names, in name order.
    pub granted_keys: BTreeSet<String>,
    pub profiles: Config,
}

impl Settings {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error(format!("reading {}: {e}", path.display())))?;
        Self::parse(&text, path)
    }

    /// Parses `text` as if read from `path`, which locates relative paths.
    pub fn parse(text: &str, path: &Path) -> Result<Self, Error> {
        let shown = path.display().to_string();
        let err = |table: &str, msg: String| Error(format!("{shown}: {table}: {msg}"));
        let file: FileModel = toml::from_str(text).map_err(|e| Error(format!("{shown}: {e}")))?;

        // [server]
        let url = file.server.url;
        if !url.starts_with("https://") {
            return Err(err(
                "[server]",
                format!("`url` is {url:?}; it must start with https://"),
            ));
        }
        if url.ends_with('/') {
            return Err(err(
                "[server]",
                format!(
                    "`url` is {url:?}; leave out the slash at the end, since tokens must be made \
                     out to exactly this"
                ),
            ));
        }
        if file.server.log.is_empty() {
            return Err(err(
                "[server]",
                "`log` is empty; name the file the audit log is written to".into(),
            ));
        }
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let log = dir.join(&file.server.log);
        let concurrent = match file.server.concurrent {
            None => DEFAULT_CONCURRENT,
            Some(n) => usize::try_from(n)
                .ok()
                .filter(|n| (1..=MAX_CONCURRENT).contains(n))
                .ok_or_else(|| {
                    err(
                        "[server]",
                        format!(
                            "`concurrent` is {n}; it must be 1 to {MAX_CONCURRENT}, the signatures \
                             in progress at once across all keys"
                        ),
                    )
                })?,
        };
        let log_name = match file.server.log_name {
            None => None,
            Some(name) => {
                let length = name.chars().count();
                if length > MAX_LOG_NAME {
                    return Err(err(
                        "[server]",
                        format!(
                            "`log_name` is {length} characters long; it must be at most \
                             {MAX_LOG_NAME}"
                        ),
                    ));
                }
                // Held to what a key's name may be, for both kinds of key,
                // here rather than at the first start.
                tlog::check_key_name(&name)
                    .map_err(|e| err("[server]", format!("`log_name` can't name the log: {e}")))?;
                Some(name)
            }
        };

        // [[anchors]]
        // Compared as resolved, so the same file by another spelling
        // (`sub/../audit.jsonl`, a link to the folder) is found.
        let mut anchors: Vec<PathBuf> = Vec::new();
        let mut seen: Vec<PathBuf> = Vec::new();
        let own = [
            (resolved(&log), "the audit log itself"),
            (
                resolved(&beside(&log, "checkpoint")),
                "the log's own checkpoint file",
            ),
            (resolved(&beside(&log, "key")), "the log's key file"),
        ];
        for (i, a) in file.anchors.iter().enumerate() {
            let table = format!("[[anchors]] number {}", i + 1);
            if a.kind != "file" {
                return Err(err(
                    &table,
                    format!("`type` is {:?}; only \"file\" is supported yet", a.kind),
                ));
            }
            let path = match a.path.as_deref() {
                None | Some("") => {
                    return Err(err(
                        &table,
                        "`path` is missing or empty; name the file each checkpoint is copied to"
                            .into(),
                    ));
                }
                Some(path) => dir.join(path),
            };
            let resolved_path = resolved(&path);
            if let Some((_, what)) = own.iter().find(|(p, _)| *p == resolved_path) {
                return Err(err(
                    &table,
                    format!(
                        "`path` is {}, which is {what}; an anchor must be a file of its own, \
                         best on another disk or machine",
                        path.display()
                    ),
                ));
            }
            if seen.contains(&resolved_path) {
                return Err(err(
                    &table,
                    format!(
                        "`path` is {}, as an anchor before it; name each file once",
                        path.display()
                    ),
                ));
            }
            seen.push(resolved_path);
            anchors.push(path);
        }

        // [[listen]]
        if file.listen.is_empty() {
            return Err(Error(format!(
                "{shown}: there's no [[listen]]; add one with the address to serve on, as in \
                 address = \"0.0.0.0:8080\" and tls = \"off\""
            )));
        }
        let mut listen = Vec::new();
        for (i, l) in file.listen.iter().enumerate() {
            let table = format!("[[listen]] number {}", i + 1);
            let address: SocketAddr = l.address.parse().map_err(|_| {
                err(
                    &table,
                    format!(
                        "`address` is {:?}, which isn't a socket address such as 0.0.0.0:8080",
                        l.address
                    ),
                )
            })?;
            match l.tls.as_deref() {
                Some("off") => {}
                None => {
                    return Err(err(
                        &table,
                        "`tls` is missing; this version serves plain HTTP behind a proxy that \
                         ends TLS, so write tls = \"off\""
                            .into(),
                    ));
                }
                Some(other) => {
                    return Err(err(
                        &table,
                        format!(
                            "`tls` is {other:?}; this version serves only plain HTTP behind a \
                             proxy that ends TLS, so it must be \"off\""
                        ),
                    ));
                }
            }
            let trusted_proxy = match &l.trusted_proxy {
                None => None,
                Some(text) => Some(text.parse::<IpAddr>().map_err(|_| {
                    err(
                        &table,
                        format!("`trusted_proxy` is {text:?}, which isn't an IP address"),
                    )
                })?),
            };
            let client_address_header = match &l.client_address_header {
                None => None,
                Some(name) => {
                    if hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
                        return Err(err(
                            &table,
                            format!(
                                "`client_address_header` is {name:?}, which isn't a header's name"
                            ),
                        ));
                    }
                    if trusted_proxy.is_none() {
                        return Err(err(
                            &table,
                            "`client_address_header` is set but `trusted_proxy` isn't; the header \
                             is taken only from the proxy named there, so name it"
                                .into(),
                        ));
                    }
                    Some(name.to_ascii_lowercase())
                }
            };
            listen.push(Listen {
                address,
                trusted_proxy,
                client_address_header,
            });
        }

        // [issuers]
        let mut issuers = BTreeMap::new();
        // The issuers whose tokens are GitHub Actions': GitHub's own, an
        // enterprise's own issuer under it, and those that say so (GitHub
        // Enterprise Server's, at a URL of its own).
        let mut github = BTreeSet::new();
        for (name, issuer) in file.issuers {
            let table = format!("[issuers.{name}]");
            if !issuer.url.starts_with("https://") {
                return Err(err(
                    &table,
                    format!("`url` is {:?}; it must start with https://", issuer.url),
                ));
            }
            match issuer.kind.as_deref() {
                None => {}
                Some("github") => {
                    github.insert(name.clone());
                }
                Some(other) => {
                    return Err(err(
                        &table,
                        format!(
                            "`kind` is {other:?}; the only kind there is yet is \"github\", for \
                             GitHub Enterprise Server's issuer"
                        ),
                    ));
                }
            }
            let under_github = issuer
                .url
                .strip_prefix(GITHUB_ISSUER)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
            if under_github {
                github.insert(name.clone());
            }
            issuers.insert(name, issuer.url);
        }

        // [workloads]
        let mut workloads = BTreeMap::new();
        for (name, w) in file.workloads {
            let table = format!("[workloads.{name}]");
            if !issuers.contains_key(&w.issuer) {
                return Err(err(
                    &table,
                    format!(
                        "`issuer` is \"{}\", which isn't an issuer; defined: {}",
                        w.issuer,
                        list_or_none(issuers.keys().map(String::as_str))
                    ),
                ));
            }
            if w.claims.is_empty() {
                return Err(err(
                    &table,
                    "`claims` is empty; a workload must match at least one claim, or it would \
                     match every token from its issuer"
                        .into(),
                ));
            }
            let claims: Vec<(String, String)> =
                w.claims.into_iter().map(|(k, v)| (k, v.0)).collect();
            let pins = |name: &str| {
                claims
                    .iter()
                    .any(|(claim, pattern)| claim == name && !pattern.contains('*'))
            };
            let any_repository = w.any_repository.unwrap_or(false);
            if github.contains(&w.issuer) {
                if !pins("repository_id") && !pins("repository_owner_id") {
                    return Err(err(
                        &table,
                        "a GitHub Actions workload must match `repository_id` or \
                         `repository_owner_id` exactly, with no *: a repository's or owner's name \
                         can be taken over by someone else, its number can't"
                            .into(),
                    ));
                }
                if pins("repository_id") && any_repository {
                    return Err(err(
                        &table,
                        "`any_repository = true` is for a workload that matches every repository \
                         of an owner, but this one matches `repository_id` exactly; leave it out"
                            .into(),
                    ));
                }
                if !pins("repository_id") && !any_repository {
                    return Err(err(
                        &table,
                        "this workload matches `repository_owner_id` but not `repository_id`, so \
                         it matches every repository of that owner, and any of them can set the \
                         other claims (an environment, a ref) to what it asks for; match \
                         `repository_id` too, or if every repository of the owner is meant, add \
                         any_repository = true"
                            .into(),
                    ));
                }
            } else if w.any_repository.is_some() {
                return Err(err(
                    &table,
                    format!(
                        "`any_repository` is only for a workload of a GitHub Actions issuer, and \
                         \"{}\" isn't one",
                        w.issuer
                    ),
                ));
            }
            workloads.insert(
                name,
                Workload {
                    issuer: w.issuer,
                    claims,
                },
            );
        }

        // [policies]
        let mut policies = BTreeMap::new();
        for (name, p) in &file.policies {
            let strictness = match p.workloads.as_deref() {
                None => Strictness::Allow,
                Some(value) => Strictness::from_name(value).ok_or_else(|| {
                    err(
                        &format!("[policies.{name}]"),
                        format!(
                            "`workloads` is {value:?}; use \"allow\" (the default), \"deny\" or \
                             \"approve\""
                        ),
                    )
                })?,
            };
            policies.insert(name.clone(), strictness);
        }
        let policy = |table: &str, name: &str| -> Result<Strictness, Error> {
            policies.get(name).copied().ok_or_else(|| {
                err(
                    table,
                    format!(
                        "`policy` is \"{name}\", which isn't a policy; defined: {}",
                        list_or_none(policies.keys().map(String::as_str))
                    ),
                )
            })
        };

        // [groups]
        let mut group_policies = BTreeMap::new();
        for (name, g) in &file.groups {
            let table = format!("[groups.{name}]");
            if workloads.contains_key(name) {
                return Err(err(
                    &table,
                    format!(
                        "\"{name}\" is the name of both a workload and a group; rename one of them"
                    ),
                ));
            }
            for member in &g.members {
                if !workloads.contains_key(member) && !file.groups.contains_key(member) {
                    return Err(err(
                        &table,
                        format!("`members` lists \"{member}\", which isn't a workload or a group"),
                    ));
                }
            }
            if let Some(p) = &g.policy {
                group_policies.insert(name.clone(), policy(&table, p)?);
            }
        }
        for name in file.groups.keys() {
            if let Some(cycle) = find_cycle(name, &file.groups, &mut Vec::new()) {
                return Err(err(
                    &format!("[groups.{name}]"),
                    format!(
                        "the groups contain each other in a circle ({}); a group can't be inside \
                         itself",
                        cycle.join(" → ")
                    ),
                ));
            }
        }
        let mut groups_of: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for workload in workloads.keys() {
            let mut found = BTreeSet::new();
            let mut frontier = vec![workload.clone()];
            while let Some(member) = frontier.pop() {
                for (group, g) in &file.groups {
                    if g.members.contains(&member) && found.insert(group.clone()) {
                        frontier.push(group.clone());
                    }
                }
            }
            groups_of.insert(workload.clone(), found);
        }

        // [profiles], without the server's own `policy`.
        let mut profiles = file.profiles;
        let mut key_policies = BTreeMap::new();
        for (name, profile) in profiles.iter_mut() {
            let table = format!("[profiles.{name}]");
            let Some(profile) = profile.as_table_mut() else {
                continue;
            };
            if profile.get("provider").and_then(toml::Value::as_str) == Some("remote") {
                return Err(err(
                    &table,
                    "`provider = \"remote\"` signs through another server, but this server signs \
                     with keys it holds itself; name the key's own provider"
                        .into(),
                ));
            }
            for (setting, why) in [
                (
                    "timestamp",
                    "the client timestamps its signatures; timestamps through the server come in \
                     a later version",
                ),
                (
                    "if_signed",
                    "what to do with a signed file is the client's to decide",
                ),
                (
                    "trusted_comment",
                    "the trusted comment is the client's to decide",
                ),
            ] {
                if profile.contains_key(setting) {
                    return Err(err(
                        &table,
                        format!("the server doesn't use `{setting}`, so leave it out: {why}"),
                    ));
                }
            }
            match profile.remove("policy") {
                None => {}
                Some(toml::Value::String(p)) => {
                    key_policies.insert(name.clone(), policy(&table, &p)?);
                }
                Some(other) => {
                    return Err(err(
                        &table,
                        format!(
                            "`policy` is {other}; it must be the name of a policy, as a string"
                        ),
                    ));
                }
            }
        }
        let mut table = toml::Table::new();
        table.insert("profiles".into(), toml::Value::Table(profiles));
        let config = Config::from_trusted_table(table, path)?;
        for name in config.profile_names() {
            let profile = config.profile(Some(name))?;
            if profile.uses_agent() {
                return Err(err(
                    &format!("[profiles.{name}]"),
                    "`session = \"agent\"` hands the key to an agent, but the server holds its \
                     keys itself; leave `session` out"
                        .into(),
                ));
            }
        }

        // [[allow]]
        let mut grants = Vec::new();
        let mut granted_keys = BTreeSet::new();
        for (i, a) in file.allow.iter().enumerate() {
            let table = format!("[[allow]] number {}", i + 1);
            if a.who.is_empty() || a.keys.is_empty() {
                return Err(err(
                    &table,
                    "`who` and `keys` must each name at least one".into(),
                ));
            }
            for who in &a.who {
                if !workloads.contains_key(who) && !file.groups.contains_key(who) {
                    return Err(err(
                        &table,
                        format!("`who` lists \"{who}\", which isn't a workload or a group"),
                    ));
                }
            }
            for key in &a.keys {
                if !config.profile_names().contains(&key.as_str()) {
                    return Err(err(
                        &table,
                        format!(
                            "`keys` lists \"{key}\", which isn't a profile; defined: {}",
                            list_or_none(config.profile_names().into_iter())
                        ),
                    ));
                }
            }
            match &a.can {
                None => {}
                Some(can) if can.is_empty() => {
                    return Err(err(
                        &table,
                        "`can` is empty; leave it out to allow signing".into(),
                    ));
                }
                Some(can) => {
                    if let Some(other) = can.iter().find(|c| c.as_str() != "sign") {
                        return Err(err(
                            &table,
                            format!(
                                "`can` lists \"{other}\", which isn't supported yet; only \"sign\" \
                                 is"
                            ),
                        ));
                    }
                }
            }
            granted_keys.extend(a.keys.iter().cloned());
            grants.push((
                a.who.iter().cloned().collect(),
                a.keys.iter().cloned().collect(),
            ));
        }

        Ok(Self {
            path: path.to_path_buf(),
            url,
            log,
            log_name,
            concurrent,
            anchors,
            listen,
            issuers,
            workloads,
            groups_of,
            group_policies,
            key_policies,
            grants,
            granted_keys,
            profiles: config,
        })
    }
}

/// `path` with its folder resolved (links followed, `..` taken out), so two
/// spellings of one file compare equal; as written when the folder can't be
/// resolved, as when it isn't there yet.
pub(crate) fn resolved(path: &Path) -> PathBuf {
    let folder = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match (std::fs::canonicalize(folder), path.file_name()) {
        (Ok(folder), Some(name)) => folder.join(name),
        _ => path.to_path_buf(),
    }
}

/// A circle of groups that `name` leads into, as the names along it.
fn find_cycle(
    name: &str,
    groups: &BTreeMap<String, GroupModel>,
    path: &mut Vec<String>,
) -> Option<Vec<String>> {
    if let Some(start) = path.iter().position(|p| p == name) {
        let mut cycle = path[start..].to_vec();
        cycle.push(name.to_string());
        return Some(cycle);
    }
    let group = groups.get(name)?;
    path.push(name.to_string());
    for member in &group.members {
        if let Some(cycle) = find_cycle(member, groups, path) {
            return Some(cycle);
        }
    }
    path.pop();
    None
}

/// `names` joined by ", ", or "none".
fn list_or_none<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let names: Vec<&str> = names.collect();
    if names.is_empty() {
        "none".into()
    } else {
        names.join(", ")
    }
}
