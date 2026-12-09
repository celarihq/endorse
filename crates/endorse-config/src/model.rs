//! `endorse.toml` as written: every table rejects unknown keys, so a typo
//! is an error with a line number rather than a setting silently ignored.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, MapAccess, Visitor};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileModel {
    /// The profile or flow used when none is named.
    pub default: Option<String>,
    /// Flows: each a name for a list of profiles that a run signs with, in
    /// order. Only in a project's file.
    #[serde(default)]
    pub flows: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileModel>,
}

/// One profile. Provider-specific settings sit beside the common ones and
/// are checked against the provider after parsing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileModel {
    /// Required in a project's file; a user's file may leave it out.
    #[serde(default)]
    pub provider: String,

    // Common to every provider.
    /// `authenticode` (the default) or `minisign`.
    pub format: Option<String>,
    /// `replace` (the default), `refuse` or `skip`: what to do with a file
    /// that already has a signature of the profile's format.
    pub if_signed: Option<String>,
    pub digest: Option<String>,
    pub description: Option<String>,
    pub url: Option<String>,
    pub timestamp: Option<TimestampModel>,
    #[serde(default)]
    pub inputs: BTreeMap<String, InputModel>,

    // format = "minisign"
    /// The `.pub` file: the key ID and public key a signature names.
    pub public_key: Option<String>,
    pub trusted_comment: Option<String>,

    // provider = "file": `key` is the key file, `cert` its certificates.
    // provider = "pkcs11": `key` picks the key, `cert` adds certificates.
    // provider = "certum": `cert` adds certificates (the intermediates).
    pub key: Option<KeyModel>,
    pub cert: Option<String>,
    pub password: Option<String>,

    // provider = "pkcs11"
    /// Only in a user's own file, as is `env`.
    pub module: Option<ModuleModel>,
    pub token: Option<String>,
    pub serial: Option<String>,
    pub slot: Option<u64>,
    pub pin: Option<String>,
    /// Environment variables set before the module is loaded.
    #[serde(default)]
    pub env: BTreeMap<String, String>,

    // provider = "certum"
    pub email: Option<String>,
    /// A one-time code, typed by someone.
    pub otp: Option<String>,
    /// The TOTP seed, so endorse makes the code itself.
    pub seed: Option<String>,
    /// Certum's OAuth client, or (azure) the service principal's.
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub card: Option<String>,
    /// Certum's service, only changed for testing; or (azure) the
    /// account's regional endpoint. A project's file may set only Azure's
    /// own service.
    pub endpoint: Option<String>,

    // provider = "azure"
    pub account: Option<String>,
    pub certificate_profile: Option<String>,
    pub tenant_id: Option<String>,
    /// `client-secret` (the default), `azure-cli` or `github-oidc`.
    pub auth: Option<String>,
    /// `login` (each run) or `cache` (keep the token in the OS keystore).
    pub session: Option<String>,

    // provider = "certum" or "azure": how the service's calls are paced.
    /// Signatures in progress at once with this key.
    pub concurrent: Option<u32>,
    /// Tries of one request in all, when the service says to slow down.
    pub retries: Option<u32>,
    /// The wait before the second try, as "1s"; it doubles after.
    pub retry_wait: Option<String>,
    /// The longest wait the service may ask for, as "30s".
    pub max_wait: Option<String>,
    /// certum only: the most digests one signature task carries.
    pub batch: Option<u32>,

    // provider = "remote": `key` is the key's name on the server.
    /// The signing server's URL.
    pub server: Option<String>,
    /// The server's audit log keys, every one of which must sign each
    /// signature's proof. Public, so a project's file may set it.
    pub log_key: Option<LogKeyModel>,
}

/// `log_key = "…"`, or a list of keys.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum LogKeyModel {
    One(String),
    Many(Vec<String>),
}

/// `key = "…"` (a file path, or for PKCS#11 a label), or `key = { label, id }`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum KeyModel {
    Text(String),
    Select(KeySelectModel),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeySelectModel {
    pub label: Option<String>,
    /// CKA_ID in hex.
    pub id: Option<String>,
}

/// `module = "…"`, or one path per operating system.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum ModuleModel {
    Path(String),
    PerOs(ModulePerOs),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModulePerOs {
    pub windows: Option<String>,
    pub linux: Option<String>,
    pub macos: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InputModel {
    /// Environment variable checked first.
    pub env: Option<String>,
    /// Question asked at a terminal when the variable isn't set.
    pub prompt: Option<String>,
    /// Hide what's typed, never log the value, zeroize it after use.
    #[serde(default)]
    pub secret: bool,
    /// A program to run for the value (its standard output), with its
    /// arguments; no shell. Only a user's own file may set this.
    pub command: Option<Vec<String>>,
}

/// A user's own file: settings that override single settings of the
/// same-named profile in any project.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UserFileModel {
    // Parsed only to check the file; the raw table is what gets merged.
    #[allow(dead_code)]
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileModel>,
    /// What to send each signing server, by its URL as profiles write it.
    #[serde(default)]
    pub servers: BTreeMap<String, ServerModel>,
}

/// `[servers."URL"]`, in a user's own file only.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServerModel {
    /// A bearer token to present, in place of GitHub Actions' ID token.
    pub token: Option<String>,
    /// Sent with every request to the server, for a proxy in front of it.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// The server's audit log keys, pinned for every profile that signs
    /// through it, beside the profile's own `log_key`.
    pub log_key: Option<LogKeyModel>,
}

/// `timestamp = false`, or a `[profiles.X.timestamp]` table.
#[derive(Debug)]
pub(crate) enum TimestampModel {
    Off,
    On(TimestampTable),
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TimestampTable {
    /// The profile's own servers, in place of its provider's.
    #[serde(default)]
    pub urls: Vec<String>,
    /// Whether the other profiles' servers and the built-in one follow the
    /// profile's own. `None` when not written: then yes without `urls`,
    /// and no with them.
    pub fallback: Option<bool>,
    pub retries: Option<u32>,
    pub preflight: Option<bool>,
    pub digest: Option<String>,
    /// Requests to one server at once.
    pub concurrent: Option<u32>,
    pub retry_wait: Option<String>,
    pub max_wait: Option<String>,
}

// By hand rather than `#[serde(untagged)]`, so a typo inside the table
// keeps its precise error instead of "did not match any variant".
impl<'de> Deserialize<'de> for TimestampModel {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = TimestampModel;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("`false` or a table of timestamp settings")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(if v {
                    TimestampModel::On(TimestampTable::default())
                } else {
                    TimestampModel::Off
                })
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                TimestampTable::deserialize(de::value::MapAccessDeserializer::new(map))
                    .map(TimestampModel::On)
            }
        }
        deserializer.deserialize_any(V)
    }
}
