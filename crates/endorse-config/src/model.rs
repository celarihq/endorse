//! `endorse.toml` as written: every table rejects unknown keys, so a typo
//! is an error with a line number rather than a setting silently ignored.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, MapAccess, Visitor};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileModel {
    /// The profile used when none is named.
    pub default: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileModel>,
}

/// One profile. Provider-specific settings sit beside the common ones and
/// are checked against the provider after parsing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileModel {
    pub provider: String,

    // Common to every provider.
    pub digest: Option<String>,
    pub description: Option<String>,
    pub url: Option<String>,
    pub timestamp: Option<TimestampModel>,
    #[serde(default)]
    pub inputs: BTreeMap<String, InputModel>,

    // provider = "file"
    pub key: Option<String>,
    pub cert: Option<String>,
    pub password: Option<String>,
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
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub fallback: bool,
    pub retries: Option<u32>,
    pub preflight: Option<bool>,
    pub digest: Option<String>,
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
