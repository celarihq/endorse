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

mod model;
mod template;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use endorse_core::DigestAlgorithm;
use zeroize::Zeroizing;

use model::{FileModel, InputModel, ProfileModel, TimestampModel};
use template::Part;

/// The file looked for in the current folder and those above it.
pub const FILE_NAME: &str = "endorse.toml";

/// Providers this version understands.
const PROVIDERS: &[&str] = &["file"];

/// A problem with the configuration, worded for the person reading it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// A loaded `endorse.toml`.
#[derive(Debug)]
pub struct Config {
    path: PathBuf,
    dir: PathBuf,
    model: FileModel,
}

impl Config {
    /// Reads and checks the file at `path`.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error(format!("reading {}: {e}", path.display())))?;
        Self::parse(&text, path)
    }

    /// Parses `text` as if read from `path` (which locates relative paths).
    pub fn parse(text: &str, path: &Path) -> Result<Self, Error> {
        let model: FileModel =
            toml::from_str(text).map_err(|e| Error(format!("{}: {e}", path.display())))?;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .to_path_buf();
        let config = Self {
            path: path.to_path_buf(),
            dir,
            model,
        };
        if let Some(name) = &config.model.default
            && !config.model.profiles.contains_key(name)
        {
            return Err(config.error(format!(
                "`default` names profile \"{name}\", which isn't defined"
            )));
        }
        for name in config.model.profiles.keys() {
            config.profile(Some(name))?.check()?;
        }
        Ok(config)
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
    ) -> Result<Option<Self>, Error> {
        match explicit.or(from_env) {
            Some(path) => Self::load(path).map(Some),
            None => Self::find_from(cwd).map(|p| Self::load(&p)).transpose(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn profile_names(&self) -> Vec<&str> {
        self.model.profiles.keys().map(String::as_str).collect()
    }

    /// The profile named `name`; without a name, the `default` one or the
    /// only one.
    pub fn profile(&self, name: Option<&str>) -> Result<Profile<'_>, Error> {
        let names = self.profile_names();
        let chosen = match name.or(self.model.default.as_deref()) {
            Some(n) => n,
            None if names.len() == 1 => names[0],
            None if names.is_empty() => {
                return Err(self.error("no profiles defined".to_string()));
            }
            None => {
                return Err(self.error(format!(
                    "several profiles ({}); choose one with --profile or set `default`",
                    names.join(", ")
                )));
            }
        };
        let (name, model) = self.model.profiles.get_key_value(chosen).ok_or_else(|| {
            self.error(format!(
                "no profile \"{chosen}\"; defined: {}",
                if names.is_empty() {
                    "none".to_string()
                } else {
                    names.join(", ")
                }
            ))
        })?;
        Ok(Profile {
            name,
            model,
            config: self,
        })
    }

    fn error(&self, msg: String) -> Error {
        Error(format!("{}: {msg}", self.path.display()))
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
    },
}

/// Timestamp settings from a profile. Flags override them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampSettings {
    /// `timestamp = false` turns timestamping off.
    pub enabled: bool,
    /// Servers to use; empty for the built-in list.
    pub urls: Vec<String>,
    /// Try the built-in list after `urls`.
    pub fallback: bool,
    pub retries: Option<u32>,
    pub preflight: bool,
    pub digest: Option<DigestAlgorithm>,
}

impl Default for TimestampSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            urls: Vec::new(),
            fallback: false,
            retries: None,
            preflight: true,
            digest: None,
        }
    }
}

/// A profile with every value resolved.
#[derive(Debug)]
pub struct Resolved {
    pub name: String,
    pub provider: Provider,
    pub digest: Option<DigestAlgorithm>,
    pub description: Option<String>,
    pub url: Option<String>,
    pub timestamp: TimestampSettings,
}

/// Asks the person for a value at a terminal.
pub trait Prompter {
    fn ask(&self, question: &str, secret: bool) -> Result<String, String>;
}

/// Where input values come from in this run.
pub struct Environment<'a> {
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
        Error(format!(
            "{}: profile \"{}\": {msg}",
            self.config.path.display(),
            self.name
        ))
    }

    /// The settings that can hold placeholders, with their names.
    fn templated(&self) -> Vec<(&'static str, &'a str)> {
        let m = self.model;
        let mut out = Vec::new();
        for (name, value) in [
            ("key", &m.key),
            ("cert", &m.cert),
            ("password", &m.password),
            ("description", &m.description),
            ("url", &m.url),
        ] {
            if let Some(v) = value {
                out.push((name, v.as_str()));
            }
        }
        if let Some(TimestampModel::On(t)) = &m.timestamp {
            for u in &t.urls {
                out.push(("timestamp.urls", u.as_str()));
            }
        }
        out
    }

    /// Checks the profile without resolving anything: a known provider
    /// with its required settings, valid placeholders that name declared
    /// inputs, inputs with somewhere to come from, digest names.
    pub fn check(&self) -> Result<(), Error> {
        let m = self.model;
        if !PROVIDERS.contains(&m.provider.as_str()) {
            return Err(self.error(format!(
                "unknown provider \"{}\"; this version supports: {}",
                m.provider,
                PROVIDERS.join(", ")
            )));
        }
        if m.provider == "file" && m.key.is_none() {
            return Err(self.error("the file provider needs `key`"));
        }
        for (name, input) in &m.inputs {
            if input.env.is_none() && input.prompt.is_none() {
                return Err(self.error(format!("input \"{name}\" needs `env`, `prompt` or both")));
            }
        }
        for (setting, value) in self.templated() {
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
    pub fn resolve(&self, env: &Environment<'_>) -> Result<Resolved, Error> {
        let values = Values::new(self, env);
        values.prefetch(self.templated().into_iter().map(|(_, v)| v))?;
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
                key: path("key", &m.key)?.expect("checked: file needs key"),
                cert: path("cert", &m.cert)?,
                password: m
                    .password
                    .as_deref()
                    .map(|v| values.expand("password", v))
                    .transpose()?,
            },
            other => return Err(self.error(format!("unknown provider \"{other}\""))),
        };
        Ok(Resolved {
            name: self.name.to_string(),
            provider,
            digest: m.digest.as_deref().and_then(DigestAlgorithm::from_name),
            description: text("description", &m.description)?,
            url: text("url", &m.url)?,
            timestamp: self.timestamp_with(&values)?,
        })
    }

    /// Resolves only the timestamp settings, for `endorse timestamp`,
    /// which needs no key and so no key inputs.
    pub fn timestamp(&self, env: &Environment<'_>) -> Result<TimestampSettings, Error> {
        let values = Values::new(self, env);
        if let Some(TimestampModel::On(t)) = &self.model.timestamp {
            values.prefetch(t.urls.iter().map(String::as_str))?;
        }
        self.timestamp_with(&values)
    }

    fn timestamp_with(&self, values: &Values<'_, '_>) -> Result<TimestampSettings, Error> {
        Ok(match &self.model.timestamp {
            None => TimestampSettings::default(),
            Some(TimestampModel::Off) => TimestampSettings {
                enabled: false,
                ..TimestampSettings::default()
            },
            Some(TimestampModel::On(t)) => TimestampSettings {
                enabled: true,
                urls: t
                    .urls
                    .iter()
                    .map(|u| values.expand("timestamp.urls", u).map(|z| z.to_string()))
                    .collect::<Result<_, _>>()?,
                fallback: t.fallback,
                retries: t.retries,
                preflight: t.preflight.unwrap_or(true),
                digest: t.digest.as_deref().and_then(DigestAlgorithm::from_name),
            },
        })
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

    /// Resolves every input and environment variable the values use,
    /// reporting all that are missing at once.
    fn prefetch<'v>(&self, values: impl Iterator<Item = &'v str>) -> Result<(), Error> {
        let mut missing = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for value in values {
            for part in template::parse(value).map_err(|e| self.profile.error(e))? {
                match part {
                    Part::Input(name) if seen.insert(format!("input.{name}")) => {
                        if let Err(e) = self.input(&name) {
                            missing.push(e);
                        }
                    }
                    Part::Env(var)
                        if seen.insert(format!("env.{var}")) && (self.env.var)(&var).is_none() =>
                    {
                        missing.push(format!("set {var}"));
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

    /// The value of input `name`: command line, then environment, then a
    /// prompt when allowed.
    fn input(&self, name: &str) -> Result<(), String> {
        if self.inputs.borrow().contains_key(name) {
            return Ok(());
        }
        let spec: &InputModel = &self.profile.model.inputs[name];
        let value = if let Some(v) = self.env.overrides.get(name) {
            v.clone()
        } else if let Some(v) = spec.env.as_deref().and_then(|e| (self.env.var)(e)) {
            v
        } else {
            match (&spec.prompt, self.env.prompter) {
                (Some(question), Some(prompter)) if self.env.interactive => prompter
                    .ask(question, spec.secret)
                    .map_err(|e| format!("input \"{name}\": {e}"))?,
                _ => {
                    return Err(match (&spec.env, &spec.prompt) {
                        (Some(var), Some(_)) => format!(
                            "input \"{name}\": set {var} (there's no prompt without a terminal, or in CI)"
                        ),
                        (Some(var), None) => format!("input \"{name}\": set {var}"),
                        (None, _) => format!(
                            "input \"{name}\": it can only be asked for at a terminal; pass --input {name}=VALUE"
                        ),
                    });
                }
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
        for part in template::parse(value).map_err(|e| self.profile.error(e))? {
            match part {
                Part::Text(t) => out.push_str(&t),
                Part::Input(name) => {
                    self.input(&name).map_err(|e| self.profile.error(e))?;
                    out.push_str(&self.inputs.borrow()[&name]);
                }
                Part::Env(var) => {
                    let v = (self.env.var)(&var).ok_or_else(|| {
                        self.profile
                            .error(format!("`{setting}` uses ${{env.{var}}}; set {var}"))
                    })?;
                    out.push_str(&v);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
