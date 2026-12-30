use crate::crypto_policy::validate_local_ssh_pin;
use crate::error::KeymakerError;
use crate::fs_guard::{default_config_root, read_private_file};
use crate::policy::{
    allow_noninteractive_keychain, allow_ssh_pin_sources, is_valid_env_name, is_valid_profile_name,
    ProfilePolicy,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KeymakerConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub machine_id: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
    #[serde(default)]
    pub ssh_targets: BTreeMap<String, SshTargetConfig>,
    #[serde(default)]
    pub mosh: Option<MoshConfig>,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProfileConfig {
    pub backend: String,
    pub vaults: Vec<String>,
    #[serde(default = "default_token_store")]
    pub token_store: String,
    #[serde(default)]
    pub keychain_service: Option<String>,
    #[serde(default)]
    pub keychain_noninteractive: bool,
    #[serde(default)]
    pub runtime_env: Option<String>,
    #[serde(default)]
    pub binary: Option<String>,
    #[serde(default)]
    pub keys: BTreeMap<String, String>,
    #[serde(default)]
    pub cache: Option<CacheConfig>,
}

/// Maximum allowed credential cache lifetime (7 days), mirroring Lean `maxCacheAgeSeconds`.
pub const MAX_CACHE_AGE_SECS: u64 = 604_800;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    pub store: String,
    pub keys: BTreeSet<String>,
    pub refresh_after: String,
    pub max_age: String,
    #[serde(default)]
    pub keychain_path: Option<PathBuf>,
}

impl CacheConfig {
    pub fn lifetimes(&self) -> Result<(u64, u64), KeymakerError> {
        fn seconds(value: &str) -> Option<u64> {
            let (digits, unit) = value.split_at_checked(value.len().checked_sub(1)?)?;
            let multiplier = match unit {
                "s" => 1,
                "m" => 60,
                "h" => 3600,
                "d" => 86_400,
                _ => return None,
            };
            digits.parse::<u64>().ok()?.checked_mul(multiplier)
        }
        let values = seconds(&self.refresh_after).zip(seconds(&self.max_age));
        match values {
            Some((refresh, max)) if refresh > 0 && refresh <= max && max <= MAX_CACHE_AGE_SECS => {
                Ok((refresh, max))
            }
            _ => Err(KeymakerError::Refusal(
                "cache requires 0 < refresh_after <= max_age <= 7d (s, m, h or d)".into(),
            )),
        }
    }
}

fn default_token_store() -> String {
    "file".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SshTargetConfig {
    pub profile: Option<String>,
    pub key_ref: Option<String>,
    #[serde(default)]
    pub auth: BTreeMap<String, SshAuthConfig>,
    #[serde(default)]
    pub public_key_ref: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    pub host: String,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_ttl")]
    pub ttl_seconds: u32,
    #[serde(default)]
    pub fixed_command: Option<String>,
    #[serde(default)]
    pub known_hosts: Option<PathBuf>,
    #[serde(default)]
    pub jump: Option<String>,
    #[serde(default)]
    pub mosh_bind_server: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SshAuthConfig {
    SshAgent {
        socket: PathBuf,
        public_key: String,
    },
    Vault {
        profile: String,
        key_ref: String,
        public_key: String,
    },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MoshConfig {
    pub frontend: PathBuf,
    pub frontend_sha256: String,
    pub client: PathBuf,
    pub client_sha256: String,
}

fn default_ttl() -> u32 {
    300
}

impl KeymakerConfig {
    pub fn load_default() -> Result<(PathBuf, Self), KeymakerError> {
        let root = default_config_root()?;
        let cfg = Self::load_from_root(&root)?;
        Ok((root, cfg))
    }

    pub fn load_from_root(root: &Path) -> Result<Self, KeymakerError> {
        let path = root.join("profiles.toml");
        let bytes = read_private_file(&path)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| KeymakerError::Refusal("profiles.toml is not valid UTF-8".into()))?;
        let cfg: Self = toml::from_str(&text)
            .map_err(|e| KeymakerError::Refusal(format!("invalid profiles.toml: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), KeymakerError> {
        if self.version != 1 {
            return Err(KeymakerError::Refusal(format!(
                "unsupported profiles.toml version {}; expected 1",
                self.version
            )));
        }
        if let Some(expected_host) = &self.machine_id {
            let actual = current_hostname()?;
            if actual != *expected_host {
                return Err(KeymakerError::Refusal(format!(
                    "machine binding mismatch: config expects '{expected_host}', host is '{actual}'"
                )));
            }
        }
        for (name, p) in &self.profiles {
            if !is_valid_profile_name(name) {
                return Err(KeymakerError::Refusal(format!(
                    "invalid profile name '{name}'"
                )));
            }
            if p.vaults.is_empty() || p.vaults.iter().any(|v| v.trim().is_empty()) {
                return Err(KeymakerError::Refusal(format!(
                    "profile '{name}' must pin at least one non-empty vault"
                )));
            }
            if !allow_noninteractive_keychain(&p.token_store, p.keychain_noninteractive) {
                return Err(KeymakerError::Refusal(format!(
                    "profile '{name}' keychain_noninteractive requires token_store = 'keychain'"
                )));
            }
            if let Some(cache) = &p.cache {
                if p.backend != "1password"
                    || !matches!(cache.store.as_str(), "os" | "keychain" | "systemd")
                    || !matches!(p.token_store.as_str(), "keychain" | "file")
                    || !p
                        .binary
                        .as_ref()
                        .is_some_and(|path| Path::new(path).is_absolute())
                    || (cache.store == "systemd" && cache.keychain_path.is_some())
                    || cache.keys.is_empty()
                    || !cache
                        .keys
                        .iter()
                        .all(|key| crate::cache::key_supported(key, p.keys.contains_key(key)))
                    || cache
                        .keychain_path
                        .as_ref()
                        .is_some_and(|path| !path.is_absolute())
                {
                    return Err(KeymakerError::Refusal(format!(
                        "profile '{name}' cache requires a local 1Password enrollment, an absolute provider binary, registered API keys and an OS store"
                    )));
                }
                cache.lifetimes()?;
            }
            for key_name in p.keys.keys() {
                if !is_valid_env_name(key_name) {
                    return Err(KeymakerError::Refusal(format!(
                        "profile '{name}' has invalid env key name '{key_name}'"
                    )));
                }
            }
        }
        for (tname, target) in &self.ssh_targets {
            if !allow_ssh_pin_sources(target.public_key.is_some(), target.public_key_ref.is_some())
            {
                return Err(KeymakerError::Refusal(format!(
                    "SSH target '{tname}' may configure only one public key source"
                )));
            }
            if let Some(public_key) = &target.public_key {
                validate_local_ssh_pin(public_key)?;
            }
            match (&target.profile, &target.key_ref) {
                (Some(profile), Some(_)) if self.profiles.contains_key(profile) => {}
                (None, None) if !target.auth.is_empty()
                    && target.public_key.is_none() && target.public_key_ref.is_none() => {}
                _ => return Err(KeymakerError::Refusal(format!(
                    "SSH target '{tname}' requires a valid vault profile and key reference, or named auth routes"
                ))),
            }
            if !target.auth.is_empty() && target.known_hosts.is_none() {
                return Err(KeymakerError::Refusal(format!(
                    "SSH target '{tname}' with named auth requires an explicit known_hosts file"
                )));
            }
            for (name, auth) in &target.auth {
                if !is_valid_profile_name(name) {
                    return Err(KeymakerError::Refusal("invalid SSH auth route name".into()));
                }
                let public_key = match auth {
                    SshAuthConfig::SshAgent { socket, public_key } if socket.is_absolute() => {
                        public_key
                    }
                    SshAuthConfig::Vault {
                        profile,
                        public_key,
                        ..
                    } if self.profiles.contains_key(profile) => public_key,
                    _ => {
                        return Err(KeymakerError::Refusal(format!(
                            "SSH target '{tname}' has an invalid auth route"
                        )))
                    }
                };
                validate_local_ssh_pin(public_key)?;
            }
            if target.host.trim().is_empty()
                || target.host.starts_with('-')
                || target.host.contains(char::is_whitespace)
                || target.host.contains('@')
            {
                return Err(KeymakerError::Refusal(format!(
                    "ssh target '{tname}' must name a literal SSH host"
                )));
            }
            if target
                .known_hosts
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            {
                return Err(KeymakerError::Refusal(format!(
                    "ssh target '{tname}' requires an absolute known_hosts path"
                )));
            }
            if target.ttl_seconds == 0 || target.ttl_seconds > 3600 {
                return Err(KeymakerError::Refusal(format!(
                    "ssh target '{tname}' ttl_seconds must be in 1..=3600"
                )));
            }
        }
        Ok(())
    }

    pub fn bootstrap_env_names(&self) -> Vec<String> {
        self.profiles
            .values()
            .filter_map(|p| p.runtime_env.clone())
            .collect()
    }

    pub fn get_profile(&self, name: &str) -> Result<&ProfileConfig, KeymakerError> {
        if !is_valid_profile_name(name) {
            return Err(KeymakerError::Refusal(format!(
                "invalid profile name '{name}'"
            )));
        }
        self.profiles
            .get(name)
            .ok_or_else(|| KeymakerError::Refusal(format!("unknown credential profile '{name}'")))
    }
}

impl ProfileConfig {
    pub fn policy(&self, scheme: &str) -> ProfilePolicy {
        ProfilePolicy {
            scheme: scheme.to_string(),
            pinned_vaults: self.vaults.clone(),
        }
    }
}

pub fn current_hostname() -> Result<String, KeymakerError> {
    if let Ok(over) = std::env::var("KEYMAKER_TEST_HOSTNAME") {
        return Ok(over);
    }
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if rc != 0 {
            return Err(KeymakerError::Refusal(
                "cannot determine local hostname".into(),
            ));
        }
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        Ok(String::from_utf8_lossy(&buf[..len]).trim().to_string())
    }
    #[cfg(not(unix))]
    {
        Ok(std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into()))
    }
}
