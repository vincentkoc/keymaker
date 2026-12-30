//! Environment sanitizer mirroring `Keymaker.scrubEnv` in Lean 4.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::process::Command;

const PROVIDER_ENV: &[&str] = &[
    "PATH",
    "SystemRoot",
    "WINDIR",
    "TMP",
    "TEMP",
    "TMPDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

const BLOCKED_KEY_PREFIXES: &[&str] = &[
    "OP_",
    "KEYMAKER_TOKEN_",
    "FLEET_OP_TOKEN_",
    "BW_",
    "BWS_",
    "VAULT_TOKEN",
    "VAULT_ADDR",
    "BAO_",
    "SOPS_AGE_KEY",
];

const BLOCKED_VALUE_PREFIXES: &[&str] = &[
    "op://",
    "bws://",
    "bw://",
    "vault://",
    "sops://",
    "keepass://",
];

pub fn is_blocked_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    BLOCKED_KEY_PREFIXES.iter().any(|p| upper.starts_with(p))
}

pub fn is_blocked_value(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    BLOCKED_VALUE_PREFIXES.iter().any(|p| lower.starts_with(p))
}

pub fn scrub_pairs<I, K, V>(pairs: I) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    scrub_pairs_excluding(pairs, &[])
}

fn is_configured_bootstrap(key: &str, bootstrap_names: &[String]) -> bool {
    bootstrap_names
        .iter()
        .any(|name| key.eq_ignore_ascii_case(name))
}

pub fn scrub_pairs_excluding<I, K, V>(
    pairs: I,
    bootstrap_names: &[String],
) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    let mut clean = BTreeMap::new();
    for (k, v) in pairs {
        let key = k.into();
        let value = v.into();
        if !is_blocked_key(&key)
            && !is_configured_bootstrap(&key, bootstrap_names)
            && !is_blocked_value(&value)
        {
            clean.insert(key, value);
        }
    }
    clean
}

pub fn clean_process_env() -> BTreeMap<String, String> {
    clean_process_env_excluding(&[])
}

pub fn allow_env_pair_allowlist(
    key: &str,
    value: &str,
    bootstrap_names: &[String],
    allowlist: &[String],
) -> bool {
    allowlist.iter().any(|name| name == key)
        && !is_blocked_key(key)
        && !is_configured_bootstrap(key, bootstrap_names)
        && !is_blocked_value(value)
}

pub fn scrub_pairs_allowlist<I, K, V>(
    pairs: I,
    bootstrap_names: &[String],
    allowlist: &[String],
) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    let mut clean = BTreeMap::new();
    for (k, v) in pairs {
        let key = k.into();
        let value = v.into();
        if allow_env_pair_allowlist(&key, &value, bootstrap_names, allowlist) {
            clean.insert(key, value);
        }
    }
    clean
}

pub fn clean_process_env_excluding(bootstrap_names: &[String]) -> BTreeMap<String, String> {
    let utf8_env = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)));
    scrub_pairs_excluding(utf8_env, bootstrap_names)
}

pub fn clean_process_env_allowlist(
    bootstrap_names: &[String],
    allowlist: &[String],
) -> BTreeMap<String, String> {
    let utf8_env = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)));
    scrub_pairs_allowlist(utf8_env, bootstrap_names, allowlist)
}

pub fn provider_command(binary: impl AsRef<OsStr>, bootstrap_names: &[String]) -> Command {
    let env = PROVIDER_ENV.iter().filter_map(|&key| {
        if is_configured_bootstrap(key, bootstrap_names) {
            return None;
        }
        let value = std::env::var_os(key)?;
        if is_blocked_value(&value.to_string_lossy()) {
            return None;
        }
        Some((key, value))
    });
    let mut command = Command::new(binary);
    command.env_clear().envs(env);
    command
}

pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.len() >= 4 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn scrub_removes_every_blocked_key_and_uri(suffix in "[A-Z0-9_]{1,12}", payload in "[a-z0-9/]{1,20}") {
            let input = vec![
                (format!("OP_{suffix}"), "secret".to_string()),
                (format!("KEYMAKER_TOKEN_{suffix}"), "tok".to_string()),
                (format!("FLEET_OP_TOKEN_{suffix}"), "tok".to_string()),
                ("SAFE_VAR".to_string(), format!("op://{payload}")),
                ("KEEP_ME".to_string(), "hello".to_string()),
            ];
            let out = scrub_pairs(input);
            prop_assert_eq!(out.len(), 1);
            prop_assert_eq!(out.get("KEEP_ME").map(String::as_str), Some("hello"));
        }
    }

    #[test]
    fn redacts_secret_values() {
        assert_eq!(
            redact_secrets("token=supersecret123 ok", &["supersecret123"]),
            "token=[REDACTED] ok"
        );
    }
}
