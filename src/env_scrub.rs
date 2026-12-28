//! Environment sanitizer mirroring `Keymaker.scrubEnv` in Lean 4.

use std::collections::BTreeMap;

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
    let mut clean = BTreeMap::new();
    for (k, v) in pairs {
        let ks = k.into();
        let vs = v.into();
        if !is_blocked_key(&ks) && !is_blocked_value(&vs) {
            clean.insert(ks, vs);
        }
    }
    clean
}

pub fn clean_process_env() -> BTreeMap<String, String> {
    scrub_pairs(std::env::vars())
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
