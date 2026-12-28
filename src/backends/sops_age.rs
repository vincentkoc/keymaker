//! Offline-capable SOPS + age encrypted file backend.

use crate::backends::{BackendContext, DoctorFinding, LookupItem, LookupResult, VaultBackend};
use crate::error::KeymakerError;
use crate::policy::SecretRef;
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

pub struct SopsAgeBackend;

impl SopsAgeBackend {
    fn sops_bin(ctx: &BackendContext) -> String {
        ctx.binary_override
            .clone()
            .or_else(|| {
                std::env::var("KEYMAKER_SOPS_BIN")
                    .ok()
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "sops".into())
    }

    fn decrypt_json(ctx: &BackendContext, vault_file: &str) -> Result<Value, KeymakerError> {
        if ctx.token.trim().is_empty() {
            return Err(KeymakerError::Refusal(
                "sops-age profile requires an age key or key-file path in its token store".into(),
            ));
        }
        let mut cmd = Command::new(Self::sops_bin(ctx));
        cmd.args(["-d", "--output-type", "json", vault_file])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Preserve executable lookup without exposing the caller's default age and SSH keys.
        for key in ["PATH", "SystemRoot"] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        if Path::new(ctx.token.as_str()).is_file() {
            cmd.env("SOPS_AGE_KEY_FILE", ctx.token.as_str());
        } else {
            cmd.env("SOPS_AGE_KEY", ctx.token.as_str());
        }
        let out = cmd
            .output()
            .map_err(|e| KeymakerError::Backend(format!("failed to launch sops: {e}")))?;
        if !out.status.success() {
            return Err(KeymakerError::Backend(
                "sops decryption failed (output suppressed to prevent secret leaks)".into(),
            ));
        }
        serde_json::from_slice(&out.stdout)
            .map_err(|_| KeymakerError::Backend("sops returned invalid JSON".into()))
    }
}

fn walk_dot_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for seg in path.split('.') {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

fn collect_leaf_paths(val: &Value, prefix: &str, out: &mut Vec<String>) {
    if let Some(map) = val.as_object() {
        for (k, v) in map {
            let next = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            if v.is_object() {
                collect_leaf_paths(v, &next, out);
            } else {
                out.push(next);
            }
        }
    }
}

impl VaultBackend for SopsAgeBackend {
    fn name(&self) -> &'static str {
        "sops-age"
    }

    fn scheme(&self) -> &'static str {
        "sops"
    }

    fn supports_offline(&self) -> bool {
        true
    }

    fn parse_ref(&self, raw: &str) -> Result<SecretRef, KeymakerError> {
        let rest = raw.strip_prefix("sops://").ok_or_else(|| {
            KeymakerError::Refusal("sops-age reference must start with sops://".into())
        })?;
        let (vault_file, dot_path) = rest.split_once('#').ok_or_else(|| {
            KeymakerError::Refusal(
                "sops-age reference must be sops://<vault-file>#<dot.path>".into(),
            )
        })?;
        if vault_file.is_empty() || dot_path.is_empty() || dot_path.split('.').any(|s| s.is_empty())
        {
            return Err(KeymakerError::Refusal("malformed sops:// reference".into()));
        }
        Ok(SecretRef {
            scheme: "sops".into(),
            vault: vault_file.to_string(),
            item: dot_path.to_string(),
            field: dot_path.to_string(),
            raw: raw.to_string(),
        })
    }

    fn verify_vaults(&self, ctx: &BackendContext, vaults: &[String]) -> Result<(), KeymakerError> {
        for vault_file in vaults {
            let _ = Self::decrypt_json(ctx, vault_file)?;
        }
        Ok(())
    }

    fn resolve(
        &self,
        ctx: &BackendContext,
        reference: &SecretRef,
    ) -> Result<Zeroizing<String>, KeymakerError> {
        let doc = Self::decrypt_json(ctx, &reference.vault)?;
        let leaf = walk_dot_path(&doc, &reference.field).ok_or_else(|| {
            KeymakerError::Refusal("requested sops key path not found in encrypted file".into())
        })?;
        let s = leaf.as_str().ok_or_else(|| {
            KeymakerError::Refusal(
                "requested sops key path did not resolve to a string scalar".into(),
            )
        })?;
        Ok(Zeroizing::new(s.to_string()))
    }

    fn lookup(
        &self,
        ctx: &BackendContext,
        vault: &str,
        query: Option<&str>,
        _item: Option<&str>,
    ) -> Result<LookupResult, KeymakerError> {
        let doc = Self::decrypt_json(ctx, vault)?;
        let mut paths = Vec::new();
        collect_leaf_paths(&doc, "", &mut paths);
        let q = query.map(|s| s.to_ascii_lowercase());
        let filtered: Vec<String> = paths
            .into_iter()
            .filter(|p| {
                q.as_ref()
                    .is_none_or(|needle| p.to_ascii_lowercase().contains(needle))
            })
            .take(50)
            .collect();
        Ok(LookupResult {
            backend: self.name().into(),
            vault: vault.to_string(),
            items: vec![LookupItem {
                id: vault.to_string(),
                title: vault.to_string(),
                vault: vault.to_string(),
                category: "SOPS_FILE".into(),
                field_labels: filtered,
            }],
        })
    }

    fn doctor(&self, ctx: &BackendContext) -> Vec<DoctorFinding> {
        let bin = Self::sops_bin(ctx);
        match Command::new(&bin).arg("--version").output() {
            Ok(out) if out.status.success() => vec![DoctorFinding {
                severity: "ok".into(),
                component: "backend:sops-age".into(),
                detail: format!("{bin} available (offline-capable)"),
            }],
            _ => vec![DoctorFinding {
                severity: "error".into(),
                component: "backend:sops-age".into(),
                detail: format!("sops binary '{bin}' not found or not executable"),
            }],
        }
    }
}
