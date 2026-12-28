//! HashiCorp Vault / OpenBao (`vault` / `bao`) CLI backend implementing `VaultBackend`.

use crate::backends::{BackendContext, DoctorFinding, LookupItem, LookupResult, VaultBackend};
use crate::env_scrub::clean_process_env;
use crate::error::KeymakerError;
use crate::policy::SecretRef;
use serde_json::Value;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

pub struct HashiCorpVaultBackend;

impl HashiCorpVaultBackend {
    fn vault_bin(ctx: &BackendContext) -> String {
        ctx.binary_override
            .clone()
            .or_else(|| {
                std::env::var("KEYMAKER_VAULT_BIN")
                    .ok()
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "vault".into())
    }

    fn run_vault(ctx: &BackendContext, args: &[&str]) -> Result<Zeroizing<Vec<u8>>, KeymakerError> {
        if ctx.token.trim().is_empty() {
            return Err(KeymakerError::Refusal(
                "Vault token missing; ambient auth is never used".into(),
            ));
        }
        let mut cmd = Command::new(Self::vault_bin(ctx));
        cmd.args(args)
            .env_clear()
            .envs(clean_process_env())
            .env("VAULT_TOKEN", ctx.token.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Ok(addr) = std::env::var("KEYMAKER_VAULT_ADDR") {
            if !addr.trim().is_empty() {
                cmd.env("VAULT_ADDR", addr);
            }
        }
        let out = cmd
            .output()
            .map_err(|e| KeymakerError::Backend(format!("failed to launch vault CLI: {e}")))?;
        if !out.status.success() {
            return Err(KeymakerError::Backend(
                "Vault CLI command failed (output suppressed to prevent secret leaks)".into(),
            ));
        }
        Ok(Zeroizing::new(out.stdout))
    }
}

impl VaultBackend for HashiCorpVaultBackend {
    fn name(&self) -> &'static str {
        "vault"
    }

    fn scheme(&self) -> &'static str {
        "vault"
    }

    fn supports_offline(&self) -> bool {
        false
    }

    fn parse_ref(&self, raw: &str) -> Result<SecretRef, KeymakerError> {
        let rest = raw.strip_prefix("vault://").ok_or_else(|| {
            KeymakerError::Refusal("Vault reference must start with vault://".into())
        })?;
        let (mount_and_path, field) = rest.split_once('#').ok_or_else(|| {
            KeymakerError::Refusal("Vault reference must be vault://<mount>/<path>#<field>".into())
        })?;
        let (mount, secret_path) = mount_and_path.split_once('/').ok_or_else(|| {
            KeymakerError::Refusal("Vault reference must include <mount>/<path>".into())
        })?;
        if mount.is_empty() || secret_path.is_empty() || field.is_empty() {
            return Err(KeymakerError::Refusal(
                "malformed vault:// reference".into(),
            ));
        }
        Ok(SecretRef {
            scheme: "vault".into(),
            vault: mount.to_string(),
            item: secret_path.to_string(),
            field: field.to_string(),
            raw: raw.to_string(),
        })
    }

    fn verify_vaults(&self, ctx: &BackendContext, vaults: &[String]) -> Result<(), KeymakerError> {
        let _ = Self::run_vault(ctx, &["token", "lookup", "-format=json"])?;
        for mount in vaults {
            if mount.trim().is_empty() {
                return Err(KeymakerError::Refusal("empty Vault mount".into()));
            }
            let mount_probe = format!("sys/internal/ui/mounts/{mount}");
            let out = Self::run_vault(ctx, &["read", "-format=json", &mount_probe])?;
            let result: Value = serde_json::from_slice(&out).map_err(|_| {
                KeymakerError::Backend("invalid JSON from Vault mount lookup".into())
            })?;
            let path = format!("{}/", mount.trim_end_matches('/'));
            if result["data"]["path"].as_str() != Some(path.as_str())
                || result["data"]["type"].as_str() != Some("kv")
            {
                return Err(KeymakerError::Refusal(
                    "requested Vault mount is not an accessible KV store".into(),
                ));
            }
        }
        Ok(())
    }

    fn resolve(
        &self,
        ctx: &BackendContext,
        reference: &SecretRef,
    ) -> Result<Zeroizing<String>, KeymakerError> {
        let mount_arg = format!("-mount={}", reference.vault);
        let out = Self::run_vault(
            ctx,
            &["kv", "get", &mount_arg, "-format=json", &reference.item],
        )?;
        let parsed: Value = serde_json::from_slice(&out)
            .map_err(|_| KeymakerError::Backend("invalid JSON from vault kv get".into()))?;
        let data = parsed
            .get("data")
            .and_then(|d| d.get("data").or(Some(d)))
            .and_then(Value::as_object)
            .ok_or_else(|| {
                KeymakerError::Backend("missing data map in vault kv response".into())
            })?;
        let val = data
            .get(&reference.field)
            .and_then(Value::as_str)
            .ok_or_else(|| KeymakerError::Refusal("requested Vault field not found".into()))?;
        Ok(Zeroizing::new(val.to_string()))
    }

    fn lookup(
        &self,
        ctx: &BackendContext,
        vault: &str,
        query: Option<&str>,
        item: Option<&str>,
    ) -> Result<LookupResult, KeymakerError> {
        let mount_arg = format!("-mount={vault}");
        if let Some(secret_path) = item {
            let out =
                Self::run_vault(ctx, &["kv", "get", &mount_arg, "-format=json", secret_path])?;
            let parsed: Value = serde_json::from_slice(&out)
                .map_err(|_| KeymakerError::Backend("invalid JSON from vault kv get".into()))?;
            let labels = parsed
                .get("data")
                .and_then(|d| d.get("data").or(Some(d)))
                .and_then(Value::as_object)
                .map(|m| m.keys().cloned().collect::<Vec<_>>())
                .unwrap_or_default();
            return Ok(LookupResult {
                backend: self.name().into(),
                vault: vault.to_string(),
                items: vec![LookupItem {
                    id: secret_path.to_string(),
                    title: secret_path.to_string(),
                    vault: vault.to_string(),
                    category: "VAULT_KV".into(),
                    field_labels: labels,
                }],
            });
        }
        let out = Self::run_vault(ctx, &["kv", "list", &mount_arg, "-format=json"])?;
        let keys: Vec<String> = serde_json::from_slice(&out)
            .map_err(|_| KeymakerError::Backend("invalid JSON from vault kv list".into()))?;
        let q = query.map(|s| s.to_ascii_lowercase());
        let items = keys
            .into_iter()
            .filter(|k| {
                q.as_ref()
                    .is_none_or(|needle| k.to_ascii_lowercase().contains(needle))
            })
            .take(50)
            .map(|k| LookupItem {
                id: k.clone(),
                title: k,
                vault: vault.to_string(),
                category: "VAULT_KV".into(),
                field_labels: vec![],
            })
            .collect();
        Ok(LookupResult {
            backend: self.name().into(),
            vault: vault.to_string(),
            items,
        })
    }

    fn doctor(&self, ctx: &BackendContext) -> Vec<DoctorFinding> {
        let bin = Self::vault_bin(ctx);
        match Command::new(&bin).arg("version").output() {
            Ok(out) if out.status.success() => vec![DoctorFinding {
                severity: "ok".into(),
                component: "backend:vault".into(),
                detail: format!("{bin} available"),
            }],
            _ => vec![DoctorFinding {
                severity: "error".into(),
                component: "backend:vault".into(),
                detail: format!("Vault/OpenBao CLI '{bin}' not found or not executable"),
            }],
        }
    }
}
