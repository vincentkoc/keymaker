//! Bitwarden Secrets Manager (`bws`) CLI backend implementing `VaultBackend`.

use crate::backends::{BackendContext, DoctorFinding, LookupItem, LookupResult, VaultBackend};
use crate::env_scrub::clean_process_env;
use crate::error::KeymakerError;
use crate::policy::SecretRef;
use serde_json::Value;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

pub struct BitwardenBackend;

impl BitwardenBackend {
    fn bws_bin(ctx: &BackendContext) -> String {
        ctx.binary_override
            .clone()
            .or_else(|| {
                std::env::var("KEYMAKER_BWS_BIN")
                    .ok()
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "bws".into())
    }

    fn run_bws(ctx: &BackendContext, args: &[&str]) -> Result<Zeroizing<Vec<u8>>, KeymakerError> {
        if ctx.token.trim().is_empty() {
            return Err(KeymakerError::Refusal(
                "Bitwarden machine access token missing; ambient auth is never used".into(),
            ));
        }
        let out = Command::new(Self::bws_bin(ctx))
            .args(args)
            .env_clear()
            .envs(clean_process_env())
            .env("BWS_ACCESS_TOKEN", ctx.token.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| KeymakerError::Backend(format!("failed to launch bws: {e}")))?;
        if !out.status.success() {
            return Err(KeymakerError::Backend(
                "Bitwarden CLI command failed (output suppressed to prevent secret leaks)".into(),
            ));
        }
        Ok(Zeroizing::new(out.stdout))
    }
}

impl VaultBackend for BitwardenBackend {
    fn name(&self) -> &'static str {
        "bitwarden"
    }

    fn scheme(&self) -> &'static str {
        "bws"
    }

    fn supports_offline(&self) -> bool {
        false
    }

    fn parse_ref(&self, raw: &str) -> Result<SecretRef, KeymakerError> {
        let rest = raw.strip_prefix("bws://").ok_or_else(|| {
            KeymakerError::Refusal("Bitwarden reference must start with bws://".into())
        })?;
        let (project, key) = rest.split_once('/').ok_or_else(|| {
            KeymakerError::Refusal(
                "Bitwarden reference must be bws://<project-id>/<secret-key-or-id>".into(),
            )
        })?;
        if project.is_empty() || key.is_empty() || key.contains('/') {
            return Err(KeymakerError::Refusal("malformed bws:// reference".into()));
        }
        Ok(SecretRef {
            scheme: "bws".into(),
            vault: project.to_string(),
            item: key.to_string(),
            field: "value".into(),
            raw: raw.to_string(),
        })
    }

    fn verify_vaults(&self, ctx: &BackendContext, vaults: &[String]) -> Result<(), KeymakerError> {
        for project_id in vaults {
            let out = Self::run_bws(ctx, &["project", "get", project_id, "--output", "json"])?;
            let val: Value = serde_json::from_slice(&out)
                .map_err(|_| KeymakerError::Backend("invalid JSON from bws project get".into()))?;
            if val.get("id").and_then(Value::as_str) != Some(project_id.as_str()) {
                return Err(KeymakerError::Refusal(
                    "Bitwarden project ID mismatch".into(),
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
        let out = Self::run_bws(
            ctx,
            &["secret", "list", &reference.vault, "--output", "json"],
        )?;
        let rows: Vec<Value> = serde_json::from_slice(&out)
            .map_err(|_| KeymakerError::Backend("invalid JSON from bws secret list".into()))?;
        for row in rows {
            let id_match = row.get("id").and_then(Value::as_str) == Some(reference.item.as_str());
            let key_match = row.get("key").and_then(Value::as_str) == Some(reference.item.as_str());
            if id_match || key_match {
                if let Some(val) = row.get("value").and_then(Value::as_str) {
                    return Ok(Zeroizing::new(val.to_string()));
                }
            }
        }
        Err(KeymakerError::Refusal(
            "secret not found inside pinned Bitwarden project".into(),
        ))
    }

    fn lookup(
        &self,
        ctx: &BackendContext,
        vault: &str,
        query: Option<&str>,
        item: Option<&str>,
    ) -> Result<LookupResult, KeymakerError> {
        let out = Self::run_bws(ctx, &["secret", "list", vault, "--output", "json"])?;
        let rows: Vec<Value> = serde_json::from_slice(&out)
            .map_err(|_| KeymakerError::Backend("invalid JSON from bws secret list".into()))?;
        let q_lower = query.map(|s| s.to_ascii_lowercase());
        let mut items = Vec::new();
        for row in rows {
            let id = row
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let title = row
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if let Some(target) = item {
                if id != target && title != target {
                    continue;
                }
            }
            if let Some(ref q) = q_lower {
                if !title.to_ascii_lowercase().contains(q) && !id.to_ascii_lowercase().contains(q) {
                    continue;
                }
            }
            // Explicitly omit `value`.
            items.push(LookupItem {
                id,
                title,
                vault: vault.to_string(),
                category: "BWS_SECRET".into(),
                field_labels: vec!["value".into()],
            });
            if items.len() >= 50 {
                break;
            }
        }
        Ok(LookupResult {
            backend: self.name().into(),
            vault: vault.to_string(),
            items,
        })
    }

    fn doctor(&self, ctx: &BackendContext) -> Vec<DoctorFinding> {
        let bin = Self::bws_bin(ctx);
        match Command::new(&bin).arg("--version").output() {
            Ok(out) if out.status.success() => vec![DoctorFinding {
                severity: "ok".into(),
                component: "backend:bitwarden".into(),
                detail: format!("{bin} available"),
            }],
            _ => vec![DoctorFinding {
                severity: "error".into(),
                component: "backend:bitwarden".into(),
                detail: format!("Bitwarden CLI '{bin}' not found or not executable"),
            }],
        }
    }
}
