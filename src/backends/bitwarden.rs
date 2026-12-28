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
        let mut cmd = Command::new(Self::bws_bin(ctx));
        cmd.args(args)
            .env_clear()
            .envs(clean_process_env())
            .env("BWS_ACCESS_TOKEN", ctx.token.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Ok(url) = std::env::var("KEYMAKER_BWS_SERVER_URL") {
            if !url.trim().is_empty() {
                cmd.env("BWS_SERVER_URL", url);
            }
        }
        let out = cmd
            .output()
            .map_err(|e| KeymakerError::Backend(format!("failed to launch bws: {e}")))?;
        if !out.status.success() {
            return Err(KeymakerError::Backend(
                "Bitwarden CLI command failed (output suppressed to prevent secret leaks)".into(),
            ));
        }
        Ok(Zeroizing::new(out.stdout))
    }

    fn project_secrets(ctx: &BackendContext, project: &str) -> Result<Vec<Value>, KeymakerError> {
        let out = Self::run_bws(ctx, &["secret", "list", project, "--output", "json"])?;
        parse_project_secrets(&out, project)
    }
}

fn parse_project_secrets(bytes: &[u8], project: &str) -> Result<Vec<Value>, KeymakerError> {
    let rows: Vec<Value> = serde_json::from_slice(bytes)
        .map_err(|_| KeymakerError::Backend("invalid JSON from bws secret list".into()))?;
    if rows
        .iter()
        .any(|row| row["projectId"].as_str() != Some(project))
    {
        return Err(KeymakerError::Refusal(
            "Bitwarden returned a secret without matching project membership".into(),
        ));
    }
    Ok(rows)
}

fn select_secret(rows: &[Value], selector: &str) -> Result<Zeroizing<String>, KeymakerError> {
    let matches_id = |row: &&Value| row["id"].as_str() == Some(selector);
    let matches_key = |row: &&Value| row["key"].as_str() == Some(selector);
    let mut by_id = rows.iter().filter(matches_id);
    let mut by_key = rows.iter().filter(matches_key);
    let (row, duplicate) = match by_id.next() {
        Some(row) => (Some(row), by_id.next().is_some()),
        None => (by_key.next(), by_key.next().is_some()),
    };
    if duplicate {
        return Err(KeymakerError::Refusal(
            "ambiguous Bitwarden secret selector; use a unique secret ID".into(),
        ));
    }
    row.and_then(|row| row["value"].as_str())
        .map(|value| Zeroizing::new(value.to_owned()))
        .ok_or_else(|| {
            KeymakerError::Refusal("secret not found inside pinned Bitwarden project".into())
        })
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
        let rows = Self::project_secrets(ctx, &reference.vault)?;
        select_secret(&rows, &reference.item)
    }

    fn lookup(
        &self,
        ctx: &BackendContext,
        vault: &str,
        query: Option<&str>,
        item: Option<&str>,
    ) -> Result<LookupResult, KeymakerError> {
        let rows = Self::project_secrets(ctx, vault)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_list_must_attest_to_project_membership() {
        let matching = br#"[{"projectId":"expected"}]"#;
        let mismatch = br#"[{"projectId":"expected"},{"projectId":"different"}]"#;
        let missing = br#"[{"projectId":null}]"#;
        assert!(parse_project_secrets(matching, "expected").is_ok());
        assert!(parse_project_secrets(mismatch, "expected").is_err());
        assert!(parse_project_secrets(missing, "expected").is_err());
    }

    #[test]
    fn duplicate_names_require_an_id() {
        let rows = [
            serde_json::json!({"id":"id-one", "key":"shared", "value":"one"}),
            serde_json::json!({"id":"id-two", "key":"shared", "value":"two"}),
            serde_json::json!({"id":"id-three", "key":"id-two", "value":"three"}),
        ];
        assert!(select_secret(&rows, "shared").is_err());
        assert_eq!(select_secret(&rows, "id-two").unwrap().as_str(), "two");
    }
}
