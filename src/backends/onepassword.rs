//! 1Password (`op`) CLI backend implementing `VaultBackend`.

use super::process;
use crate::backends::{
    BackendContext, DocBackupOutcome, DocBackupRequest, DocBackupStatus, DoctorFinding, LookupItem,
    LookupResult, VaultBackend,
};
use crate::error::KeymakerError;
use crate::fs_guard::read_private_file;
use crate::policy::{is_valid_op_vault_id, SecretRef};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::Duration;
use zeroize::Zeroizing;

pub struct OnePasswordBackend;

#[derive(Deserialize)]
struct ListedItem {
    id: String,
    title: String,
    category: String,
}

impl OnePasswordBackend {
    fn op_bin(ctx: &BackendContext) -> String {
        ctx.binary_override
            .clone()
            .or_else(|| {
                std::env::var("KEYMAKER_OP_BIN")
                    .ok()
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "op".into())
    }

    fn run_op(
        ctx: &BackendContext,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        uncertain_on_timeout: bool,
    ) -> Result<Zeroizing<Vec<u8>>, KeymakerError> {
        if ctx.token.trim().is_empty() {
            return Err(KeymakerError::Refusal(
                "1Password service-account token missing; ambient auth is never used".into(),
            ));
        }
        let mut cmd = ctx.command(Self::op_bin(ctx));
        cmd.args(args)
            .env("OP_SERVICE_ACCOUNT_TOKEN", ctx.token.as_str());
        let limit = if args.starts_with(&["document", "get"]) {
            process::DOCUMENT_OUTPUT_LIMIT
        } else {
            process::DEFAULT_OUTPUT_LIMIT
        };
        process::capture_classified(
            &mut cmd,
            Duration::from_secs(ctx.timeout_secs.max(1)),
            limit,
            stdin_bytes,
            "1Password CLI",
            uncertain_on_timeout,
            args.starts_with(&["read"]).then_some(classify_read_error),
        )
    }
}

fn classify_read_error(message: &[u8]) -> Option<KeymakerError> {
    let text = std::str::from_utf8(message).ok()?;
    let line = text.trim();
    let diagnostic = line
        .strip_prefix("[ERROR] ")
        .map_or(line, |rest| rest.splitn(3, ' ').nth(2).unwrap_or(rest));
    let retry = diagnostic
        .strip_prefix("Too many requests. Your client has been rate-limited. Try again in ");
    if diagnostic == "Too many requests. Your client has been rate-limited."
        || retry.is_some_and(|suffix| {
            suffix.strip_suffix(" seconds").is_some_and(|seconds| {
                seconds.len() <= 10 && seconds.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
    {
        return Some(KeymakerError::RateLimited);
    }
    None
}

impl VaultBackend for OnePasswordBackend {
    fn name(&self) -> &'static str {
        "1password"
    }

    fn scheme(&self) -> &'static str {
        "op"
    }

    fn supports_offline(&self) -> bool {
        false
    }

    fn parse_ref(&self, raw: &str) -> Result<SecretRef, KeymakerError> {
        let rest = raw.strip_prefix("op://").ok_or_else(|| {
            KeymakerError::Refusal("1Password reference must start with op://".into())
        })?;
        let parts: Vec<&str> = rest.split('/').collect();
        if !(parts.len() == 3 || parts.len() == 4) || parts.iter().any(|p| p.is_empty()) {
            return Err(KeymakerError::Refusal(
                "1Password reference must be op://<vault>/<item>/<field> or op://<vault>/<item>/<section>/<field>".into(),
            ));
        }
        if !is_valid_op_vault_id(parts[0]) {
            return Err(KeymakerError::Refusal(
                "1Password reference must pin a 26-character lowercase alphanumeric vault ID"
                    .into(),
            ));
        }
        Ok(SecretRef {
            scheme: "op".into(),
            vault: parts[0].to_string(),
            item: parts[1].to_string(),
            field: parts[2..].join("/"),
            raw: raw.to_string(),
        })
    }

    fn verify_vaults(&self, ctx: &BackendContext, vaults: &[String]) -> Result<(), KeymakerError> {
        for vault in vaults {
            if !is_valid_op_vault_id(vault) {
                return Err(KeymakerError::Refusal(format!(
                    "invalid 1Password vault ID '{vault}'"
                )));
            }
            let out = Self::run_op(ctx, &["vault", "get", vault, "--format=json"], None, false)?;
            let val: Value = serde_json::from_slice(&out)
                .map_err(|_| KeymakerError::Backend("invalid JSON from op vault get".into()))?;
            if val.get("id").and_then(Value::as_str) != Some(vault.as_str()) {
                return Err(KeymakerError::Refusal(
                    "1Password vault identity did not match pinned vault ID".into(),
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
        let out = Self::run_op(ctx, &["read", "--no-newline", &reference.raw], None, false)?;
        let text = String::from_utf8(out.to_vec())
            .map_err(|_| KeymakerError::Backend("resolved secret is not valid UTF-8".into()))?;
        Ok(Zeroizing::new(text))
    }

    fn lookup(
        &self,
        ctx: &BackendContext,
        vault: &str,
        query: Option<&str>,
        item: Option<&str>,
    ) -> Result<LookupResult, KeymakerError> {
        let args: Vec<&str> = match item {
            Some(id) => vec!["item", "get", id, "--vault", vault, "--format=json"],
            None => vec!["item", "list", "--vault", vault, "--format=json"],
        };
        let out = Self::run_op(ctx, &args, None, false)?;
        let parsed: Value = serde_json::from_slice(&out)
            .map_err(|_| KeymakerError::Backend("invalid JSON from op lookup".into()))?;
        let rows = match parsed {
            Value::Array(arr) => arr,
            obj @ Value::Object(_) => vec![obj],
            _ => vec![],
        };
        let q_lower = query.map(|q| q.to_ascii_lowercase());
        let mut items = Vec::new();
        for row in rows {
            let id = row
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let title = row
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let category = row
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if let Some(ref q) = q_lower {
                if !title.to_ascii_lowercase().contains(q) && !id.to_ascii_lowercase().contains(q) {
                    continue;
                }
            }
            // Explicitly extract ONLY field labels/ids; NEVER retain field `value`!
            let field_labels = row
                .get("fields")
                .and_then(Value::as_array)
                .map(|fields| {
                    fields
                        .iter()
                        .filter_map(|f| {
                            f.get("label")
                                .or_else(|| f.get("id"))
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            items.push(LookupItem {
                id,
                title,
                vault: vault.to_string(),
                category,
                field_labels,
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

    fn doc_backup(
        &self,
        ctx: &BackendContext,
        req: &DocBackupRequest,
    ) -> Result<DocBackupOutcome, KeymakerError> {
        if !is_valid_op_vault_id(&req.vault) {
            return Err(KeymakerError::Refusal("invalid 1Password vault ID".into()));
        }
        let source_bytes = read_private_file(&req.source_path)?;
        let expected_sha = hex::encode(Sha256::digest(&source_bytes));

        let listing = Self::run_op(
            ctx,
            &["item", "list", "--vault", &req.vault, "--format=json"],
            None,
            false,
        )?;
        let items: Vec<ListedItem> = serde_json::from_slice(&listing)
            .map_err(|_| KeymakerError::Backend("invalid 1Password backup item listing".into()))?;
        let mut matches = items.into_iter().filter(|item| item.title == req.title);
        let existing = matches.next();
        if matches.next().is_some() {
            return Err(KeymakerError::Refusal(
                "multiple existing items match document title in vault; resolve conflict manually"
                    .into(),
            ));
        }
        if let Some(found) = existing {
            if found.category != "DOCUMENT" {
                return Err(KeymakerError::Refusal(
                    "existing vault item with same title is not a DOCUMENT; refusing to overwrite"
                        .into(),
                ));
            }
            let remote_bytes = Self::run_op(
                ctx,
                &["document", "get", &found.id, "--vault", &req.vault],
                None,
                false,
            )?;
            let remote_sha = hex::encode(Sha256::digest(remote_bytes.as_slice()));
            if remote_sha != expected_sha {
                return Err(KeymakerError::Refusal(
                    "existing vault document differs from local file SHA-256; refusing to overwrite".into(),
                ));
            }
            return Ok(DocBackupOutcome {
                status: DocBackupStatus::AlreadyVerified,
                vault: req.vault.clone(),
                title: req.title.clone(),
                item_id: found.id,
                sha256: expected_sha,
            });
        }

        if req.verify_only {
            return Err(KeymakerError::Refusal(
                "verify-only requested but no matching document exists in vault".into(),
            ));
        }

        let created = Self::run_op(
            ctx,
            &[
                "document",
                "create",
                "--vault",
                &req.vault,
                "--title",
                &req.title,
                "--format=json",
                "-",
            ],
            Some(&source_bytes),
            true,
        )?;
        let val: Value = serde_json::from_slice(&created).map_err(|_| {
            KeymakerError::Uncertain(
                "document create returned unparseable JSON; inspect vault before retrying".into(),
            )
        })?;
        let item_id = val
            .get("uuid")
            .or_else(|| val.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                KeymakerError::Uncertain(
                    "document create omitted item UUID; inspect vault before retrying".into(),
                )
            })?
            .to_string();
        let verify_bytes = Self::run_op(
            ctx,
            &["document", "get", &item_id, "--vault", &req.vault],
            None,
            true,
        )?;
        let verify_sha = hex::encode(Sha256::digest(verify_bytes.as_slice()));
        if verify_sha != expected_sha {
            return Err(KeymakerError::Uncertain(
                "post-create document SHA-256 mismatch; inspect vault before retrying".into(),
            ));
        }
        Ok(DocBackupOutcome {
            status: DocBackupStatus::Created,
            vault: req.vault.clone(),
            title: req.title.clone(),
            item_id,
            sha256: expected_sha,
        })
    }

    fn doctor(&self, ctx: &BackendContext) -> Vec<DoctorFinding> {
        let bin = Self::op_bin(ctx);
        match ctx.read_command(ctx.command(&bin).arg("--version"), "1Password CLI", None) {
            Ok(out) => {
                let ver = String::from_utf8_lossy(&out).trim().to_string();
                vec![DoctorFinding {
                    severity: "ok".into(),
                    component: "backend:1password".into(),
                    detail: format!("{bin} available ({ver})"),
                }]
            }
            _ => vec![DoctorFinding {
                severity: "error".into(),
                component: "backend:1password".into(),
                detail: format!("1Password CLI '{bin}' not found or not executable"),
            }],
        }
    }
}

#[cfg(test)]
mod cache_classifier_tests {
    use super::*;

    #[test]
    fn only_known_rate_limit_messages_are_classified() {
        assert!(matches!(
            classify_read_error(b"[ERROR] 2026/12/29 08:18:07 Too many requests. Your client has been rate-limited. Try again in  seconds\n"),
            Some(KeymakerError::RateLimited)
        ));
        assert!(matches!(
            classify_read_error(
                b"Too many requests. Your client has been rate-limited. Try again in 12 seconds"
            ),
            Some(KeymakerError::RateLimited)
        ));
        for denied in [
            "HTTP 403 permission denied",
            "HTTP 401 authentication failed",
            "permission denied\nToo many requests. Your client has been rate-limited.",
        ] {
            assert!(classify_read_error(denied.as_bytes()).is_none());
        }
    }
}
