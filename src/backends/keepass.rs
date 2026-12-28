//! Read-only KeePass KDBX access through KeePassXC's CLI.
use crate::backends::{BackendContext, DoctorFinding, LookupItem, LookupResult, VaultBackend};
use crate::env_scrub::clean_process_env;
use crate::error::KeymakerError;
use crate::policy::SecretRef;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

const ATTRIBUTES: &[&str] = &["Password", "UserName", "URL", "Notes"];

pub struct KeePassBackend;

impl KeePassBackend {
    fn binary(ctx: &BackendContext) -> &str {
        ctx.binary_override.as_deref().unwrap_or("keepassxc-cli")
    }

    fn command(ctx: &BackendContext) -> Command {
        let mut cmd = Command::new(Self::binary(ctx));
        cmd.env_clear()
            .envs(clean_process_env())
            .stderr(Stdio::null());
        cmd
    }

    fn read(ctx: &BackendContext, args: &[&str]) -> Result<Zeroizing<Vec<u8>>, KeymakerError> {
        if ctx.token.trim().is_empty() || ctx.token.contains(['\r', '\n', '\0']) {
            return Err(KeymakerError::Refusal(
                "KeePassXC requires an explicit, non-empty, single-line database password".into(),
            ));
        }
        let mut child = Self::command(ctx)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| KeymakerError::Backend(format!("failed to launch keepassxc-cli: {e}")))?;
        let write_result = {
            let mut stdin = child.stdin.take().expect("configured piped stdin");
            stdin
                .write_all(ctx.token.as_bytes())
                .and_then(|_| stdin.write_all(b"\n"))
        };
        let out = child.wait_with_output()?;
        let stdout = Zeroizing::new(out.stdout);
        if write_result.is_err() || !out.status.success() {
            return Err(KeymakerError::Backend(
                "KeePassXC command failed (provider output suppressed)".into(),
            ));
        }
        Ok(stdout)
    }

    fn database_path(vault: &str) -> Result<(), KeymakerError> {
        if !Path::new(vault).is_absolute() || vault.contains(char::is_control) {
            return Err(KeymakerError::Refusal(
                "KeePass references and vault pins require an absolute database path".into(),
            ));
        }
        Ok(())
    }

    fn list(ctx: &BackendContext, vault: &str) -> Result<Zeroizing<Vec<u8>>, KeymakerError> {
        Self::database_path(vault)?;
        Self::read(
            ctx,
            &["ls", "--quiet", "--recursive", "--flatten", "--", vault],
        )
    }
}

fn valid_entry_path(path: &str) -> bool {
    !path.contains(char::is_control) && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

impl VaultBackend for KeePassBackend {
    fn name(&self) -> &'static str {
        "keepass"
    }

    fn scheme(&self) -> &'static str {
        "keepass"
    }

    fn supports_offline(&self) -> bool {
        true
    }

    fn parse_ref(&self, raw: &str) -> Result<SecretRef, KeymakerError> {
        let (vault, item, field) = raw
            .strip_prefix("keepass://")
            .and_then(|rest| rest.split_once('#'))
            .and_then(|(vault, entry)| entry.rsplit_once(':').map(|(item, field)| (vault, item, field)))
            .filter(|(_, item, field)| valid_entry_path(item) && ATTRIBUTES.contains(field))
            .ok_or_else(|| KeymakerError::Refusal(
                "KeePass reference must be keepass://<absolute-database>#<entry-path>:<attribute>".into(),
            ))?;
        Self::database_path(vault)?;
        Ok(SecretRef {
            scheme: self.scheme().into(),
            vault: vault.into(),
            item: item.into(),
            field: field.into(),
            raw: raw.into(),
        })
    }

    fn verify_vaults(&self, ctx: &BackendContext, vaults: &[String]) -> Result<(), KeymakerError> {
        for vault in vaults {
            let _ = Self::list(ctx, vault)?;
        }
        Ok(())
    }

    fn resolve(
        &self,
        ctx: &BackendContext,
        reference: &SecretRef,
    ) -> Result<Zeroizing<String>, KeymakerError> {
        Self::database_path(&reference.vault)?;
        if !valid_entry_path(&reference.item) || !ATTRIBUTES.contains(&reference.field.as_str()) {
            return Err(KeymakerError::Refusal(
                "invalid KeePass entry path or attribute".into(),
            ));
        }
        // A leading slash tells KeePassXC to look up the full path, including root entries.
        let entry = format!("/{}", reference.item);
        let out = Self::read(
            ctx,
            &[
                "show",
                "--quiet",
                "--attributes",
                &reference.field,
                "--",
                &reference.vault,
                &entry,
            ],
        )?;
        let text = std::str::from_utf8(&out)
            .map_err(|_| KeymakerError::Backend("KeePassXC returned non-UTF-8 output".into()))?;
        let newline = if cfg!(windows) { "\r\n" } else { "\n" };
        let value = text
            .strip_suffix(newline)
            .or_else(|| text.strip_suffix('\n'))
            .ok_or_else(|| {
                KeymakerError::Backend("KeePassXC returned an incomplete attribute".into())
            })?;
        Ok(Zeroizing::new(value.to_owned()))
    }

    fn lookup(
        &self,
        ctx: &BackendContext,
        vault: &str,
        query: Option<&str>,
        item: Option<&str>,
    ) -> Result<LookupResult, KeymakerError> {
        let out = Self::list(ctx, vault)?;
        let listing = std::str::from_utf8(&out)
            .map_err(|_| KeymakerError::Backend("KeePassXC returned a non-UTF-8 listing".into()))?;
        let query = query.map(str::to_ascii_lowercase);
        let items = listing
            .lines()
            .filter(|path| valid_entry_path(path) && path.rsplit('/').next() != Some("[empty]"))
            .filter(|path| item.is_none_or(|id| *path == id))
            .filter(|path| {
                query
                    .as_ref()
                    .is_none_or(|q| path.to_ascii_lowercase().contains(q))
            })
            .take(50)
            .map(|path| LookupItem {
                id: path.into(),
                title: path.rsplit('/').next().unwrap_or(path).into(),
                vault: vault.into(),
                category: "KEEPASS_ENTRY".into(),
                field_labels: ATTRIBUTES.iter().map(|field| (*field).into()).collect(),
            })
            .collect();
        Ok(LookupResult {
            backend: self.name().into(),
            vault: vault.into(),
            items,
        })
    }

    fn doctor(&self, ctx: &BackendContext) -> Vec<DoctorFinding> {
        let available = Self::command(ctx)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        vec![DoctorFinding {
            severity: if available { "ok" } else { "error" }.into(),
            component: "backend:keepass".into(),
            detail: if available {
                "keepassxc-cli available (offline-capable)".into()
            } else {
                "keepassxc-cli not found or not executable".into()
            },
        }]
    }
}
