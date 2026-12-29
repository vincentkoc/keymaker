//! Pluggable VaultBackend interface. See `docs/BACKEND-SPEC.md`.

pub mod bitwarden;
pub mod hashicorp_vault;
pub mod keepass;
pub mod onepassword;
pub mod sops_age;

pub(crate) mod process;

use crate::config::KeymakerConfig;
use crate::env_scrub::provider_command;
use crate::error::KeymakerError;
use crate::policy::SecretRef;
use serde::Serialize;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;
use zeroize::Zeroizing;

pub struct BackendContext {
    pub profile_name: String,
    pub token: Zeroizing<String>,
    pub binary_override: Option<String>,
    pub timeout_secs: u64,
    bootstrap_env_names: Vec<String>,
}

impl BackendContext {
    pub fn new(
        profile_name: String,
        token: Zeroizing<String>,
        binary_override: Option<String>,
        timeout_secs: u64,
    ) -> Self {
        Self {
            profile_name,
            token,
            binary_override,
            timeout_secs,
            bootstrap_env_names: Vec::new(),
        }
    }

    pub fn with_bootstrap_names(mut self, cfg: &KeymakerConfig) -> Self {
        self.bootstrap_env_names = cfg.bootstrap_env_names();
        self
    }

    pub(crate) fn command(&self, binary: impl AsRef<OsStr>) -> Command {
        provider_command(binary, &self.bootstrap_env_names)
    }
    pub(crate) fn read_command(
        &self,
        command: &mut Command,
        provider: &str,
        input: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, KeymakerError> {
        process::capture(
            command,
            Duration::from_secs(self.timeout_secs.max(1)),
            process::DEFAULT_OUTPUT_LIMIT,
            input,
            provider,
            false,
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LookupItem {
    pub id: String,
    pub title: String,
    pub vault: String,
    pub category: String,
    pub field_labels: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LookupResult {
    pub backend: String,
    pub vault: String,
    pub items: Vec<LookupItem>,
}

pub struct DocBackupRequest {
    pub vault: String,
    pub title: String,
    pub source_path: PathBuf,
    pub verify_only: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DocBackupStatus {
    Created,
    AlreadyVerified,
}

#[derive(Debug, Clone, Serialize)]
pub struct DocBackupOutcome {
    pub status: DocBackupStatus,
    pub vault: String,
    pub title: String,
    pub item_id: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorFinding {
    pub severity: String,
    pub component: String,
    pub detail: String,
}

pub trait VaultBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn scheme(&self) -> &'static str;
    fn supports_offline(&self) -> bool;
    fn parse_ref(&self, raw: &str) -> Result<SecretRef, KeymakerError>;
    fn verify_vaults(&self, ctx: &BackendContext, vaults: &[String]) -> Result<(), KeymakerError>;
    fn resolve(
        &self,
        ctx: &BackendContext,
        reference: &SecretRef,
    ) -> Result<Zeroizing<String>, KeymakerError>;
    fn lookup(
        &self,
        ctx: &BackendContext,
        vault: &str,
        query: Option<&str>,
        item: Option<&str>,
    ) -> Result<LookupResult, KeymakerError>;
    fn doc_backup(
        &self,
        _ctx: &BackendContext,
        _req: &DocBackupRequest,
    ) -> Result<DocBackupOutcome, KeymakerError> {
        Err(KeymakerError::Refusal(format!(
            "backend '{}' does not support document backup",
            self.name()
        )))
    }
    fn doctor(&self, ctx: &BackendContext) -> Vec<DoctorFinding>;
}

pub fn backend_for(name: &str) -> Result<Box<dyn VaultBackend>, KeymakerError> {
    match name {
        "1password" | "op" => Ok(Box::new(onepassword::OnePasswordBackend)),
        "sops-age" | "sops" => Ok(Box::new(sops_age::SopsAgeBackend)),
        "bitwarden" | "bws" => Ok(Box::new(bitwarden::BitwardenBackend)),
        "keepass" | "keepassxc" => Ok(Box::new(keepass::KeePassBackend)),
        "vault" | "openbao" | "hashicorp-vault" => {
            Ok(Box::new(hashicorp_vault::HashiCorpVaultBackend))
        }
        other => Err(KeymakerError::Refusal(format!(
            "unsupported vault backend '{other}'"
        ))),
    }
}
