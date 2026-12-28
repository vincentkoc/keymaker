//! Profile token storage backends: file (atomic), macOS Keychain (-25308 fail-fast), and explicit runtime-env.

use crate::config::ProfileConfig;
use crate::error::KeymakerError;
use crate::fs_guard::{ensure_private_dir, read_private_file, write_private_file_atomic};
use crate::policy::resolve_token_source;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

pub fn token_file_path(root: &Path, profile_name: &str) -> PathBuf {
    root.join("tokens").join(format!("{profile_name}.token"))
}

pub fn default_runtime_env_var(profile_name: &str) -> String {
    format!(
        "KEYMAKER_TOKEN_{}",
        profile_name.to_ascii_uppercase().replace('-', "_")
    )
}

pub fn load_profile_token(
    root: &Path,
    profile_name: &str,
    profile: &ProfileConfig,
    use_runtime_env: bool,
) -> Result<Zeroizing<String>, KeymakerError> {
    if use_runtime_env {
        let var_name = profile
            .runtime_env
            .clone()
            .unwrap_or_else(|| default_runtime_env_var(profile_name));
        let val = std::env::var(&var_name)
            .ok()
            .filter(|s| !s.trim().is_empty());
        resolve_token_source(true, false, val.is_some())?;
        return Ok(Zeroizing::new(val.unwrap().trim().to_string()));
    }

    let loaded = match profile.token_store.as_str() {
        "file" => load_file_token(root, profile_name)?,
        "keychain" => load_macos_keychain_token(
            profile.keychain_service.as_deref().unwrap_or("keymaker"),
            profile_name,
        )?,
        "none" => return Ok(Zeroizing::new(String::new())),
        other => {
            return Err(KeymakerError::Refusal(format!(
                "unsupported token_store '{other}' for profile '{profile_name}'"
            )))
        }
    };
    resolve_token_source(false, !loaded.is_empty(), false)?;
    Ok(loaded)
}

pub fn provision_file_token(
    root: &Path,
    profile_name: &str,
    candidate: Zeroizing<String>,
    verify: impl FnOnce(&str) -> Result<(), KeymakerError>,
) -> Result<(), KeymakerError> {
    let trimmed = Zeroizing::new(candidate.trim().to_string());
    if trimmed.is_empty() {
        return Err(KeymakerError::Refusal("empty token rejected".into()));
    }
    // Verify candidate BEFORE touching existing stored token (mirrors Lean `failed_provision_preserves_prior_token`).
    verify(&trimmed)?;
    let tokens_dir = root.join("tokens");
    ensure_private_dir(&tokens_dir, true)?;
    let dst = token_file_path(root, profile_name);
    write_private_file_atomic(&dst, format!("{}\n", trimmed.as_str()).as_bytes())
}

fn load_file_token(root: &Path, profile_name: &str) -> Result<Zeroizing<String>, KeymakerError> {
    let path = token_file_path(root, profile_name);
    if !path.exists() {
        return Err(KeymakerError::Refusal(format!(
            "token file missing for profile '{profile_name}'; run 'keymaker provision {profile_name} --store file --stdin'"
        )));
    }
    let bytes = read_private_file(&path)?;
    let raw = String::from_utf8(bytes)
        .map_err(|_| KeymakerError::Refusal("stored token is not valid UTF-8".into()))?;
    Ok(Zeroizing::new(raw.trim().to_string()))
}

pub fn has_macos_keychain_token(service: &str, profile_name: &str) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    Command::new("/usr/bin/security")
        .env_clear()
        .args(["find-generic-password", "-s", service, "-a", profile_name])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn load_macos_keychain_token(
    service: &str,
    profile_name: &str,
) -> Result<Zeroizing<String>, KeymakerError> {
    if !cfg!(target_os = "macos") {
        return Err(KeymakerError::Refusal(
            "keychain token_store is only available on macOS".into(),
        ));
    }
    let output = Command::new("/usr/bin/security")
        .env_clear()
        .args([
            "find-generic-password",
            "-s",
            service,
            "-a",
            profile_name,
            "-w",
        ])
        .output()?;
    if output.status.success() {
        let s = String::from_utf8(output.stdout)
            .map_err(|_| KeymakerError::Refusal("keychain token is not UTF-8".into()))?;
        return Ok(Zeroizing::new(s.trim().to_string()));
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("-25308") || stderr.contains("User interaction is not allowed") {
        return Err(KeymakerError::Refusal(format!(
            "Keychain locked or non-GUI SSH session (-25308) for profile '{profile_name}'; unlock in GUI or migrate with 'keymaker provision {profile_name} --store file --stdin'"
        )));
    }
    if stderr.contains("-25300") || stderr.contains("could not be found") {
        return Err(KeymakerError::Refusal(format!(
            "Keychain item not found (-25300) for profile '{profile_name}'"
        )));
    }
    if stderr.contains("-25293") {
        return Err(KeymakerError::Refusal(format!(
            "Keychain authentication failed (-25293) for profile '{profile_name}'"
        )));
    }
    Err(KeymakerError::Refusal(format!(
        "Keychain lookup failed for profile '{profile_name}'"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn failed_provision_preserves_prior_token() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("km");
        ensure_private_dir(&root, true).unwrap();
        provision_file_token(&root, "personal", Zeroizing::new("old_tok".into()), |_| {
            Ok(())
        })
        .unwrap();
        let res = provision_file_token(&root, "personal", Zeroizing::new("bad_tok".into()), |_| {
            Err(KeymakerError::Refusal("bad vault scope".into()))
        });
        assert!(res.is_err());
        let kept = load_file_token(&root, "personal").unwrap();
        assert_eq!(kept.as_str(), "old_tok");
    }
}
