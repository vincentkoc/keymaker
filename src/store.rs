//! Profile token storage: atomic files, macOS Keychain, and explicit runtime environment.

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
        "keychain" => {
            let service = profile.keychain_service.as_deref().unwrap_or("keymaker");
            if profile.keychain_noninteractive {
                load_noninteractive_macos_keychain_token(service, profile_name)?
            } else {
                load_macos_keychain_token(service, profile_name)?
            }
        }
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
    macos_keychain_token_presence(service, profile_name).unwrap_or(false)
}

#[cfg(target_os = "macos")]
pub fn macos_keychain_token_presence(service: &str, profile_name: &str) -> Result<bool, i32> {
    native_keychain::present(service, profile_name, None)
}

#[cfg(not(target_os = "macos"))]
pub fn macos_keychain_token_presence(_: &str, _: &str) -> Result<bool, i32> {
    Ok(false)
}

#[cfg(target_os = "macos")]
fn load_noninteractive_macos_keychain_token(
    service: &str,
    profile_name: &str,
) -> Result<Zeroizing<String>, KeymakerError> {
    native_keychain::load(service, profile_name, None)
}

#[cfg(not(target_os = "macos"))]
fn load_noninteractive_macos_keychain_token(
    _: &str,
    _: &str,
) -> Result<Zeroizing<String>, KeymakerError> {
    Err(KeymakerError::Refusal(
        "keychain token_store is only available on macOS".into(),
    ))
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
            "Keychain locked or non-GUI SSH session (-25308) for profile '{profile_name}'; unlock in GUI or configure token_store = 'file' before re-provisioning"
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

#[cfg(target_os = "macos")]
mod native_keychain {
    use super::KeymakerError;
    use crate::policy::keychain_status_allows_data;
    use core_foundation::array::CFArray;
    use core_foundation::base::{CFType, CFTypeRef, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::{CFString, CFStringRef};
    use security_framework::os::macos::keychain::SecKeychain;
    use security_framework_sys::item::{
        kSecAttrAccount, kSecAttrService, kSecClass, kSecClassGenericPassword, kSecMatchSearchList,
        kSecReturnData, kSecUseAuthenticationUI,
    };
    use security_framework_sys::keychain::SecKeychainSetUserInteractionAllowed;
    use security_framework_sys::keychain_item::SecItemCopyMatching;
    use std::ptr::{null, null_mut};
    use zeroize::Zeroizing;

    const NOT_FOUND: i32 = -25300;

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecUseAuthenticationUIFail: CFStringRef;
    }

    fn disable_interaction() -> Result<(), i32> {
        // Keep interaction disabled for the process, like the Keychain API cache.
        let status = unsafe { SecKeychainSetUserInteractionAllowed(0) };
        if status == 0 {
            Ok(())
        } else {
            Err(status)
        }
    }

    fn query(
        service: &str,
        account: &str,
        keychains: Option<&[SecKeychain]>,
        return_data: bool,
    ) -> CFDictionary<CFString, CFType> {
        // The framework owns these exported constants. The dictionary retains its pairs.
        unsafe {
            let key = |constant| CFString::wrap_under_get_rule(constant);
            let mut pairs = vec![
                (key(kSecClass), key(kSecClassGenericPassword).into_CFType()),
                (key(kSecAttrService), CFString::new(service).into_CFType()),
                (key(kSecAttrAccount), CFString::new(account).into_CFType()),
                (
                    key(kSecUseAuthenticationUI),
                    key(kSecUseAuthenticationUIFail).into_CFType(),
                ),
            ];
            if let Some(keychains) = keychains {
                pairs.push((
                    key(kSecMatchSearchList),
                    CFArray::from_CFTypes(keychains).into_CFType(),
                ));
            }
            if return_data {
                pairs.push((key(kSecReturnData), CFBoolean::true_value().into_CFType()));
            }
            CFDictionary::from_CFType_pairs(&pairs)
        }
    }

    pub(super) fn present(
        service: &str,
        account: &str,
        keychains: Option<&[SecKeychain]>,
    ) -> Result<bool, i32> {
        disable_interaction()?;
        let query = query(service, account, keychains, false);
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), null_mut()) };
        match status {
            0 => Ok(true),
            NOT_FOUND => Ok(false),
            other => Err(other),
        }
    }

    fn refusal(status: i32, account: &str) -> KeymakerError {
        let reason = match status {
            NOT_FOUND => "item not found",
            -25308 => "access requires interaction",
            -25293 => "authentication failed",
            _ => "lookup failed",
        };
        KeymakerError::Refusal(format!(
            "noninteractive Keychain {reason} (OSStatus {status}) for profile '{account}'"
        ))
    }

    pub(super) fn load(
        service: &str,
        account: &str,
        keychains: Option<&[SecKeychain]>,
    ) -> Result<Zeroizing<String>, KeymakerError> {
        disable_interaction().map_err(|status| {
            KeymakerError::Refusal(format!(
                "could not disable Keychain interaction (OSStatus {status})"
            ))
        })?;
        let query = query(service, account, keychains, true);
        let mut result: CFTypeRef = null();
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
        let item = (!result.is_null()).then(|| unsafe { CFType::wrap_under_create_rule(result) });
        if !keychain_status_allows_data(status) {
            return Err(refusal(status, account));
        }
        let data = item
            .and_then(|item| item.downcast::<CFData>())
            .ok_or_else(|| KeymakerError::Refusal("Keychain returned an unexpected item".into()))?;
        let token = std::str::from_utf8(data.bytes())
            .map_err(|_| KeymakerError::Refusal("Keychain token is not UTF-8".into()))?;
        Ok(Zeroizing::new(token.trim().to_owned()))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use security_framework::os::macos::keychain::CreateOptions;
        use std::path::PathBuf;
        use std::process::{Command, Stdio};
        use std::time::Instant;
        use tempfile::TempDir;

        fn phase<T>(name: &str, run: impl FnOnce() -> T) -> T {
            eprintln!("Keychain fixture: {name} started");
            let start = Instant::now();
            let result = run();
            eprintln!(
                "Keychain fixture: {name} finished in {} ms",
                start.elapsed().as_millis()
            );
            result
        }

        struct FixtureKeychain(PathBuf);

        impl Drop for FixtureKeychain {
            fn drop(&mut self) {
                let _ = phase("delete keychain", || {
                    Command::new("/usr/bin/security")
                        .arg("delete-keychain")
                        .arg(&self.0)
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                });
            }
        }

        #[test]
        fn queries_pin_service_and_account_and_only_read_token_data_when_requested() {
            let string_key = |constant| unsafe { CFString::wrap_under_get_rule(constant) };
            let service = unsafe { string_key(kSecAttrService) };
            let account = unsafe { string_key(kSecAttrAccount) };
            let interaction = unsafe { string_key(kSecUseAuthenticationUI) };
            let no_interaction = unsafe { string_key(kSecUseAuthenticationUIFail) };
            let return_data = unsafe { string_key(kSecReturnData) };
            for read_data in [false, true] {
                let parameters = query("example-service", "example-account", None, read_data);
                assert_eq!(
                    parameters.find(&service).unwrap().downcast::<CFString>(),
                    Some(CFString::new("example-service"))
                );
                assert_eq!(
                    parameters.find(&account).unwrap().downcast::<CFString>(),
                    Some(CFString::new("example-account"))
                );
                assert_eq!(
                    parameters
                        .find(&interaction)
                        .unwrap()
                        .downcast::<CFString>(),
                    Some(no_interaction.clone())
                );
                assert_eq!(parameters.find(&return_data).is_some(), read_data);
            }
        }

        #[test]
        #[ignore = "requires an isolated macOS Keychain test session"]
        fn native_profile_token_reads_only_the_selected_item_without_prompts() {
            assert_eq!(
                std::env::var("KEYMAKER_TEST_NATIVE_PROFILE_KEYCHAIN").as_deref(),
                Ok("1"),
                "run in an isolated macOS Keychain test session"
            );
            let directory = TempDir::new().unwrap();
            let fixture = FixtureKeychain(directory.path().join("profile.keychain-db"));
            let keychain = phase("create keychain", || {
                CreateOptions::new()
                    .password("synthetic keychain fixture password")
                    .create(&fixture.0)
                    .unwrap()
            });
            let service = "com.example.keymaker.profile-test";
            let account = "example";
            phase("insert valid item", || {
                keychain
                    .add_generic_password(service, account, b"  synthetic-token\n")
                    .unwrap()
            });
            phase("insert invalid item", || {
                keychain
                    .add_generic_password(service, "invalid", b"\xff")
                    .unwrap()
            });
            phase("insert empty item", || {
                keychain
                    .add_generic_password(service, "empty", b"")
                    .unwrap()
            });

            let search = Some(std::slice::from_ref(&keychain));
            assert!(phase("check presence", || present(service, account, search)).unwrap());
            assert!(!phase("check absence", || present(service, "different", search)).unwrap());
            let token = phase("read valid item", || load(service, account, search)).unwrap();
            assert_eq!(token.as_str(), "synthetic-token");
            assert!(phase("read empty item", || load(service, "empty", search))
                .unwrap()
                .is_empty());
            assert!(phase("read invalid item", || load(service, "invalid", search)).is_err());
            let missing =
                phase("read missing item", || load(service, "different", search)).unwrap_err();
            assert!(missing.to_string().contains("OSStatus -25300"));

            let locked = phase("lock keychain", || {
                Command::new("/usr/bin/security")
                    .arg("lock-keychain")
                    .arg(&fixture.0)
                    .status()
                    .unwrap()
            });
            assert!(locked.success());
            let error = phase("read locked item", || load(service, account, search)).unwrap_err();
            assert!(error.to_string().contains("OSStatus -25308"), "{error}");
        }
    }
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
