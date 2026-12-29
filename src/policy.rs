//! Pure policy core mirroring `proofs/Keymaker/SecurityInvariants.lean` 1:1.

use crate::error::KeymakerError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRef {
    pub scheme: String,
    pub vault: String,
    pub item: String,
    pub field: String,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePolicy {
    pub scheme: String,
    pub pinned_vaults: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    ProfileStore,
    ExplicitRuntimeEnv,
}

pub fn allow_noninteractive_keychain(token_store: &str, noninteractive: bool) -> bool {
    !noninteractive || token_store == "keychain"
}

pub fn keychain_status_allows_data(status: i32) -> bool {
    status == 0
}

pub fn keychain_ready_for_read(status: i32, unlocked: bool) -> bool {
    keychain_status_allows_data(status) && unlocked
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationOutcome {
    Confirmed,
    FailedBeforeWrite,
    UncertainTimeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextAction {
    Finish,
    ReportRefusal,
    StopUnknownNoRetry,
}

/// A target can select one source for its expected SSH identity.
pub fn allow_ssh_pin_sources(local: bool, reference: bool) -> bool {
    !(local && reference)
}

/// A configured pin must match before the loaded identity can be used.
pub fn allow_ssh_identity(pin_matches: Option<bool>) -> bool {
    pin_matches.unwrap_or(true)
}

/// Route selection requires an available route and an applicable token source.
pub fn allow_ssh_auth_route(available: bool, vault: bool, runtime_token: bool) -> bool {
    available && (!runtime_token || vault)
}

pub fn allow_ssh_forward_ports(local: u64, remote: u64) -> bool {
    (1..=65535).contains(&local) && (1..=65535).contains(&remote)
}

pub const MAX_SSH_ROUTE_HOPS: usize = 4;

pub fn allow_ssh_route_step(length: usize, seen: bool, same_authority: bool) -> bool {
    length < MAX_SSH_ROUTE_HOPS && !seen && same_authority
}

pub fn allow_mosh_transport(tty: bool, forwarding: bool, fixed_command: bool) -> bool {
    !(tty || forwarding || fixed_command)
}

pub fn allow_mosh_ports(first: u64, last: u64) -> bool {
    allow_ssh_forward_ports(first, last) && first <= last
}

pub fn is_valid_profile_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn is_valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

pub fn is_valid_op_vault_id(vault: &str) -> bool {
    vault.len() == 26
        && vault
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

pub fn allow_ref(policy: &ProfilePolicy, reference: &SecretRef) -> bool {
    reference.scheme == policy.scheme
        && policy.pinned_vaults.iter().any(|v| v == &reference.vault)
        && !reference.item.is_empty()
        && !reference.field.is_empty()
}

pub fn check_ref(policy: &ProfilePolicy, reference: &SecretRef) -> Result<(), KeymakerError> {
    if allow_ref(policy, reference) {
        Ok(())
    } else {
        Err(KeymakerError::Refusal(
            "secret reference must use the profile scheme and one of its pinned vaults".into(),
        ))
    }
}

pub fn resolve_token_source(
    use_runtime_env: bool,
    has_profile_token: bool,
    has_runtime_token: bool,
) -> Result<TokenSource, KeymakerError> {
    if use_runtime_env {
        if has_runtime_token {
            Ok(TokenSource::ExplicitRuntimeEnv)
        } else {
            Err(KeymakerError::Refusal(
                "explicit runtime token variable missing or empty; ambient auth is never used"
                    .into(),
            ))
        }
    } else if has_profile_token {
        Ok(TokenSource::ProfileStore)
    } else {
        Err(KeymakerError::Refusal(
            "profile token missing; provision this profile explicitly (ambient auth is never used)"
                .into(),
        ))
    }
}

pub fn handle_mutation_outcome(outcome: MutationOutcome) -> NextAction {
    match outcome {
        MutationOutcome::Confirmed => NextAction::Finish,
        MutationOutcome::FailedBeforeWrite => NextAction::ReportRefusal,
        MutationOutcome::UncertainTimeout => NextAction::StopUnknownNoRetry,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn unpinned_vault_always_refused(vault in "[a-z0-9]{26}", other in "[a-z0-9]{26}") {
            prop_assume!(vault != other);
            let policy = ProfilePolicy { scheme: "op".into(), pinned_vaults: vec![vault] };
            let r = SecretRef { scheme: "op".into(), vault: other, item: "item".into(), field: "pw".into(), raw: String::new() };
            prop_assert!(!allow_ref(&policy, &r));
        }

        #[test]
        fn wrong_scheme_always_refused(vault in "[a-z0-9]{26}") {
            let policy = ProfilePolicy { scheme: "op".into(), pinned_vaults: vec![vault.clone()] };
            let r = SecretRef { scheme: "bws".into(), vault, item: "item".into(), field: "pw".into(), raw: String::new() };
            prop_assert!(!allow_ref(&policy, &r));
        }
    }

    #[test]
    fn missing_tokens_refuse_closed() {
        assert!(resolve_token_source(false, false, true).is_err());
        assert!(resolve_token_source(true, true, false).is_err());
        assert_eq!(
            resolve_token_source(false, true, false).unwrap(),
            TokenSource::ProfileStore
        );
        assert_eq!(
            resolve_token_source(true, false, true).unwrap(),
            TokenSource::ExplicitRuntimeEnv
        );
    }

    #[test]
    fn uncertain_mutation_never_retries() {
        assert_eq!(
            handle_mutation_outcome(MutationOutcome::UncertainTimeout),
            NextAction::StopUnknownNoRetry
        );
    }
}
