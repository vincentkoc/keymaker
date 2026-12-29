//! Resolve a complete managed route before either credential source is used.

use super::{resolve_target, SshOptions};
use crate::config::{KeymakerConfig, SshAuthConfig, SshTargetConfig};
use crate::error::KeymakerError;
use crate::policy::{allow_ssh_auth_route, allow_ssh_route_step};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[derive(Clone, Copy)]
pub(super) struct VaultSshAuth<'a> {
    pub profile: &'a str,
    pub key_ref: &'a str,
    pub public_key: Option<&'a str>,
    pub public_key_ref: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub(super) enum Auth<'a> {
    Vault(VaultSshAuth<'a>),
    Agent {
        socket: &'a Path,
        public_key: &'a str,
    },
}

impl Auth<'_> {
    fn same_authority(self, other: Self) -> bool {
        match (self, other) {
            (Self::Vault(left), Self::Vault(right)) => left.profile == right.profile,
            (Self::Agent { socket: left, .. }, Self::Agent { socket: right, .. }) => left == right,
            _ => false,
        }
    }

    fn has_local_identity(self) -> bool {
        match self {
            Self::Vault(vault) => vault.public_key.is_some(),
            Self::Agent { .. } => true,
        }
    }
}

pub(super) struct Hop<'a> {
    pub target: &'a SshTargetConfig,
    pub auth: Auth<'a>,
    pub known_hosts: Option<Vec<u8>>,
}

pub(super) struct Route<'a> {
    pub hops: Vec<Hop<'a>>,
}

impl<'a> Route<'a> {
    pub fn resolve(
        cfg: &'a KeymakerConfig,
        destination: &str,
        options: SshOptions<'_>,
    ) -> Result<Self, KeymakerError> {
        let mut current = Some(destination);
        let mut seen = BTreeSet::new();
        let mut hops: Vec<Hop<'_>> = Vec::new();
        while let Some(name) = current {
            let target = resolve_target(cfg, name)?;
            let auth = resolve_auth(target, options)?;
            let same_authority = hops.first().is_none_or(|hop| hop.auth.same_authority(auth));
            if !allow_ssh_route_step(hops.len(), !seen.insert(name), same_authority) {
                return Err(KeymakerError::Refusal(
                    "SSH jump chain must be acyclic, bounded to four hosts, and use one auth authority"
                        .into(),
                ));
            }
            validate_endpoint(target)?;
            let known_hosts = target
                .known_hosts
                .as_deref()
                .map(read_known_hosts)
                .transpose()?;
            if (target.jump.is_some() || !hops.is_empty())
                && (known_hosts.is_none() || !auth.has_local_identity())
            {
                return Err(KeymakerError::Refusal(
                    "every SSH jump hop requires a local public identity and pinned known_hosts file"
                        .into(),
                ));
            }
            hops.push(Hop {
                target,
                auth,
                known_hosts,
            });
            current = target.jump.as_deref();
        }
        Ok(Self { hops })
    }
}

pub(super) fn legacy_vault_auth(
    target: &SshTargetConfig,
) -> Result<VaultSshAuth<'_>, KeymakerError> {
    let (Some(profile), Some(key_ref)) = (target.profile.as_deref(), target.key_ref.as_deref())
    else {
        return Err(KeymakerError::Refusal(
            "select a named SSH auth route with --auth".into(),
        ));
    };
    Ok(VaultSshAuth {
        profile,
        key_ref,
        public_key: target.public_key.as_deref(),
        public_key_ref: target.public_key_ref.as_deref(),
    })
}

fn resolve_auth<'a>(
    target: &'a SshTargetConfig,
    options: SshOptions<'_>,
) -> Result<Auth<'a>, KeymakerError> {
    let Some(name) = options.auth else {
        return Ok(Auth::Vault(legacy_vault_auth(target)?));
    };
    let auth = target.auth.get(name);
    if !allow_ssh_auth_route(
        auth.is_some(),
        matches!(auth, Some(SshAuthConfig::Vault { .. })),
        options.runtime_token,
    ) {
        return Err(KeymakerError::Refusal(
            "selected SSH auth route is unavailable or does not accept runtime tokens".into(),
        ));
    }
    Ok(match auth.expect("admitted SSH auth route exists") {
        SshAuthConfig::Vault {
            profile,
            key_ref,
            public_key,
        } => Auth::Vault(VaultSshAuth {
            profile,
            key_ref,
            public_key: Some(public_key),
            public_key_ref: None,
        }),
        SshAuthConfig::SshAgent { socket, public_key } => Auth::Agent { socket, public_key },
    })
}

fn validate_endpoint(target: &SshTargetConfig) -> Result<(), KeymakerError> {
    let valid_name = target.host.len() <= 253
        && target
            .host
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && target
            .host
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || b".-_".contains(&ch));
    if !(valid_name || target.host.parse::<std::net::IpAddr>().is_ok())
        || target.user.as_ref().is_some_and(|user| {
            user.is_empty()
                || user.len() > 64
                || user.starts_with('-')
                || !user
                    .bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || b"_-.".contains(&ch))
        })
        || target.port == Some(0)
    {
        return Err(KeymakerError::Refusal(
            "invalid SSH host, user, or port".into(),
        ));
    }
    Ok(())
}

fn read_known_hosts(path: &Path) -> Result<Vec<u8>, KeymakerError> {
    const LIMIT: u64 = 1024 * 1024;
    let refusal = || KeymakerError::Refusal("invalid or missing SSH known_hosts file".into());
    let uid = unsafe { libc::geteuid() };
    let trusted = |metadata: &fs::Metadata| {
        (metadata.uid() == 0 || metadata.uid() == uid) && metadata.mode() & 0o022 == 0
    };
    if !path.is_absolute()
        || path
            .components()
            .any(|component| component == std::path::Component::ParentDir)
    {
        return Err(refusal());
    }
    for parent in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent).map_err(|_| refusal())?;
        if !metadata.is_dir() || !trusted(&metadata) {
            return Err(refusal());
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| refusal())?;
    let metadata = file.metadata().map_err(|_| refusal())?;
    if !metadata.is_file() || !trusted(&metadata) {
        return Err(refusal());
    }
    let mut content = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut content)
        .map_err(|_| refusal())?;
    if content.is_empty() || content.len() as u64 > LIMIT {
        return Err(refusal());
    }
    Ok(content)
}
