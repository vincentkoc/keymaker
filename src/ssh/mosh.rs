//! A qualified Mosh frontend using Keymaker's generated OpenSSH configuration.

use super::{remote_shell_command, SshOptions};
use crate::config::KeymakerConfig;
use crate::error::KeymakerError;
use crate::policy::{allow_mosh_ports, allow_mosh_transport};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(super) struct Mosh {
    frontend: PathBuf,
    client: PathBuf,
    pub ssh: String,
    perl: PathBuf,
    bind_server: String,
    ports: Option<String>,
}

pub(super) fn resolve(
    cfg: &KeymakerConfig,
    options: SshOptions<'_>,
    fixed_command: bool,
    bind_server: Option<&str>,
) -> Result<Option<Mosh>, KeymakerError> {
    if !options.mosh {
        return Ok(None);
    }
    if !allow_mosh_transport(options.tty, options.local_forward.is_some(), fixed_command) {
        return Err(KeymakerError::Refusal(
            "Mosh requires a managed route without an SSH TTY flag, TCP forwarding, or a fixed command"
                .into(),
        ));
    }
    let bind_server = bind_server.unwrap_or("ssh");
    if !matches!(bind_server, "ssh" | "any") && bind_server.parse::<std::net::IpAddr>().is_err() {
        return Err(KeymakerError::Refusal(
            "invalid managed Mosh bind address".into(),
        ));
    }
    let ports = options.mosh_ports.map(parse_ports).transpose()?;
    let configured = cfg.mosh.as_ref().ok_or_else(|| {
        KeymakerError::Refusal("managed Mosh requires a qualified local frontend and client".into())
    })?;
    let ssh = std::env::var_os("KEYMAKER_SSH_BIN").unwrap_or_else(|| "/usr/bin/ssh".into());
    let ssh = qualified_executable(Path::new(&ssh), None)?
        .into_os_string()
        .into_string()
        .map_err(|_| {
            KeymakerError::Refusal("managed Mosh requires a UTF-8 SSH executable".into())
        })?;
    Ok(Some(Mosh {
        ssh,
        bind_server: bind_server.into(),
        perl: qualified_executable(Path::new("/usr/bin/perl"), None)?,
        frontend: qualified_executable(&configured.frontend, Some(&configured.frontend_sha256))?,
        client: qualified_executable(&configured.client, Some(&configured.client_sha256))?,
        ports,
    }))
}

impl Mosh {
    pub fn command(&self, config: &Path, remote_cmd: &[String]) -> Result<Command, KeymakerError> {
        let config = config.to_str().ok_or_else(|| {
            KeymakerError::Refusal("managed Mosh requires a UTF-8 SSH config path".into())
        })?;
        let bootstrap = remote_shell_command(&[self.ssh.clone(), "-F".into(), config.into()]);
        let mut command = Command::new(&self.perl);
        command
            .arg(&self.frontend)
            .arg(format!("--client={}", self.client.display()))
            .args(["-4", "-a", "--experimental-remote-ip=remote"])
            .arg(format!("--bind-server={}", self.bind_server))
            .arg(format!("--ssh={bootstrap}"));
        if let Some(ports) = &self.ports {
            command.arg(format!("--port={ports}"));
        }
        command.args(["--", "keymaker-hop-0"]).args(remote_cmd);
        Ok(command)
    }
}

pub(super) fn environment(mut env: BTreeMap<String, String>) -> BTreeMap<String, String> {
    env.retain(|name, _| {
        let name = name.to_ascii_uppercase();
        !["PERL", "DYLD_", "LD_", "MOSH_"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
    });
    env
}

fn parse_ports(ports: &str) -> Result<String, KeymakerError> {
    let invalid = || KeymakerError::Refusal("invalid managed Mosh UDP port or range".into());
    let (first, last) = ports.split_once(':').unwrap_or((ports, ports));
    let first: u64 = first.parse().map_err(|_| invalid())?;
    let last: u64 = last.parse().map_err(|_| invalid())?;
    if !allow_mosh_ports(first, last) {
        return Err(invalid());
    }
    Ok(if first == last {
        first.to_string()
    } else {
        format!("{first}:{last}")
    })
}

fn qualified_executable(path: &Path, sha256: Option<&str>) -> Result<PathBuf, KeymakerError> {
    let invalid =
        || KeymakerError::Refusal("managed Mosh executable or pinned digest is invalid".into());
    if !path.is_absolute() {
        return Err(invalid());
    }
    let path = path.canonicalize().map_err(|_| invalid())?;
    let uid = unsafe { libc::geteuid() };
    for component in path.ancestors() {
        let metadata = fs::symlink_metadata(component).map_err(|_| invalid())?;
        if (metadata.uid() != uid && metadata.uid() != 0) || metadata.mode() & 0o022 != 0 {
            return Err(invalid());
        }
        if component == path && (!metadata.is_file() || metadata.mode() & 0o111 == 0) {
            return Err(invalid());
        }
    }
    if let Some(expected) = sha256 {
        let mut file = File::open(&path).map_err(|_| invalid())?;
        let mut digest = Sha256::new();
        io::copy(&mut file, &mut digest).map_err(|_| invalid())?;
        if hex::encode(digest.finalize()) != expected {
            return Err(invalid());
        }
    }
    Ok(path)
}
