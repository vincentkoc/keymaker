//! Composable ephemeral TTL ssh-agent runner (`ssh-agent` for ssh/mosh/rsync/git) and hardened `ssh` wrapper.

use crate::backends::{backend_for, BackendContext};
use crate::config::{KeymakerConfig, SshTargetConfig};
use crate::crypto_policy::{hardened_ssh_options, validate_ssh_pubkey};
use crate::env_scrub::clean_process_env;
use crate::error::KeymakerError;
use crate::policy::check_ref;
use crate::store::load_profile_token;
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

#[derive(Debug, Serialize)]
pub struct SshTargetStatus {
    pub target: String,
    pub registered: bool,
    pub profile: Option<String>,
    pub host: Option<String>,
    pub ttl_seconds: Option<u32>,
}

pub fn query_ssh_target(cfg: &KeymakerConfig, target: &str) -> SshTargetStatus {
    match cfg.ssh_targets.get(target) {
        Some(t) => SshTargetStatus {
            target: target.to_string(),
            registered: true,
            profile: Some(t.profile.clone()),
            host: Some(t.host.clone()),
            ttl_seconds: Some(t.ttl_seconds),
        },
        None => SshTargetStatus {
            target: target.to_string(),
            registered: false,
            profile: None,
            host: None,
            ttl_seconds: None,
        },
    }
}

struct EphemeralAgentGuard {
    pid: Option<u32>,
    sock_dir: PathBuf,
}

impl Drop for EphemeralAgentGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid {
            #[cfg(unix)]
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
            #[cfg(windows)]
            {
                let _ = Command::new("taskkill")
                    .args(["/F", "/PID", &pid.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        let _ = std::fs::remove_dir_all(&self.sock_dir);
    }
}

fn resolve_target<'a>(
    cfg: &'a KeymakerConfig,
    name: &str,
) -> Result<&'a SshTargetConfig, KeymakerError> {
    cfg.ssh_targets
        .get(name)
        .ok_or_else(|| KeymakerError::Refusal(format!("SSH target '{name}' is not registered")))
}

/// Starts an ephemeral scoped TTL ssh-agent with ONLY this target's key, then executes `cmd`.
/// Works identically for `ssh`, `mosh`, `rsync`, `scp`, `git`, or any SSH-agent consumer.
pub fn run_with_ephemeral_agent(
    root: &Path,
    cfg: &KeymakerConfig,
    target_name: &str,
    use_runtime_env: bool,
    cmd: &[String],
) -> Result<i32, KeymakerError> {
    if cmd.is_empty() {
        return Err(KeymakerError::Refusal(
            "missing command to run under ephemeral ssh-agent".into(),
        ));
    }
    let target = resolve_target(cfg, target_name)?;
    let profile = cfg.get_profile(&target.profile)?;
    let backend = backend_for(&profile.backend)?;
    let policy = profile.policy(backend.scheme());

    let key_ref = backend.parse_ref(&target.key_ref)?;
    check_ref(&policy, &key_ref)?;
    let pub_ref = match &target.public_key_ref {
        Some(raw) => {
            let parsed = backend.parse_ref(raw)?;
            check_ref(&policy, &parsed)?;
            Some(parsed)
        }
        None => None,
    };

    let token = load_profile_token(root, &target.profile, profile, use_runtime_env)?;
    let ctx = BackendContext {
        profile_name: target.profile.clone(),
        token,
        binary_override: profile.binary.clone(),
        timeout_secs: 45,
    };

    if let Some(ref pref) = pub_ref {
        let pubkey = backend.resolve(&ctx, pref)?;
        if let Some(warn) = validate_ssh_pubkey(&pubkey)? {
            eprintln!("keymaker warning: {}", warn.detail);
        }
    }
    let private_key: Zeroizing<String> = backend.resolve(&ctx, &key_ref)?;
    if private_key.trim().is_empty() {
        return Err(KeymakerError::Refusal(
            "resolved SSH private key is empty".into(),
        ));
    }

    let sock_dir = std::env::temp_dir().join(format!(
        "keymaker-agent-{}-{}",
        std::process::id(),
        target_name
    ));
    std::fs::create_dir_all(&sock_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let sock_path = sock_dir.join("agent.sock");
    let mut guard = EphemeralAgentGuard {
        pid: None,
        sock_dir,
    };

    let agent_bin = std::env::var("KEYMAKER_SSH_AGENT_BIN").unwrap_or_else(|_| "ssh-agent".into());
    let add_bin = std::env::var("KEYMAKER_SSH_ADD_BIN").unwrap_or_else(|_| "ssh-add".into());

    let agent_out = Command::new(&agent_bin)
        .args([
            "-s",
            "-a",
            sock_path.to_str().unwrap_or(""),
            "-t",
            &target.ttl_seconds.to_string(),
        ])
        .env_clear()
        .envs(clean_process_env())
        .output()
        .map_err(|e| KeymakerError::Backend(format!("failed to start ssh-agent: {e}")))?;
    if !agent_out.status.success() {
        return Err(KeymakerError::Backend(
            "ephemeral ssh-agent failed to start".into(),
        ));
    }
    let agent_stdout = String::from_utf8_lossy(&agent_out.stdout);
    guard.pid = parse_agent_pid(&agent_stdout);

    let mut add_child = Command::new(&add_bin)
        .arg("-")
        .env_clear()
        .envs(clean_process_env())
        .env("SSH_AUTH_SOCK", &sock_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| KeymakerError::Backend(format!("failed to start ssh-add: {e}")))?;
    if let Some(mut sin) = add_child.stdin.take() {
        sin.write_all(private_key.as_bytes())?;
        if !private_key.ends_with('\n') {
            sin.write_all(b"\n")?;
        }
    }
    let add_status = add_child.wait()?;
    if !add_status.success() {
        return Err(KeymakerError::Backend(
            "ssh-add failed to load scoped private key".into(),
        ));
    }

    let mut child_env = clean_process_env();
    child_env.remove("SSH_AUTH_SOCK");
    child_env.remove("SSH_AGENT_PID");
    child_env.insert(
        "SSH_AUTH_SOCK".into(),
        sock_path.to_string_lossy().into_owned(),
    );
    if let Some(pid) = guard.pid {
        child_env.insert("SSH_AGENT_PID".into(), pid.to_string());
    }

    let status = Command::new(&cmd[0])
        .args(&cmd[1..])
        .env_clear()
        .envs(child_env)
        .status()
        .map_err(|e| KeymakerError::Backend(format!("failed to run '{}': {e}", cmd[0])))?;
    Ok(status.code().unwrap_or(1))
}

pub fn run_hardened_ssh(
    root: &Path,
    cfg: &KeymakerConfig,
    target_name: &str,
    use_runtime_env: bool,
    remote_cmd: &[String],
) -> Result<i32, KeymakerError> {
    let target = resolve_target(cfg, target_name)?;
    if target.fixed_command.is_some() && !remote_cmd.is_empty() {
        return Err(KeymakerError::Refusal(
            "target enforces a fixed_command; command override is refused".into(),
        ));
    }
    let ssh_bin = std::env::var("KEYMAKER_SSH_BIN").unwrap_or_else(|_| "ssh".into());
    let mut args = vec![ssh_bin];
    args.extend(hardened_ssh_options());
    if let Some(port) = target.port {
        args.push("-p".into());
        args.push(port.to_string());
    }
    let dest = match &target.user {
        Some(u) => format!("{u}@{}", target.host),
        None => target.host.clone(),
    };
    args.push(dest);
    if let Some(fixed) = &target.fixed_command {
        args.push(fixed.clone());
    } else {
        args.extend(remote_cmd.iter().cloned());
    }
    run_with_ephemeral_agent(root, cfg, target_name, use_runtime_env, &args)
}

fn parse_agent_pid(stdout: &str) -> Option<u32> {
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("SSH_AGENT_PID=") {
            let num = rest.split(';').next().unwrap_or("").trim();
            if let Ok(pid) = num.parse::<u32>() {
                return Some(pid);
            }
        }
    }
    None
}
