//! Composable ephemeral TTL ssh-agent runner (`ssh-agent` for ssh/mosh/rsync/git) and hardened `ssh` wrapper.

use crate::config::KeymakerConfig;
use crate::error::KeymakerError;
use serde::Serialize;
use std::path::Path;

#[cfg(unix)]
use {
    crate::backends::{backend_for, process, BackendContext},
    crate::config::{SshAuthConfig, SshTargetConfig},
    crate::crypto_policy::{hardened_ssh_options_with_kex, validate_ssh_pubkey, HARDENED_KEX},
    crate::env_scrub::{clean_process_env_excluding, provider_command},
    crate::policy::{allow_ssh_auth_route, allow_ssh_identity, check_ref},
    crate::store::load_profile_token,
    std::collections::BTreeMap,
    std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    std::os::unix::net::SocketAddr,
    std::path::PathBuf,
    std::process::{Child, Command, Stdio},
    std::time::{Duration, Instant},
    tempfile::TempDir,
    zeroize::Zeroizing,
};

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
            profile: t.profile.clone(),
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

#[cfg(unix)]
struct ScopedAgent {
    child: Child,
    dir: TempDir,
}

#[cfg(unix)]
const AGENT_SOCKET: &str = "agent.sock";

#[cfg(unix)]
fn agent_socket_dir(temp_root: &Path) -> Result<TempDir, KeymakerError> {
    let mut builder = tempfile::Builder::new();
    builder
        .prefix("keymaker-agent-")
        .permissions(std::fs::Permissions::from_mode(0o700));
    if temp_root.is_absolute() {
        let dir = builder.tempdir_in(temp_root)?;
        if SocketAddr::from_pathname(dir.path().join(AGENT_SOCKET)).is_ok() {
            return Ok(dir);
        }
    }

    // Nested runner paths can exceed the platform's Unix socket address size.
    // Use the system's short temp path for this private socket directory only.
    Ok(builder.tempdir_in(std::fs::canonicalize("/tmp")?)?)
}

#[cfg(all(test, unix))]
#[test]
fn agent_socket_fits_with_a_long_temp_root() {
    let fixture = tempfile::tempdir().unwrap();
    let long_root = fixture.path().join("long".repeat(35));
    std::fs::create_dir(&long_root).unwrap();

    let dir = agent_socket_dir(&long_root).unwrap();
    let socket = dir.path().join(AGENT_SOCKET);
    assert!(!socket.starts_with(&long_root));
    assert!(SocketAddr::from_pathname(socket).is_ok());
    assert_eq!(
        dir.path().metadata().unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(long_root.read_dir().unwrap().count(), 0);
}

#[cfg(unix)]
impl ScopedAgent {
    fn start(ctx: &BackendContext, ttl_seconds: u32) -> Result<Self, KeymakerError> {
        let dir = agent_socket_dir(&std::env::temp_dir())?;
        let socket = dir.path().join(AGENT_SOCKET);
        let agent = std::env::var("KEYMAKER_SSH_AGENT_BIN").unwrap_or_else(|_| "ssh-agent".into());
        let child = ctx
            .command(agent)
            .args(["-D", "-t", &ttl_seconds.to_string(), "-a"])
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| KeymakerError::Backend(format!("failed to start ssh-agent: {e}")))?;
        let mut scoped = Self { child, dir };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if scoped.child.try_wait()?.is_some() {
                return Err(KeymakerError::Backend(
                    "ephemeral ssh-agent exited during startup".into(),
                ));
            }
            if std::fs::symlink_metadata(&socket).is_ok_and(|m| m.file_type().is_socket()) {
                return Ok(scoped);
            }
            if Instant::now() >= deadline {
                return Err(KeymakerError::Backend(
                    "ephemeral ssh-agent socket did not become ready".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join(AGENT_SOCKET)
    }
}

#[cfg(unix)]
impl Drop for ScopedAgent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn resolve_target<'a>(
    cfg: &'a KeymakerConfig,
    name: &str,
) -> Result<&'a SshTargetConfig, KeymakerError> {
    cfg.ssh_targets
        .get(name)
        .ok_or_else(|| KeymakerError::Refusal(format!("SSH target '{name}' is not registered")))
}

#[cfg(unix)]
fn same_public_identity(left: &str, right: &str) -> bool {
    left.split_whitespace()
        .take(2)
        .eq(right.split_whitespace().take(2))
}

#[cfg(unix)]
struct VaultSshAuth<'a> {
    profile: &'a str,
    key_ref: &'a str,
    public_key: Option<&'a str>,
    public_key_ref: Option<&'a str>,
}

#[cfg(unix)]
fn legacy_vault_auth(target: &SshTargetConfig) -> Result<VaultSshAuth<'_>, KeymakerError> {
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

#[cfg(unix)]
fn with_agent(
    root: &Path,
    cfg: &KeymakerConfig,
    target: &SshTargetConfig,
    auth: VaultSshAuth<'_>,
    use_runtime_env: bool,
    run: impl FnOnce(&Path, &str, BTreeMap<String, String>) -> Result<i32, KeymakerError>,
) -> Result<i32, KeymakerError> {
    let profile = cfg.get_profile(auth.profile)?;
    let backend = backend_for(&profile.backend)?;
    let policy = profile.policy(backend.scheme());
    let key_ref = backend.parse_ref(auth.key_ref)?;
    check_ref(&policy, &key_ref)?;
    let public_ref = auth
        .public_key_ref
        .map(|raw| {
            let reference = backend.parse_ref(raw)?;
            check_ref(&policy, &reference)?;
            Ok::<_, KeymakerError>(reference)
        })
        .transpose()?;
    let token = load_profile_token(root, auth.profile, profile, use_runtime_env)?;
    let ctx = BackendContext::new(auth.profile.to_owned(), token, profile.binary.clone(), 45)
        .with_bootstrap_names(cfg);
    let expected_public = public_ref
        .as_ref()
        .map(|reference| backend.resolve(&ctx, reference))
        .transpose()?;
    if let Some(expected) = &expected_public {
        validate_ssh_pubkey(expected)?;
    }
    let key = backend.resolve(&ctx, &key_ref)?;
    if key.trim().is_empty() {
        return Err(KeymakerError::Refusal(
            "resolved SSH private key is empty".into(),
        ));
    }

    let agent = ScopedAgent::start(&ctx, target.ttl_seconds)?;
    let add = std::env::var("KEYMAKER_SSH_ADD_BIN").unwrap_or_else(|_| "ssh-add".into());
    let mut input = Zeroizing::new(key.as_bytes().to_vec());
    if !input.ends_with(b"\n") {
        input.push(b'\n');
    }
    ctx.read_command(
        ctx.command(&add)
            .arg("-")
            .env("SSH_AUTH_SOCK", agent.socket())
            .env("SSH_ASKPASS_REQUIRE", "never"),
        "ssh-add",
        Some(&input),
    )?;

    let identities = ctx.read_command(
        ctx.command(&add)
            .arg("-L")
            .env("SSH_AUTH_SOCK", agent.socket()),
        "ssh-add identity query",
        None,
    )?;
    let identities = std::str::from_utf8(&identities).map_err(|_| {
        KeymakerError::Refusal("ssh-agent returned an invalid public identity".into())
    })?;
    let mut lines = identities.lines().filter(|line| !line.trim().is_empty());
    let loaded = lines
        .next()
        .filter(|_| lines.next().is_none())
        .ok_or_else(|| {
            KeymakerError::Refusal("scoped ssh-agent must contain exactly one identity".into())
        })?;
    if let Some(warn) = validate_ssh_pubkey(loaded)? {
        eprintln!("keymaker warning: {}", warn.detail);
    }
    let expected = auth
        .public_key
        .or_else(|| expected_public.as_ref().map(|key| key.as_str()));
    if !allow_ssh_identity(expected.map(|key| same_public_identity(key, loaded))) {
        return Err(KeymakerError::Refusal(
            "loaded SSH identity does not match the configured public key".into(),
        ));
    }

    drop(input);
    drop(key);
    drop(ctx);
    let mut env = ssh_agent_env(cfg, &agent.socket())?;
    env.insert("SSH_AGENT_PID".into(), agent.child.id().to_string());
    run(agent.dir.path(), loaded, env)
}

#[cfg(unix)]
fn ssh_agent_env(
    cfg: &KeymakerConfig,
    socket: &Path,
) -> Result<BTreeMap<String, String>, KeymakerError> {
    let socket = socket
        .to_str()
        .ok_or_else(|| KeymakerError::Refusal("SSH agent socket path must be UTF-8".into()))?;
    let mut env = clean_process_env_excluding(&cfg.bootstrap_env_names());
    env.retain(|key, _| {
        !key.eq_ignore_ascii_case("SSH_AUTH_SOCK") && !key.eq_ignore_ascii_case("SSH_AGENT_PID")
    });
    env.insert("SSH_AUTH_SOCK".into(), socket.into());
    Ok(env)
}

#[cfg(unix)]
fn run_command(command: &mut Command, env: BTreeMap<String, String>) -> Result<i32, KeymakerError> {
    let status =
        command.env_clear().envs(env).status().map_err(|e| {
            KeymakerError::Backend(format!("failed to run SSH consumer command: {e}"))
        })?;
    Ok(status.code().unwrap_or(1))
}

/// Runs an arbitrary transport with a fresh agent containing only the profile's validated identity.
#[cfg(unix)]
pub fn run_with_ephemeral_agent(
    root: &Path,
    cfg: &KeymakerConfig,
    target_name: &str,
    use_runtime_env: bool,
    cmd: &[String],
) -> Result<i32, KeymakerError> {
    let (program, args) = cmd.split_first().ok_or_else(|| {
        KeymakerError::Refusal("missing command to run under ephemeral ssh-agent".into())
    })?;
    let target = resolve_target(cfg, target_name)?;
    with_agent(
        root,
        cfg,
        target,
        legacy_vault_auth(target)?,
        use_runtime_env,
        |_, _, env| run_command(Command::new(program).args(args), env),
    )
}

#[cfg(unix)]
pub fn run_hardened_ssh(
    root: &Path,
    cfg: &KeymakerConfig,
    target_name: &str,
    auth_name: Option<&str>,
    use_runtime_env: bool,
    remote_cmd: &[String],
) -> Result<i32, KeymakerError> {
    let target = resolve_target(cfg, target_name)?;
    if target.fixed_command.is_some() && !remote_cmd.is_empty() {
        return Err(KeymakerError::Refusal(
            "target enforces a fixed_command; command override is refused".into(),
        ));
    }
    let run = |directory: &Path, public_key: &str, env| {
        run_ssh_transport(cfg, target, directory, public_key, remote_cmd, env)
    };
    let Some(name) = auth_name else {
        return with_agent(
            root,
            cfg,
            target,
            legacy_vault_auth(target)?,
            use_runtime_env,
            run,
        );
    };
    let auth = target.auth.get(name);
    if !allow_ssh_auth_route(
        auth.is_some(),
        matches!(auth, Some(SshAuthConfig::Vault { .. })),
        use_runtime_env,
    ) {
        return Err(KeymakerError::Refusal(
            "selected SSH auth route is unavailable or does not accept runtime tokens".into(),
        ));
    }
    match auth.expect("admitted SSH auth route exists") {
        SshAuthConfig::Vault {
            profile,
            key_ref,
            public_key,
        } => with_agent(
            root,
            cfg,
            target,
            VaultSshAuth {
                profile,
                key_ref,
                public_key: Some(public_key),
                public_key_ref: None,
            },
            use_runtime_env,
            run,
        ),
        SshAuthConfig::SshAgent { socket, public_key } => {
            if !std::fs::symlink_metadata(socket).is_ok_and(|metadata| {
                metadata.file_type().is_socket() && metadata.uid() == unsafe { libc::geteuid() }
            }) {
                return Err(KeymakerError::Refusal(
                    "configured SSH agent socket is unavailable to this user".into(),
                ));
            }
            let directory = tempfile::tempdir()?;
            run(directory.path(), public_key, ssh_agent_env(cfg, socket)?)
        }
    }
}

#[cfg(unix)]
fn run_ssh_transport(
    cfg: &KeymakerConfig,
    target: &SshTargetConfig,
    directory: &Path,
    identity: &str,
    remote_cmd: &[String],
    env: BTreeMap<String, String>,
) -> Result<i32, KeymakerError> {
    let ssh_bin = std::env::var("KEYMAKER_SSH_BIN").unwrap_or_else(|_| "ssh".into());
    let dest = match &target.user {
        Some(user) => format!("{user}@{}", target.host),
        None => target.host.clone(),
    };
    let supported_kex = process::capture(
        provider_command(&ssh_bin, &cfg.bootstrap_env_names()).args(["-Q", "kex"]),
        Duration::from_secs(45),
        process::DEFAULT_OUTPUT_LIMIT,
        None,
        "OpenSSH algorithm query",
        false,
    )?;
    let supported_kex = std::str::from_utf8(&supported_kex)
        .map_err(|_| KeymakerError::Backend("OpenSSH returned invalid algorithm names".into()))?;
    let kex = HARDENED_KEX
        .split(',')
        .filter(|candidate| {
            supported_kex
                .lines()
                .any(|supported| supported == *candidate)
        })
        .collect::<Vec<_>>()
        .join(",");
    if kex.is_empty() {
        return Err(KeymakerError::Refusal(
            "OpenSSH supports none of the approved key exchange algorithms".into(),
        ));
    }
    let public_file = directory.join("identity.pub");
    std::fs::write(&public_file, format!("{identity}\n"))?;
    let mut cmd = Command::new(ssh_bin);
    cmd.args(["-F", "/dev/null"])
        .args(hardened_ssh_options_with_kex(&kex))
        .args([
            "-o",
            "IdentityAgent=SSH_AUTH_SOCK",
            "-o",
            "ForwardAgent=no",
            "-o",
            "PreferredAuthentications=publickey",
        ])
        .arg("-i")
        .arg(public_file);
    if let Some(port) = target.port {
        cmd.args(["-p", &port.to_string()]);
    }
    if let Some(path) = &target.known_hosts {
        let path = path
            .to_str()
            .filter(|path| !path.is_empty() && !path.contains(['\r', '\n', '\0', '"', '%', '\\']))
            .ok_or_else(|| KeymakerError::Refusal("invalid SSH known_hosts path".into()))?;
        cmd.args([
            "-o",
            &format!("UserKnownHostsFile=\"{path}\""),
            "-o",
            "GlobalKnownHostsFile=none",
        ]);
    }
    cmd.arg("--").arg(dest);
    if let Some(fixed) = &target.fixed_command {
        cmd.arg(fixed);
    } else {
        cmd.args(remote_cmd);
    }
    run_command(&mut cmd, env)
}

#[cfg(not(unix))]
pub fn run_with_ephemeral_agent(
    _root: &Path,
    _cfg: &KeymakerConfig,
    _target: &str,
    _runtime: bool,
    _cmd: &[String],
) -> Result<i32, KeymakerError> {
    Err(KeymakerError::Refusal(
        "scoped OpenSSH agents currently require Unix sockets".into(),
    ))
}

#[cfg(not(unix))]
pub fn run_hardened_ssh(
    root: &Path,
    cfg: &KeymakerConfig,
    target: &str,
    _auth: Option<&str>,
    runtime: bool,
    cmd: &[String],
) -> Result<i32, KeymakerError> {
    run_with_ephemeral_agent(root, cfg, target, runtime, cmd)
}
