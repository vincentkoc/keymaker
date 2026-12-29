//! Composable ephemeral TTL ssh-agent runner (`ssh-agent` for ssh/mosh/rsync/git) and hardened `ssh` wrapper.

#[cfg(unix)]
mod mosh;
#[cfg(unix)]
mod route;
#[cfg(unix)]
mod session;

use crate::config::KeymakerConfig;
use crate::error::KeymakerError;
use serde::Serialize;
use std::path::Path;

#[cfg(unix)]
use {
    crate::backends::{backend_for, process, BackendContext, VaultBackend},
    crate::config::SshTargetConfig,
    crate::crypto_policy::{hardened_ssh_options_with_kex, validate_ssh_pubkey, HARDENED_KEX},
    crate::env_scrub::{clean_process_env_excluding, provider_command},
    crate::policy::{allow_ssh_forward_ports, allow_ssh_identity, check_ref, SecretRef},
    crate::store::load_profile_token,
    route::{Auth, Route, VaultSshAuth},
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
fn with_agent(
    root: &Path,
    cfg: &KeymakerConfig,
    ttl_seconds: u32,
    auths: &[VaultSshAuth<'_>],
    use_runtime_env: bool,
    run: impl FnOnce(&Path, &[&str], BTreeMap<String, String>) -> Result<i32, KeymakerError>,
) -> Result<i32, KeymakerError> {
    let first = auths.first().expect("managed SSH route has a destination");
    let profile = cfg.get_profile(first.profile)?;
    let backend = backend_for(&profile.backend)?;
    let policy = profile.policy(backend.scheme());
    let references: Vec<SecretRef> = auths
        .iter()
        .map(|auth| {
            let reference = backend.parse_ref(auth.key_ref)?;
            check_ref(&policy, &reference)?;
            Ok::<_, KeymakerError>(reference)
        })
        .collect::<Result<_, _>>()?;
    let public_reference = first
        .public_key_ref
        .map(|raw| {
            let reference = backend.parse_ref(raw)?;
            check_ref(&policy, &reference)?;
            Ok::<_, KeymakerError>(reference)
        })
        .transpose()?;
    let token = load_profile_token(root, first.profile, profile, use_runtime_env)?;
    let ctx = BackendContext::new(first.profile.to_owned(), token, profile.binary.clone(), 45)
        .with_bootstrap_names(cfg);
    let public_from_vault = public_reference
        .as_ref()
        .map(|reference| backend.resolve(&ctx, reference))
        .transpose()?;
    if let Some(public_key) = &public_from_vault {
        validate_ssh_pubkey(public_key)?;
    }

    let agent = ScopedAgent::start(&ctx, ttl_seconds)?;
    let add = std::env::var("KEYMAKER_SSH_ADD_BIN").unwrap_or_else(|_| "ssh-add".into());
    let mut identities: BTreeMap<&str, String> = BTreeMap::new();
    for (auth, reference) in auths.iter().zip(&references) {
        let expected = auth
            .public_key
            .or_else(|| public_from_vault.as_ref().map(|key| key.as_str()));
        if let Some(loaded) = identities.get(reference.raw.as_str()) {
            check_loaded_identity(expected, loaded)?;
            continue;
        }
        load_agent_key(backend.as_ref(), &ctx, &agent, &add, reference)?;
        let loaded = agent_identities(&ctx, &agent, &add)?;
        if loaded.len() != identities.len() + 1
            || identities.values().any(|previous| {
                !loaded
                    .iter()
                    .any(|line| same_public_identity(previous, line))
            })
        {
            return Err(KeymakerError::Refusal(
                "scoped ssh-agent contains an unexpected identity set".into(),
            ));
        }
        let mut added = loaded.into_iter().filter(|line| {
            !identities
                .values()
                .any(|previous| same_public_identity(previous, line))
        });
        let identity = added
            .next()
            .filter(|_| added.next().is_none())
            .ok_or_else(|| {
                KeymakerError::Refusal("scoped ssh-agent must load exactly one new identity".into())
            })?;
        if let Some(warn) = validate_ssh_pubkey(&identity)? {
            eprintln!("keymaker warning: {}", warn.detail);
        }
        check_loaded_identity(expected, &identity)?;
        identities.insert(reference.raw.as_str(), identity);
    }

    drop(ctx);
    let mut env = ssh_agent_env(cfg, &agent.socket())?;
    env.insert("SSH_AGENT_PID".into(), agent.child.id().to_string());
    let pins = references
        .iter()
        .map(|reference| identities[reference.raw.as_str()].as_str())
        .collect::<Vec<_>>();
    run(agent.dir.path(), &pins, env)
}

#[cfg(unix)]
fn check_loaded_identity(expected: Option<&str>, loaded: &str) -> Result<(), KeymakerError> {
    if !allow_ssh_identity(expected.map(|key| same_public_identity(key, loaded))) {
        return Err(KeymakerError::Refusal(
            "loaded SSH identity does not match the configured public key".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn agent_identities(
    ctx: &BackendContext,
    agent: &ScopedAgent,
    add: &str,
) -> Result<Vec<String>, KeymakerError> {
    let output = ctx.read_command(
        ctx.command(add)
            .arg("-L")
            .env("SSH_AUTH_SOCK", agent.socket()),
        "ssh-add identity query",
        None,
    )?;
    let identities = std::str::from_utf8(&output).map_err(|_| {
        KeymakerError::Refusal("ssh-agent returned an invalid public identity".into())
    })?;
    Ok(identities
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect())
}

#[cfg(unix)]
fn load_agent_key(
    backend: &dyn VaultBackend,
    ctx: &BackendContext,
    agent: &ScopedAgent,
    add: &str,
    reference: &SecretRef,
) -> Result<(), KeymakerError> {
    let key = backend.resolve(ctx, reference)?;
    if key.trim().is_empty() {
        return Err(KeymakerError::Refusal(
            "resolved SSH private key is empty".into(),
        ));
    }
    let mut input = Zeroizing::new(key.as_bytes().to_vec());
    if !input.ends_with(b"\n") {
        input.push(b'\n');
    }
    ctx.read_command(
        ctx.command(add)
            .arg("-")
            .env("SSH_AUTH_SOCK", agent.socket())
            .env("SSH_ASKPASS_REQUIRE", "never"),
        "ssh-add",
        Some(&input),
    )?;
    Ok(())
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
        target.ttl_seconds,
        &[route::legacy_vault_auth(target)?],
        use_runtime_env,
        |_, _, env| run_command(Command::new(program).args(args), env),
    )
}

#[derive(Clone, Copy)]
pub struct SshOptions<'a> {
    pub auth: Option<&'a str>,
    pub runtime_token: bool,
    pub tty: bool,
    pub local_forward: Option<&'a str>,
    pub mosh: bool,
    pub mosh_ports: Option<&'a str>,
}

#[cfg(unix)]
fn parse_local_forward(value: &str) -> Result<(u64, u64), KeymakerError> {
    value
        .split_once(':')
        .and_then(|(local, remote)| Some((local.parse().ok()?, remote.parse().ok()?)))
        .filter(|(local, remote)| allow_ssh_forward_ports(*local, *remote))
        .ok_or_else(|| {
            KeymakerError::Refusal(
                "SSH local forwarding requires LOCAL:REMOTE ports in 1..=65535".into(),
            )
        })
}

#[cfg(unix)]
fn remote_shell_command(args: &[String]) -> String {
    args.iter()
        .map(|arg| format!("'{}'", arg.replace(char::from(39), "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(unix)]
pub fn run_hardened_ssh(
    root: &Path,
    cfg: &KeymakerConfig,
    target_name: &str,
    options: SshOptions<'_>,
    remote_cmd: &[String],
) -> Result<i32, KeymakerError> {
    let route = Route::resolve(cfg, target_name, options)?;
    let target = route.hops[0].target;
    if target.fixed_command.is_some() && !remote_cmd.is_empty() {
        return Err(KeymakerError::Refusal(
            "target enforces a fixed_command; command override is refused".into(),
        ));
    }
    let mosh = mosh::resolve(
        cfg,
        options,
        target.fixed_command.is_some(),
        target.mosh_bind_server.as_deref(),
    )?;
    let transport = SshTransport {
        mosh,
        local_forward: options.local_forward.map(parse_local_forward).transpose()?,
        route,
        tty: options.tty,
        remote_cmd,
    };
    let mut signals = session::watch()?;
    let mut run = |directory: &Path, public_keys: &[&str], env| {
        run_ssh_transport(cfg, &transport, directory, public_keys, env, &mut signals)
    };

    match transport.route.hops[0].auth {
        Auth::Vault(_) => {
            let vaults = transport
                .route
                .hops
                .iter()
                .map(|hop| match hop.auth {
                    Auth::Vault(vault) => vault,
                    Auth::Agent { .. } => unreachable!("route authority was validated"),
                })
                .collect::<Vec<_>>();
            let ttl = transport
                .route
                .hops
                .iter()
                .map(|hop| hop.target.ttl_seconds)
                .min()
                .expect("managed route has a destination");
            with_agent(root, cfg, ttl, &vaults, options.runtime_token, run)
        }
        Auth::Agent { socket, .. } => {
            if !std::fs::symlink_metadata(socket).is_ok_and(|metadata| {
                metadata.file_type().is_socket() && metadata.uid() == unsafe { libc::geteuid() }
            }) {
                return Err(KeymakerError::Refusal(
                    "configured SSH agent socket is unavailable to this user".into(),
                ));
            }
            let identities = transport
                .route
                .hops
                .iter()
                .map(|hop| match hop.auth {
                    Auth::Agent { public_key, .. } => public_key,
                    Auth::Vault(_) => unreachable!("route authority was validated"),
                })
                .collect::<Vec<_>>();
            let directory = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()?;
            run(directory.path(), &identities, ssh_agent_env(cfg, socket)?)
        }
    }
}

#[cfg(unix)]
struct SshTransport<'a> {
    route: Route<'a>,
    mosh: Option<mosh::Mosh>,
    local_forward: Option<(u64, u64)>,
    tty: bool,
    remote_cmd: &'a [String],
}

#[cfg(unix)]
fn run_ssh_transport(
    cfg: &KeymakerConfig,
    transport: &SshTransport<'_>,
    directory: &Path,
    identities: &[&str],
    env: BTreeMap<String, String>,
    signals: &mut signal_hook::iterator::Signals,
) -> Result<i32, KeymakerError> {
    let ssh_bin = match &transport.mosh {
        Some(mosh) => mosh.ssh.clone(),
        None => std::env::var("KEYMAKER_SSH_BIN").unwrap_or_else(|_| "ssh".into()),
    };
    let kex = managed_ssh_kex(cfg, &ssh_bin)?;
    let config = managed_ssh_config(&transport.route, directory, identities, &kex)?;
    if let Some(mosh) = &transport.mosh {
        let mut command = mosh.command(&config, transport.remote_cmd)?;
        return session::run(&mut command, mosh::environment(env), signals);
    }

    let mut cmd = Command::new(ssh_bin);
    cmd.arg("-F").arg(config);
    if transport.tty {
        cmd.arg("-tt");
    }
    if let Some((local, remote)) = transport.local_forward {
        cmd.args(["-o", "ExitOnForwardFailure=yes", "-L"])
            .arg(format!("127.0.0.1:{local}:localhost:{remote}"));
    }
    cmd.args(["--", "keymaker-hop-0"]);
    if let Some(fixed) = &transport.route.hops[0].target.fixed_command {
        cmd.arg(fixed);
    } else if !transport.remote_cmd.is_empty() {
        cmd.arg(remote_shell_command(transport.remote_cmd));
    }
    session::run(&mut cmd, env, signals)
}

#[cfg(unix)]
fn managed_ssh_kex(cfg: &KeymakerConfig, ssh_bin: &str) -> Result<String, KeymakerError> {
    let algorithms = process::capture(
        provider_command(ssh_bin, &cfg.bootstrap_env_names()).args(["-Q", "kex"]),
        Duration::from_secs(45),
        process::DEFAULT_OUTPUT_LIMIT,
        None,
        "OpenSSH algorithm query",
        false,
    )?;
    let algorithms = std::str::from_utf8(&algorithms)
        .map_err(|_| KeymakerError::Backend("OpenSSH returned invalid algorithm names".into()))?;
    let approved = HARDENED_KEX
        .split(',')
        .filter(|candidate| algorithms.lines().any(|algorithm| algorithm == *candidate))
        .collect::<Vec<_>>()
        .join(",");
    if approved.is_empty() {
        return Err(KeymakerError::Refusal(
            "OpenSSH supports none of the approved key exchange algorithms".into(),
        ));
    }
    Ok(approved)
}

#[cfg(unix)]
fn managed_ssh_config(
    route: &Route<'_>,
    directory: &Path,
    identities: &[&str],
    kex: &str,
) -> Result<PathBuf, KeymakerError> {
    use std::io::{BufWriter, Write};
    let path = directory.join("ssh-config");
    let mut config = BufWriter::new(std::fs::File::create_new(&path)?);
    for (index, (hop, identity)) in route.hops.iter().zip(identities).enumerate() {
        let public = directory.join(format!("identity-{index}.pub"));
        let key = identity
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        std::fs::write(&public, format!("{key}\n"))?;
        writeln!(config, "Host keymaker-hop-{index}")?;
        writeln!(config, "  HostName {}", hop.target.host)?;
        writeln!(config, "  IdentityFile {}", ssh_config_path(&public)?)?;
        if let Some(user) = &hop.target.user {
            writeln!(config, "  User {user}")?;
        }
        if let Some(port) = hop.target.port {
            writeln!(config, "  Port {port}")?;
        }
        if let Some(hosts) = &hop.known_hosts {
            let file = directory.join(format!("known-hosts-{index}"));
            std::fs::write(&file, hosts)?;
            writeln!(config, "  UserKnownHostsFile {}", ssh_config_path(&file)?)?;
            writeln!(config, "  GlobalKnownHostsFile none")?;
        }
        if index + 1 < route.hops.len() {
            writeln!(config, "  ProxyJump keymaker-hop-{}", index + 1)?;
        }
    }
    writeln!(config, "Host *")?;
    for [_, option] in hardened_ssh_options_with_kex(kex).as_chunks::<2>().0 {
        writeln!(config, "  {option}")?;
    }
    for option in [
        "IdentityAgent SSH_AUTH_SOCK",
        "ForwardAgent no",
        "PreferredAuthentications publickey",
        "UpdateHostKeys no",
        "AddKeysToAgent no",
        "ControlMaster no",
        "ControlPath none",
        "ControlPersist no",
        "ForkAfterAuthentication no",
        "PermitLocalCommand no",
        "ServerAliveInterval 15",
        "ServerAliveCountMax 3",
        "ConnectTimeout 15",
    ] {
        writeln!(config, "  {option}")?;
    }
    config.flush()?;
    Ok(path)
}

#[cfg(unix)]
fn ssh_config_path(path: &Path) -> Result<String, KeymakerError> {
    path.to_str()
        .filter(|name| {
            !name
                .chars()
                .any(|ch| ch.is_control() || matches!(ch, '"' | '%' | '\\'))
        })
        .map(|name| format!("\"{name}\""))
        .ok_or_else(|| KeymakerError::Refusal("invalid managed SSH path".into()))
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
    options: SshOptions<'_>,
    cmd: &[String],
) -> Result<i32, KeymakerError> {
    run_with_ephemeral_agent(root, cfg, target, options.runtime_token, cmd)
}
