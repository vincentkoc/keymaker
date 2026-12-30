use clap::Parser;
use keymaker::backends::{backend_for, BackendContext, DocBackupRequest, DoctorFinding};
use keymaker::cache;
use keymaker::cli::{CacheCommand, Cli, Commands};
use keymaker::config::KeymakerConfig;
use keymaker::crypto_policy::{audit_ssh_config_text, CryptoFinding};
use keymaker::env_scrub::{
    clean_process_env_allowlist, clean_process_env_excluding, is_blocked_key, redact_secrets,
};
use keymaker::error::KeymakerError;
use keymaker::policy::{check_ref, is_valid_env_name};
use keymaker::ssh::{query_ssh_target, run_hardened_ssh, run_with_ephemeral_agent, SshOptions};
use keymaker::store::{
    load_profile_token, macos_keychain_token_presence, provision_file_token, token_file_path,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Serialize)]
struct StatusOutput {
    config_root: String,
    profiles: BTreeMap<String, ProfileStatus>,
    ssh_targets: Vec<String>,
    crypto_findings: Vec<CryptoFinding>,
}

#[derive(Serialize)]
struct ProfileStatus {
    backend: String,
    offline_capable: bool,
    token_store: String,
    vault_count: usize,
    keys: Vec<String>,
    token_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_presence_error: Option<i32>,
}

fn scan_local_ssh_config() -> Vec<CryptoFinding> {
    let ssh_cfg = std::env::var("KEYMAKER_SSH_CONFIG")
        .ok()
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".ssh/config"))
        });
    let Some(path) = ssh_cfg else {
        return vec![];
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => audit_ssh_config_text(&path.display().to_string(), &text),
        Err(_) => vec![],
    }
}

fn execute(cli: Cli) -> Result<i32, KeymakerError> {
    let (root, cfg) = KeymakerConfig::load_default()?;
    match cli.command {
        Commands::Run {
            profile,
            keys,
            envs,
            secret_file_keys,
            secret_file_envs,
            clear_env,
            allow_env,
            audit_log,
            redact_output,
            runtime_token,
            cmd,
        } => {
            let p = cfg.get_profile(&profile)?;
            let backend = backend_for(&p.backend)?;
            let policy = p.policy(backend.scheme());
            let bootstrap_names = cfg.bootstrap_env_names();

            for var in &allow_env {
                if !is_valid_env_name(var) {
                    return Err(KeymakerError::Refusal(format!(
                        "invalid --allow-env name '{var}'"
                    )));
                }
                if is_blocked_key(var)
                    || bootstrap_names.iter().any(|b| b.eq_ignore_ascii_case(var))
                {
                    return Err(KeymakerError::Refusal(format!(
                        "refusing to allow blocked or bootstrap env var '{var}'"
                    )));
                }
            }

            let mut requested = Vec::new();
            for key_name in &keys {
                if !is_valid_env_name(key_name) {
                    return Err(KeymakerError::Refusal(format!(
                        "invalid key name '{key_name}'"
                    )));
                }
                let raw_ref = p.keys.get(key_name).ok_or_else(|| {
                    KeymakerError::Refusal(format!(
                        "key '{key_name}' is not registered in profile '{profile}'"
                    ))
                })?;
                let parsed = backend.parse_ref(raw_ref)?;
                check_ref(&policy, &parsed)?;
                requested.push((key_name.clone(), parsed, true, false));
            }
            for spec in &envs {
                let (env_k, raw_ref) = spec.split_once('=').ok_or_else(|| {
                    KeymakerError::Refusal("--env must be formatted as NAME=uri".into())
                })?;
                if !is_valid_env_name(env_k) {
                    return Err(KeymakerError::Refusal(format!(
                        "invalid env var name '{env_k}'"
                    )));
                }
                let parsed = backend.parse_ref(raw_ref)?;
                check_ref(&policy, &parsed)?;
                requested.push((env_k.to_string(), parsed, false, false));
            }
            for key_name in &secret_file_keys {
                if !is_valid_env_name(key_name) {
                    return Err(KeymakerError::Refusal(format!(
                        "invalid secret file key name '{key_name}'"
                    )));
                }
                let raw_ref = p.keys.get(key_name).ok_or_else(|| {
                    KeymakerError::Refusal(format!(
                        "key '{key_name}' is not registered in profile '{profile}'"
                    ))
                })?;
                let parsed = backend.parse_ref(raw_ref)?;
                check_ref(&policy, &parsed)?;
                requested.push((key_name.clone(), parsed, true, true));
            }
            for spec in &secret_file_envs {
                let (env_k, raw_ref) = spec.split_once('=').ok_or_else(|| {
                    KeymakerError::Refusal("--secret-file-env must be formatted as NAME=uri".into())
                })?;
                if !is_valid_env_name(env_k) {
                    return Err(KeymakerError::Refusal(format!(
                        "invalid env var name '{env_k}'"
                    )));
                }
                let parsed = backend.parse_ref(raw_ref)?;
                check_ref(&policy, &parsed)?;
                requested.push((env_k.to_string(), parsed, false, true));
            }

            let token = load_profile_token(&root, &profile, p, runtime_token)?;
            let ctx = BackendContext::new(profile.clone(), token, p.binary.clone(), 45)
                .with_bootstrap_names(&cfg);
            let strict_env = clear_env || !allow_env.is_empty();
            let mut child_env = if strict_env {
                clean_process_env_allowlist(&bootstrap_names, &allow_env)
            } else {
                clean_process_env_excluding(&bootstrap_names)
            };
            let mut resolved_secrets: Vec<(String, Zeroizing<String>, bool)> = Vec::new();
            for (key, reference, named, as_file) in requested {
                let fetch = || backend.resolve(&ctx, &reference);
                let value = match p
                    .cache
                    .as_ref()
                    .filter(|cache| named && cache.keys.contains(&key))
                {
                    Some(_) if runtime_token => {
                        return Err(KeymakerError::Refusal(
                            "API caching requires the enrolled profile token, not a runtime token"
                                .into(),
                        ));
                    }
                    Some(config) => cache::resolve(
                        &root, config, &profile, &key, &reference, &ctx.token, fetch,
                    )?,
                    None => fetch()?,
                };
                resolved_secrets.push((key, value, as_file));
            }

            let has_secret_files = resolved_secrets.iter().any(|(_, _, as_file)| *as_file);
            let secret_dir = if has_secret_files {
                Some(create_private_tempdir()?)
            } else {
                None
            };
            let mut env_key_names = Vec::new();
            let mut file_key_names = Vec::new();
            for (idx, (k, v, as_file)) in resolved_secrets.iter().enumerate() {
                if *as_file {
                    let dir = secret_dir.as_ref().expect("secret temp dir created");
                    let path = dir.path().join(format!("{idx}-{k}"));
                    write_private_secret_file(&path, v.as_bytes())?;
                    child_env.insert(k.clone(), path.to_string_lossy().into_owned());
                    file_key_names.push(k.clone());
                } else {
                    child_env.insert(k.clone(), v.as_str().to_string());
                    env_key_names.push(k.clone());
                }
            }

            let exit_code = if redact_output {
                let secret_values: Vec<String> = resolved_secrets
                    .iter()
                    .map(|(_, v, _)| v.as_str().to_string())
                    .collect();
                run_with_redacted_output(&cmd, &child_env, &secret_values)?
            } else {
                let status = Command::new(&cmd[0])
                    .args(&cmd[1..])
                    .env_clear()
                    .envs(child_env)
                    .status()
                    .map_err(|e| {
                        KeymakerError::Backend(format!("failed to exec '{}': {e}", cmd[0]))
                    })?;
                status.code().unwrap_or(1)
            };

            drop(secret_dir);

            if let Some(log_path) = audit_log.as_deref() {
                append_run_audit_log(
                    log_path,
                    &profile,
                    &env_key_names,
                    &file_key_names,
                    strict_env,
                    &cmd,
                    exit_code,
                )?;
            }
            Ok(exit_code)
        }
        Commands::SshAgent {
            target,
            runtime_token,
            cmd,
        } => run_with_ephemeral_agent(&root, &cfg, &target, runtime_token, &cmd),
        Commands::Ssh {
            target,
            auth,
            tty,
            local_forward,
            mosh,
            mosh_ports,
            runtime_token,
            cmd,
        } => run_hardened_ssh(
            &root,
            &cfg,
            &target,
            SshOptions {
                auth: auth.as_deref(),
                runtime_token,
                tty,
                local_forward: local_forward.as_deref(),
                mosh,
                mosh_ports: mosh_ports.as_deref(),
            },
            &cmd,
        ),
        Commands::SshTarget { target } => {
            let out = query_ssh_target(&cfg, &target);
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            Ok(0)
        }
        Commands::Lookup {
            profile,
            vault,
            query,
            item,
            runtime_token,
        } => {
            let p = cfg.get_profile(&profile)?;
            let backend = backend_for(&p.backend)?;
            let chosen_vault = match vault {
                Some(v) => v,
                None if p.vaults.len() == 1 => p.vaults[0].clone(),
                None => {
                    return Err(KeymakerError::Refusal(
                        "profile pins multiple vaults; pass --vault explicitly".into(),
                    ))
                }
            };
            if !p.vaults.contains(&chosen_vault) {
                return Err(KeymakerError::Refusal(
                    "requested --vault is not in this profile's pinned vaults".into(),
                ));
            }
            let token = load_profile_token(&root, &profile, p, runtime_token)?;
            let ctx = BackendContext::new(profile.clone(), token, p.binary.clone(), 45)
                .with_bootstrap_names(&cfg);
            let res = backend.lookup(&ctx, &chosen_vault, query.as_deref(), item.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
            Ok(0)
        }
        Commands::Provision {
            profile,
            store,
            stdin,
        } => {
            if !stdin {
                return Err(KeymakerError::Refusal(
                    "non-interactive provisioning requires --stdin from a private pipe".into(),
                ));
            }
            if store != "file" {
                return Err(KeymakerError::Refusal(format!(
                    "provision currently supports --store file (got '{store}')"
                )));
            }
            let p = cfg.get_profile(&profile)?;
            if p.token_store != store {
                return Err(KeymakerError::Refusal(format!(
                    "profile '{profile}' selects token_store '{}'; select 'file' in profiles.toml before provisioning to a file",
                    p.token_store
                )));
            }
            let backend = backend_for(&p.backend)?;
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            let candidate = Zeroizing::new(buf);
            provision_file_token(&root, &profile, candidate, |tok| {
                let ctx = BackendContext::new(
                    profile.clone(),
                    Zeroizing::new(tok.to_string()),
                    p.binary.clone(),
                    45,
                )
                .with_bootstrap_names(&cfg);
                backend.verify_vaults(&ctx, &p.vaults)
            })?;
            println!(
                "{}",
                serde_json::json!({"profile": profile, "store": store, "status": "provisioned"})
            );
            Ok(0)
        }
        Commands::DocBackup {
            profile,
            vault,
            title,
            source,
            verify_only,
            runtime_token,
        } => {
            let p = cfg.get_profile(&profile)?;
            if !p.vaults.contains(&vault) {
                return Err(KeymakerError::Refusal(
                    "document vault must be one of this profile's pinned vaults".into(),
                ));
            }
            let backend = backend_for(&p.backend)?;
            let token = load_profile_token(&root, &profile, p, runtime_token)?;
            let ctx = BackendContext::new(profile.clone(), token, p.binary.clone(), 45)
                .with_bootstrap_names(&cfg);
            let _lock = if verify_only || backend.name() != "1password" {
                None
            } else {
                let name = hex::encode(Sha256::digest(format!("{vault}\0{title}").as_bytes()));
                Some(keymaker::fs_guard::try_backup_lock(&root, &name)?)
            };
            let out = backend.doc_backup(
                &ctx,
                &DocBackupRequest {
                    vault,
                    title,
                    source_path: source,
                    verify_only,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            Ok(0)
        }
        Commands::Cache { command } => {
            let (profile, key, clear) = match command {
                CacheCommand::Status { profile, key } => (profile, key, false),
                CacheCommand::Clear { profile, key } => (profile, key, true),
            };
            let config = cfg
                .get_profile(&profile)?
                .cache
                .as_ref()
                .filter(|config| config.keys.contains(&key))
                .ok_or_else(|| {
                    KeymakerError::Refusal("API cache is not enabled for this key".into())
                })?;
            if clear {
                cache::clear(&root, config, &profile, &key)?;
            } else {
                let status = cache::status(&root, config, &profile, &key)?;
                println!(
                    "{}",
                    serde_json::to_string(&status).expect("cache status serialization")
                );
            }
            Ok(0)
        }
        Commands::Status => {
            let mut profiles = BTreeMap::new();
            for (name, p) in &cfg.profiles {
                let offline = backend_for(&p.backend)
                    .map(|b| b.supports_offline())
                    .unwrap_or(false);
                let presence = match p.token_store.as_str() {
                    "file" => Ok(token_file_path(&root, name).is_file()),
                    "keychain" => macos_keychain_token_presence(
                        p.keychain_service.as_deref().unwrap_or("keymaker"),
                        name,
                    ),
                    "none" => Ok(true),
                    _ => Ok(false),
                };
                profiles.insert(
                    name.clone(),
                    ProfileStatus {
                        backend: p.backend.clone(),
                        offline_capable: offline,
                        token_store: p.token_store.clone(),
                        vault_count: p.vaults.len(),
                        keys: p.keys.keys().cloned().collect(),
                        token_present: presence.unwrap_or(false),
                        token_presence_error: presence.err(),
                    },
                );
            }
            let out = StatusOutput {
                config_root: root.display().to_string(),
                profiles,
                ssh_targets: cfg.ssh_targets.keys().cloned().collect(),
                crypto_findings: scan_local_ssh_config(),
            };
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            Ok(0)
        }
        Commands::Doctor => {
            let findings = run_doctor(&root, &cfg);
            let has_errors = findings.iter().any(|f| f.severity == "error");
            println!("{}", serde_json::to_string_pretty(&findings).unwrap());
            Ok(if has_errors { 1 } else { 0 })
        }
    }
}

#[derive(Serialize)]
struct RunAuditRecord {
    timestamp_unix: u64,
    profile: String,
    keys: Vec<String>,
    secret_file_keys: Vec<String>,
    clear_env: bool,
    command: String,
    command_sha256: String,
    exit_code: i32,
}

fn create_private_tempdir() -> Result<TempDir, KeymakerError> {
    let dir = TempDir::new()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

fn write_private_secret_file(path: &Path, bytes: &[u8]) -> Result<(), KeymakerError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn run_with_redacted_output(
    cmd: &[String],
    child_env: &BTreeMap<String, String>,
    secrets: &[String],
) -> Result<i32, KeymakerError> {
    let mut child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .env_clear()
        .envs(child_env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| KeymakerError::Backend(format!("failed to exec '{}': {e}", cmd[0])))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_secrets = secrets.to_vec();
    let err_secrets = secrets.to_vec();

    let out_thread = std::thread::spawn(move || {
        if let Some(stream) = stdout {
            let mut reader = BufReader::new(stream);
            let mut line = Vec::new();
            let refs: Vec<&str> = out_secrets.iter().map(String::as_str).collect();
            let mut handle = std::io::stdout().lock();
            while reader.read_until(b'\n', &mut line).unwrap_or(0) > 0 {
                let text = String::from_utf8_lossy(&line);
                let scrubbed = redact_secrets(&text, &refs);
                let _ = handle.write_all(scrubbed.as_bytes());
                line.clear();
            }
            let _ = handle.flush();
        }
    });
    let err_thread = std::thread::spawn(move || {
        if let Some(stream) = stderr {
            let mut reader = BufReader::new(stream);
            let mut line = Vec::new();
            let refs: Vec<&str> = err_secrets.iter().map(String::as_str).collect();
            let mut handle = std::io::stderr().lock();
            while reader.read_until(b'\n', &mut line).unwrap_or(0) > 0 {
                let text = String::from_utf8_lossy(&line);
                let scrubbed = redact_secrets(&text, &refs);
                let _ = handle.write_all(scrubbed.as_bytes());
                line.clear();
            }
            let _ = handle.flush();
        }
    });

    let status = child
        .wait()
        .map_err(|e| KeymakerError::Backend(format!("failed to wait for '{}': {e}", cmd[0])))?;
    let _ = out_thread.join();
    let _ = err_thread.join();
    Ok(status.code().unwrap_or(1))
}

fn append_run_audit_log(
    path: &Path,
    profile: &str,
    keys: &[String],
    secret_file_keys: &[String],
    clear_env: bool,
    cmd: &[String],
    exit_code: i32,
) -> Result<(), KeymakerError> {
    let timestamp_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut hasher = Sha256::new();
    for arg in cmd {
        hasher.update((arg.len() as u64).to_be_bytes());
        hasher.update(arg.as_bytes());
    }
    let command_sha256 = hex::encode(hasher.finalize());
    let record = RunAuditRecord {
        timestamp_unix,
        profile: profile.to_string(),
        keys: keys.to_vec(),
        secret_file_keys: secret_file_keys.to_vec(),
        clear_env,
        command: cmd.first().cloned().unwrap_or_default(),
        command_sha256,
        exit_code,
    };
    let mut line = serde_json::to_string(&record)
        .map_err(|e| KeymakerError::Backend(format!("failed to serialize audit log: {e}")))?;
    line.push('\n');
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(line.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn run_doctor(root: &Path, cfg: &KeymakerConfig) -> Vec<DoctorFinding> {
    let mut findings = vec![DoctorFinding {
        severity: "ok".into(),
        component: "config".into(),
        detail: format!("protected config loaded from {}", root.display()),
    }];
    for (name, p) in &cfg.profiles {
        if let Ok(backend) = backend_for(&p.backend) {
            let ctx = BackendContext::new(
                name.clone(),
                Zeroizing::new(String::new()),
                p.binary.clone(),
                10,
            )
            .with_bootstrap_names(cfg);
            for mut f in backend.doctor(&ctx) {
                f.component = format!("{}({name})", f.component);
                findings.push(f);
            }
        } else {
            findings.push(DoctorFinding {
                severity: "error".into(),
                component: format!("profile:{name}"),
                detail: format!("unknown backend '{}'", p.backend),
            });
        }
        let token_store_error = match p.token_store.as_str() {
            "file" | "none" => None,
            "keychain" if cfg!(target_os = "macos") => None,
            "keychain" => Some("keychain token store requires macOS".into()),
            other => Some(format!("unsupported token store '{other}'")),
        };
        if let Some(detail) = token_store_error {
            findings.push(DoctorFinding {
                severity: "error".into(),
                component: format!("profile:{name}"),
                detail,
            });
        }
    }
    for cf in scan_local_ssh_config() {
        findings.push(DoctorFinding {
            severity: match cf.severity {
                keymaker::crypto_policy::Severity::Error => "error".into(),
                keymaker::crypto_policy::Severity::Warn => "warn".into(),
            },
            component: format!("crypto:{}", cf.subject),
            detail: cf.detail,
        });
    }
    findings
}

fn main() {
    let cli = Cli::parse();
    match execute(cli) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("keymaker: {err}");
            std::process::exit(err.exit_code());
        }
    }
}
