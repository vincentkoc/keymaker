use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "keymaker",
    version,
    about = "Scoped, vault-pinned credential and ephemeral SSH broker"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run a command with scoped secrets injected into a scrubbed environment
    Run {
        profile: String,
        #[arg(long = "key")]
        keys: Vec<String>,
        #[arg(long = "env")]
        envs: Vec<String>,
        /// Materialize a registered key to a 0600 temp file and pass its path in NAME
        #[arg(long = "secret-file-key")]
        secret_file_keys: Vec<String>,
        /// Materialize a pinned URI to a 0600 temp file and pass its path in NAME
        #[arg(long = "secret-file-env")]
        secret_file_envs: Vec<String>,
        /// Start child with an empty environment (keeping only --allow-env and requested secrets)
        #[arg(long)]
        clear_env: bool,
        /// Inherit only these env var names (implies --clear-env)
        #[arg(long = "allow-env")]
        allow_env: Vec<String>,
        /// Append a secret-free JSONL audit record for this invocation
        #[arg(long = "audit-log")]
        audit_log: Option<PathBuf>,
        /// Pipe child stdout/stderr and redact injected secret values before forwarding
        #[arg(long)]
        redact_output: bool,
        #[arg(long)]
        runtime_token: bool,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Run ANY transport (ssh, mosh, rsync, scp, git) under a scoped ephemeral TTL ssh-agent
    SshAgent {
        target: String,
        #[arg(long)]
        runtime_token: bool,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Connect to a registered target via hardened OpenSSH and a scoped ephemeral ssh-agent
    Ssh {
        target: String,
        /// Select a named vault or SSH-agent route.
        #[arg(long)]
        auth: Option<String>,
        /// Request a remote terminal.
        #[arg(long)]
        tty: bool,
        /// Forward a loopback port to a port on the SSH target.
        #[arg(long, value_name = "LOCAL:REMOTE")]
        local_forward: Option<String>,
        /// Use a qualified Mosh frontend and client with the managed SSH route.
        #[arg(long, conflicts_with_all = ["tty", "local_forward"])]
        mosh: bool,
        /// Select a UDP port or range for Mosh.
        #[arg(long, requires = "mosh", value_name = "PORT[:PORT]")]
        mosh_ports: Option<String>,
        #[arg(long)]
        runtime_token: bool,
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    /// Check whether a literal SSH target is registered (reads no secrets)
    SshTarget { target: String },
    /// Show bounded item/field metadata from a pinned vault (never returns secret values)
    Lookup {
        profile: String,
        #[arg(long)]
        vault: Option<String>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        item: Option<String>,
        #[arg(long)]
        runtime_token: bool,
    },
    /// Provision a profile token atomically from stdin after verifying pinned vault access
    Provision {
        profile: String,
        #[arg(long, default_value = "file")]
        store: String,
        #[arg(long)]
        stdin: bool,
    },
    /// Idempotently back up a private file to a pinned vault (never retries on uncertain timeout)
    DocBackup {
        profile: String,
        #[arg(long)]
        vault: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        verify_only: bool,
        #[arg(long)]
        runtime_token: bool,
    },
    /// Show profiles, pinned vaults, registered key names, SSH targets, and crypto warnings
    Status,
    /// Inspect or clear a named API credential cache entry
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
    /// Audit config permissions, backend CLIs, and weak SSH ciphers/keys
    Doctor,
}

#[derive(Debug, Subcommand)]
pub enum CacheCommand {
    /// Show cache timestamps without revealing credentials
    Status {
        profile: String,
        #[arg(long)]
        key: String,
    },
    /// Delete a cached credential and its refresh cooldown
    Clear {
        profile: String,
        #[arg(long)]
        key: String,
    },
}
