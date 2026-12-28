use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

const VAULT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
const VAULT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbb";

#[cfg(unix)]
fn write_exec(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
fn setup_protected_config(tmp: &TempDir, toml_body: &str, token: Option<&str>) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let root = tmp.path().join("km");
    fs::create_dir_all(root.join("tokens")).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(root.join("tokens"), fs::Permissions::from_mode(0o700)).unwrap();
    let cfg = root.join("profiles.toml");
    fs::write(&cfg, toml_body).unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();
    if let Some(tok) = token {
        let tf = root.join("tokens/personal.token");
        fs::write(&tf, format!("{tok}\n")).unwrap();
        fs::set_permissions(&tf, fs::Permissions::from_mode(0o600)).unwrap();
    }
    root
}

#[cfg(unix)]
fn install_fake_op(tmp: &TempDir) -> PathBuf {
    let bin = tmp.path().join("fake-op");
    write_exec(&bin, r#"#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if args == ['--version']: print('2.30.0'); sys.exit(0)
tok = os.environ.get('OP_SERVICE_ACCOUNT_TOKEN', '')
if tok == 'bad-token': sys.exit(1)
if args[:2] == ['vault', 'get']:
    print(json.dumps({'id': args[2], 'name': 'Pinned'}))
    sys.exit(0)
if args[:2] == ['read', '--no-newline']:
    ref = args[2]
    if ref.endswith('/public_key_ed'):
        print('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockEd25519Key user@host', end='')
    elif ref.endswith('/public_key_dsa'):
        print('ssh-dss AAAAB3NzaC1kc3MAAACBMockDsaKey user@host', end='')
    elif ref.endswith('/private_key'):
        print('-----BEGIN OPENSSH PRIVATE KEY-----\nMOCK\n-----END OPENSSH PRIVATE KEY-----', end='')
    else:
        print('resolved-' + ref.split('/')[-1], end='')
    sys.exit(0)
if args[:2] == ['item', 'list']:
    print(json.dumps([{'id': 'it1', 'title': 'Deploy Secret', 'category': 'API_CREDENTIAL', 'fields': [{'label': 'api_key', 'value': 'SUPER_SECRET_NEVER_PRINT'}]}]))
    sys.exit(0)
sys.exit(2)
"#);
    bin
}

#[cfg(unix)]
#[test]
fn run_scrubs_bootstrap_injects_scoped_secret_and_refuses_cross_vault() {
    let tmp = TempDir::new().unwrap();
    let fake_op = install_fake_op(&tmp);
    let toml = format!(r#"
version = 1
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"
[profiles.personal.keys]
API_KEY = "op://{VAULT_A}/myitem/token"
"#, fake_op.display());
    let root = setup_protected_config(&tmp, &toml, Some("svc-tok-123"));

    let out = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["run", "personal", "--key", "API_KEY", "--", "/usr/bin/env"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .env("OP_SERVICE_ACCOUNT_TOKEN", "ambient-should-be-stripped")
        .env("LEAKED_URI", format!("op://{VAULT_A}/x/y"))
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("API_KEY=resolved-token"));
    assert!(!stdout.contains("OP_SERVICE_ACCOUNT_TOKEN"));
    assert!(!stdout.contains("LEAKED_URI"));

    // Cross-vault reference must be refused with exit code 2
    let cross = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["run", "personal", "--env", &format!("BAD=op://{VAULT_B}/item/pw"), "--", "/usr/bin/true"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert_eq!(cross.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn lookup_discards_secret_values_and_missing_token_never_uses_ambient() {
    let tmp = TempDir::new().unwrap();
    let fake_op = install_fake_op(&tmp);
    let toml = format!(r#"
version = 1
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"
"#, fake_op.display());
    let root = setup_protected_config(&tmp, &toml, Some("svc-tok-123"));

    let out = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["lookup", "personal", "--query", "deploy"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Deploy Secret"));
    assert!(stdout.contains("api_key"));
    assert!(!stdout.contains("SUPER_SECRET_NEVER_PRINT"));

    // Remove profile token file; ambient OP_SERVICE_ACCOUNT_TOKEN must NOT be used
    fs::remove_file(root.join("tokens/personal.token")).unwrap();
    let no_tok = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["lookup", "personal"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .env("OP_SERVICE_ACCOUNT_TOKEN", "ambient-token")
        .output()
        .unwrap();
    assert_eq!(no_tok.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn ssh_agent_blocks_weak_dsa_key_and_doctor_flags_weak_ssh_ciphers() {
    let tmp = TempDir::new().unwrap();
    let fake_op = install_fake_op(&tmp);
    let toml = format!(r#"
version = 1
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"
[ssh_targets.weakbox]
profile = "personal"
key_ref = "op://{VAULT_A}/k/private_key"
public_key_ref = "op://{VAULT_A}/k/public_key_dsa"
host = "weak.example.test"
"#, fake_op.display());
    let root = setup_protected_config(&tmp, &toml, Some("svc-tok-123"));

    let out = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["ssh-agent", "weakbox", "--", "/usr/bin/true"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("DSA"));

    let weak_ssh_cfg = tmp.path().join("ssh_config");
    fs::write(&weak_ssh_cfg, "Host old\n  Ciphers 3des-cbc,aes128-cbc\n  MACs hmac-sha1\n").unwrap();
    let doc = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["doctor"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .env("KEYMAKER_SSH_CONFIG", &weak_ssh_cfg)
        .output()
        .unwrap();
    assert_eq!(doc.status.code(), Some(1));
    let doc_out = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_out.contains("3des-cbc"));
    assert!(doc_out.contains("hmac-sha1"));
}

#[cfg(unix)]
#[test]
fn provision_preserves_prior_token_on_failed_verify_and_machine_binding_enforced() {
    let tmp = TempDir::new().unwrap();
    let fake_op = install_fake_op(&tmp);
    let toml = format!(r#"
version = 1
machine_id = "pinned-host"
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"
"#, fake_op.display());
    let root = setup_protected_config(&tmp, &toml, Some("good-old-token"));

    // Wrong host refused before secret access
    let wrong_host = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["status"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .env("KEYMAKER_TEST_HOSTNAME", "other-host")
        .output()
        .unwrap();
    assert_eq!(wrong_host.status.code(), Some(2));

    // Failed provision with bad-token preserves good-old-token
    let mut child = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["provision", "personal", "--store", "file", "--stdin"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .env("KEYMAKER_TEST_HOSTNAME", "pinned-host")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(b"bad-token\n").unwrap();
    let res = child.wait_with_output().unwrap();
    assert!(!res.status.success());
    assert_eq!(fs::read_to_string(root.join("tokens/personal.token")).unwrap().trim(), "good-old-token");
}
