#![cfg(unix)]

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
    write_exec(
        &bin,
        r#"#!/usr/bin/env python3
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
"#,
    );
    bin
}

#[cfg(unix)]
#[test]
fn run_scrubs_bootstrap_injects_scoped_secret_and_refuses_cross_vault() {
    let tmp = TempDir::new().unwrap();
    let fake_op = install_fake_op(&tmp);
    let toml = format!(
        r#"
version = 1
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"
[profiles.personal.keys]
API_KEY = "op://{VAULT_A}/myitem/token"
"#,
        fake_op.display()
    );
    let root = setup_protected_config(&tmp, &toml, Some("svc-tok-123"));

    let out = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["run", "personal", "--key", "API_KEY", "--", "/usr/bin/env"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .env("OP_SERVICE_ACCOUNT_TOKEN", "ambient-should-be-stripped")
        .env("LEAKED_URI", format!("op://{VAULT_A}/x/y"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("API_KEY=resolved-token"));
    assert!(!stdout.contains("OP_SERVICE_ACCOUNT_TOKEN"));
    assert!(!stdout.contains("LEAKED_URI"));

    // Cross-vault reference must be refused with exit code 2
    let cross = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args([
            "run",
            "personal",
            "--env",
            &format!("BAD=op://{VAULT_B}/item/pw"),
            "--",
            "/usr/bin/true",
        ])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert_eq!(cross.status.code(), Some(2));
}

#[test]
fn configured_bootstrap_variables_are_private_to_the_broker() {
    let tmp = TempDir::new().unwrap();
    let fake_op = tmp.path().join("fake-op-bootstrap");
    write_exec(
        &fake_op,
        r#"#!/usr/bin/env python3
import os, sys
assert os.environ.get('OP_SERVICE_ACCOUNT_TOKEN') == 'fixture-runtime-token'
assert 'CUSTOM_BOOTSTRAP' not in os.environ
assert 'OTHER_BOOTSTRAP' not in os.environ
assert 'FIXTURE_ORDINARY' not in os.environ
print('fixture-resolved-value', end='')
"#,
    );
    let toml = format!(
        r#"
[profiles.personal]
backend = "op"
vaults = ["{VAULT_A}"]
runtime_env = "CUSTOM_BOOTSTRAP"
binary = "{}"
[profiles.personal.keys]
FIXTURE_VALUE = "op://{VAULT_A}/fixture/password"
[profiles.other]
backend = "op"
vaults = ["{VAULT_A}"]
runtime_env = "other_bootstrap"
"#,
        fake_op.display()
    );
    let root = setup_protected_config(&tmp, &toml, None);
    let output = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args([
            "run",
            "personal",
            "--runtime-token",
            "--key",
            "FIXTURE_VALUE",
            "--",
            "sh",
            "-ec",
            r#"
test "$FIXTURE_VALUE" = fixture-resolved-value
test "$FIXTURE_ORDINARY" = ordinary
test -z "${CUSTOM_BOOTSTRAP+x}${OTHER_BOOTSTRAP+x}${OP_SERVICE_ACCOUNT_TOKEN+x}"
"#,
        ])
        .env("KEYMAKER_CONFIG_DIR", root)
        .env("CUSTOM_BOOTSTRAP", "fixture-runtime-token")
        .env("OTHER_BOOTSTRAP", "fixture-other-token")
        .env("FIXTURE_ORDINARY", "ordinary")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn lookup_discards_secret_values_and_missing_token_never_uses_ambient() {
    let tmp = TempDir::new().unwrap();
    let fake_op = install_fake_op(&tmp);
    let toml = format!(
        r#"
version = 1
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"
"#,
        fake_op.display()
    );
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
    let toml = format!(
        r#"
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
"#,
        fake_op.display()
    );
    let root = setup_protected_config(&tmp, &toml, Some("svc-tok-123"));

    let out = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["ssh-agent", "weakbox", "--", "/usr/bin/true"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("DSA"));

    let weak_ssh_cfg = tmp.path().join("ssh_config");
    fs::write(
        &weak_ssh_cfg,
        "Host old\n  Ciphers 3des-cbc,aes128-cbc\n  MACs hmac-sha1\n",
    )
    .unwrap();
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

#[test]
fn doctor_reports_unsupported_profile_settings_and_provision_matches_store() {
    let tmp = TempDir::new().unwrap();
    let fake_op = install_fake_op(&tmp);
    let toml = format!(
        r#"
[profiles.invalid]
backend = "unknown"
vaults = ["{VAULT_A}"]
token_store = "unsupported"

[profiles.runtime]
backend = "op"
vaults = ["{VAULT_A}"]
token_store = "none"
binary = "{}"
"#,
        fake_op.display()
    );
    let root = setup_protected_config(&tmp, &toml, None);
    let doctor = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .arg("doctor")
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert_eq!(doctor.status.code(), Some(1));
    let findings = String::from_utf8(doctor.stdout).unwrap();
    assert!(findings.contains("unknown backend"));
    assert!(findings.contains("unsupported token store"));
    let provision = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["provision", "runtime", "--stdin"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert_eq!(provision.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&provision.stderr).contains("selects token_store"));
    assert!(!root.join("tokens/runtime.token").exists());
}

#[cfg(unix)]
#[test]
fn provision_preserves_prior_token_on_failed_verify_and_machine_binding_enforced() {
    let tmp = TempDir::new().unwrap();
    let fake_op = install_fake_op(&tmp);
    let toml = format!(
        r#"
version = 1
machine_id = "pinned-host"
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"
"#,
        fake_op.display()
    );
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
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"bad-token\n")
        .unwrap();
    let res = child.wait_with_output().unwrap();
    assert!(!res.status.success());
    assert_eq!(
        fs::read_to_string(root.join("tokens/personal.token"))
            .unwrap()
            .trim(),
        "good-old-token"
    );
}

#[cfg(unix)]
#[test]
fn ssh_agent_composes_with_custom_transport_and_isolates_ambient_sock() {
    let tmp = TempDir::new().unwrap();
    let fake_op = install_fake_op(&tmp);
    let fake_agent = tmp.path().join("fake-ssh-agent");
    write_exec(
        &fake_agent,
        r#"#!/usr/bin/env python3
import socket, sys
path = sys.argv[sys.argv.index('-a') + 1]
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
    sock.bind(path)
    sock.listen()
    sock.accept()
"#,
    );
    let fake_add = tmp.path().join("fake-ssh-add");
    write_exec(
        &fake_add,
        r#"#!/usr/bin/env python3
import sys
if sys.argv[1:] == ['-L']:
    print('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockEd25519Key fixture')
else:
    data = sys.stdin.read()
    assert 'BEGIN OPENSSH PRIVATE KEY' in data
"#,
    );
    let fake_mosh = tmp.path().join("fake-mosh");
    write_exec(
        &fake_mosh,
        r#"#!/usr/bin/env python3
import os, sys
sock = os.environ.get('SSH_AUTH_SOCK', '')
assert sock != '/ambient/desktop.sock', 'ambient SSH_AUTH_SOCK leaked!'
assert 'keymaker-agent-' in sock, f'unexpected sock: {sock}'
print('MOSH_OK', sys.argv[1:])
"#,
    );

    let toml = format!(
        r#"
version = 1
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"
[ssh_targets.builder]
profile = "personal"
key_ref = "op://{VAULT_A}/k/private_key"
public_key_ref = "op://{VAULT_A}/k/public_key_ed"
host = "builder.tailnet.test"
fixed_command = "id"
"#,
        fake_op.display()
    );
    let root = setup_protected_config(&tmp, &toml, Some("svc-tok-123"));

    // Composable ssh-agent works for mosh (or any transport) with zero mosh code in keymaker
    let out = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args([
            "ssh-agent",
            "builder",
            "--",
            fake_mosh.to_str().unwrap(),
            "builder.tailnet.test",
        ])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .env("KEYMAKER_SSH_AGENT_BIN", &fake_agent)
        .env("KEYMAKER_SSH_ADD_BIN", &fake_add)
        .env("SSH_AUTH_SOCK", "/ambient/desktop.sock")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("MOSH_OK ['builder.tailnet.test']"));

    // Hardened ssh refuses command override when fixed_command is configured
    let override_try = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["ssh", "builder", "--", "whoami"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert_eq!(override_try.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn offline_sops_age_bitwarden_and_vault_backends_enforce_pinning_and_strip_values() {
    let tmp = TempDir::new().unwrap();
    let fake_sops = tmp.path().join("fake-sops");
    write_exec(
        &fake_sops,
        r#"#!/usr/bin/env python3
import json, os, sys
if sys.argv[1:] == ['--version']: print('3.9.0'); sys.exit(0)
assert os.environ.get('SOPS_AGE_KEY') == 'AGE-SECRET-KEY-TEST'
print(json.dumps({'github': {'token': 'offline-gh-tok'}}))
"#,
    );
    let fake_bws = tmp.path().join("fake-bws");
    write_exec(
        &fake_bws,
        r#"#!/usr/bin/env python3
import json, os, sys
if sys.argv[1:] == ['--version']: print('1.0.0'); sys.exit(0)
assert os.environ.get('BWS_ACCESS_TOKEN') == 'bws-tok'
assert sys.argv[1:] == ['secret', 'list', 'proj-1', '--output', 'json']
print(json.dumps([{'id': 'sec1', 'projectId': 'proj-1', 'key': 'DB_PASS', 'value': 'bws-super-secret'}]))
"#,
    );
    let fake_vault = tmp.path().join("fake-vault");
    write_exec(
        &fake_vault,
        r#"#!/usr/bin/env python3
import json, os, sys
if sys.argv[1:] == ['version']: print('Vault v1.18'); sys.exit(0)
assert os.environ.get('VAULT_TOKEN') == 'hvs-tok'
if sys.argv[1:3] == ['kv', 'get']:
    print(json.dumps({'data': {'data': {'api_key': 'vault-super-secret'}}}))
else:
    print(json.dumps(['app/prod']))
"#,
    );

    let toml = format!(
        r#"
version = 1
[profiles.offline]
backend = "sops-age"
vaults = ["offline.sops.yaml"]
token_store = "file"
binary = "{}"
[profiles.offline.keys]
GH_TOKEN = "sops://offline.sops.yaml#github.token"

[profiles.bw]
backend = "bitwarden"
vaults = ["proj-1"]
token_store = "file"
binary = "{}"
[profiles.bw.keys]
DB_PASS = "bws://proj-1/DB_PASS"

[profiles.hv]
backend = "vault"
vaults = ["kv"]
token_store = "file"
binary = "{}"
[profiles.hv.keys]
API_KEY = "vault://kv/app/prod#api_key"
"#,
        fake_sops.display(),
        fake_bws.display(),
        fake_vault.display()
    );

    let root = setup_protected_config(&tmp, &toml, None);
    use std::os::unix::fs::PermissionsExt;
    for (name, tok) in [
        ("offline", "AGE-SECRET-KEY-TEST"),
        ("bw", "bws-tok"),
        ("hv", "hvs-tok"),
    ] {
        let p = root.join(format!("tokens/{name}.token"));
        fs::write(&p, format!("{tok}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Offline sops-age run + lookup value stripping
    let sops_run = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["run", "offline", "--key", "GH_TOKEN", "--", "/usr/bin/env"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert!(sops_run.status.success());
    assert!(String::from_utf8_lossy(&sops_run.stdout).contains("GH_TOKEN=offline-gh-tok"));

    let sops_lk = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["lookup", "offline"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert!(sops_lk.status.success());
    let sops_lk_out = String::from_utf8_lossy(&sops_lk.stdout);
    assert!(sops_lk_out.contains("github.token"));
    assert!(!sops_lk_out.contains("offline-gh-tok"));

    // Bitwarden lookup discards value + cross-project refused
    let bw_lk = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["lookup", "bw"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert!(
        bw_lk.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&bw_lk.stderr)
    );
    let bw_meta = String::from_utf8_lossy(&bw_lk.stdout);
    assert!(bw_meta.contains("DB_PASS"));
    assert!(!bw_meta.contains("bws-super-secret"));
    let bw_cross = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args([
            "run",
            "bw",
            "--env",
            "X=bws://proj-2/DB_PASS",
            "--",
            "/usr/bin/true",
        ])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert_eq!(bw_cross.status.code(), Some(2));

    // HashiCorp Vault run + lookup discards value
    let hv_run = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["run", "hv", "--key", "API_KEY", "--", "/usr/bin/env"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert!(hv_run.status.success());
    assert!(String::from_utf8_lossy(&hv_run.stdout).contains("API_KEY=vault-super-secret"));
    let hv_lk = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args(["lookup", "hv", "--item", "app/prod"])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert!(hv_lk.status.success());
    assert!(String::from_utf8_lossy(&hv_lk.stdout).contains("api_key"));
    assert!(!String::from_utf8_lossy(&hv_lk.stdout).contains("vault-super-secret"));
}

#[cfg(unix)]
#[test]
fn doc_backup_idempotent_verify_only_conflict_and_uncertain_failure() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let state_file = tmp.path().join("vault-docs.json");
    let existing: Vec<_> = (0..60)
        .map(|i| serde_json::json!({"id": format!("decoy-{i}"), "title": format!("another-document-{i}")}))
        .collect();
    fs::write(&state_file, serde_json::to_vec(&existing).unwrap()).unwrap();
    let fake_op = tmp.path().join("fake-op-doc");
    write_exec(
        &fake_op,
        &format!(
            r#"#!/usr/bin/env python3
import json, os, sys
state_path = {state_path:?}
docs = json.load(open(state_path))
args = sys.argv[1:]
if args[:2] == ['item', 'list']:
    print(json.dumps([{{'id': d['id'], 'title': d['title'], 'category': 'DOCUMENT'}} for d in docs]))
    sys.exit(0)
if args[:2] == ['document', 'get']:
    for d in docs:
        if d['id'] == args[2]:
            sys.stdout.write(d['content'])
            sys.exit(0)
    sys.exit(1)
if args[:2] == ['document', 'create']:
    title = args[args.index('--title') + 1]
    if title == 'fail-uncertain':
        sys.exit(1)
    content = sys.stdin.read()
    new_id = f'doc-{{len(docs)+1}}'
    docs.append({{'id': new_id, 'title': title, 'content': content}})
    json.dump(docs, open(state_path, 'w'))
    print(json.dumps({{'uuid': new_id}}))
    sys.exit(0)
sys.exit(2)
"#,
            state_path = state_file.to_str().unwrap()
        ),
    );

    let toml = format!(
        r#"
version = 1
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"
"#,
        fake_op.display()
    );
    let root = setup_protected_config(&tmp, &toml, Some("svc-tok"));
    let src_dir = tmp.path().join("priv");
    fs::create_dir_all(&src_dir).unwrap();
    fs::set_permissions(&src_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let src = src_dir.join("backup.bin");
    fs::write(&src, "backup-payload-v1").unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o600)).unwrap();

    // verify-only fails when absent
    let vo = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args([
            "doc-backup",
            "personal",
            "--vault",
            VAULT_A,
            "--title",
            "my-doc",
            "--source",
            src.to_str().unwrap(),
            "--verify-only",
        ])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert_eq!(vo.status.code(), Some(2));

    // first backup creates; second identical backup returns already_verified
    let c1 = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args([
            "doc-backup",
            "personal",
            "--vault",
            VAULT_A,
            "--title",
            "my-doc",
            "--source",
            src.to_str().unwrap(),
        ])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert!(
        c1.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&c1.stderr)
    );
    assert!(String::from_utf8_lossy(&c1.stdout).contains("created"));

    let c2 = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args([
            "doc-backup",
            "personal",
            "--vault",
            VAULT_A,
            "--title",
            "my-doc",
            "--source",
            src.to_str().unwrap(),
        ])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert!(c2.status.success());
    assert!(String::from_utf8_lossy(&c2.stdout).contains("already_verified"));

    // changed content refuses conflict without overwriting
    fs::write(&src, "backup-payload-v2-changed").unwrap();
    let conflict = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args([
            "doc-backup",
            "personal",
            "--vault",
            VAULT_A,
            "--title",
            "my-doc",
            "--source",
            src.to_str().unwrap(),
        ])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));

    // ambiguous create failure returns Uncertain (exit code 3)
    let unc = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args([
            "doc-backup",
            "personal",
            "--vault",
            VAULT_A,
            "--title",
            "fail-uncertain",
            "--source",
            src.to_str().unwrap(),
        ])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert_eq!(unc.status.code(), Some(3));
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn native_os_cache_coalesces_processes_and_clear_forces_a_fetch() {
    if std::env::var_os("KEYMAKER_TEST_OS_CACHE").is_none() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    #[cfg(target_os = "linux")]
    let store_config = "store = \"systemd\"";
    #[cfg(target_os = "macos")]
    let (_keychain, store_config) = macos_test_keychain(&tmp);

    let count = tmp.path().join("provider-reads");
    let deny = tmp.path().join("deny");
    let op = tmp.path().join("fake-op");
    write_exec(&op, &format!(
        "#!/bin/sh\n[ \"$1\" = read ] || exit 9\n[ \"$OP_SERVICE_ACCOUNT_TOKEN\" = synthetic-enrollment ] || exit 8\nprintf 'read\\n' >> '{}'\n[ ! -e '{}' ] || {{ printf 'access denied\\n' >&2; exit 1; }}\nsleep 1\nprintf synthetic-example-key",
        count.display(), deny.display()
    ));
    let cfg = format!(
        r#"
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"

[profiles.personal.keys]
EXAMPLE_API_KEY = "op://{VAULT_A}/item/field"

[profiles.personal.cache]
{store_config}
keys = ["EXAMPLE_API_KEY"]
refresh_after = "12h"
max_age = "24h"
"#,
        op.display()
    );
    let root = setup_protected_config(&tmp, &cfg, Some("synthetic-enrollment"));
    let command = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_keymaker"));
        command.args(args).env("KEYMAKER_CONFIG_DIR", &root);
        command
    };
    let args = [
        "run", "personal", "--key", "EXAMPLE_API_KEY", "--", "/bin/sh", "-c",
        "[ \"$EXAMPLE_API_KEY\" = synthetic-example-key ] && [ -z \"${OP_SERVICE_ACCOUNT_TOKEN+x}\" ]",
    ];
    let mut first = command(&args).spawn().unwrap();
    let mut second = command(&args).spawn().unwrap();
    let first = first.wait().unwrap();
    let second = second.wait().unwrap();
    assert!(first.success(), "first cache consumer exited with {first}");
    assert!(
        second.success(),
        "second cache consumer exited with {second}"
    );
    assert_eq!(fs::read_to_string(&count).unwrap(), "read\n");
    #[cfg(target_os = "linux")]
    {
        let encrypted = fs::read_dir(root.join("cache"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert!(!fs::read_to_string(encrypted)
            .unwrap()
            .contains("synthetic-example-key"));
    }

    let status = command(&["cache", "status", "personal", "--key", "EXAMPLE_API_KEY"])
        .output()
        .unwrap();
    assert!(status.status.success());
    assert!(!String::from_utf8_lossy(&status.stdout).contains("synthetic-example-key"));
    let value: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(value["cached"], true);
    assert_eq!(
        value["expires_at_unix"].as_u64().unwrap() - value["fetched_at_unix"].as_u64().unwrap(),
        86_400
    );

    assert!(
        command(&["cache", "clear", "personal", "--key", "EXAMPLE_API_KEY"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(&deny, "").unwrap();
    assert!(!command(&args).status().unwrap().success());
    assert_eq!(fs::read_to_string(&count).unwrap(), "read\nread\n");
    fs::remove_file(&deny).unwrap();
    assert!(command(&args).status().unwrap().success());
    fs::write(root.join("tokens/personal.token"), "changed-enrollment\n").unwrap();
    assert!(!command(&args).status().unwrap().success());
}

#[cfg(target_os = "macos")]
struct FixtureKeychain(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for FixtureKeychain {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/security")
            .arg("delete-keychain")
            .arg(&self.0)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(target_os = "macos")]
fn macos_test_keychain(tmp: &TempDir) -> (FixtureKeychain, String) {
    use security_framework::os::macos::keychain::CreateOptions;
    use std::os::unix::fs::PermissionsExt;
    let keychain = FixtureKeychain(tmp.path().join("keymaker-cache.keychain-db"));
    CreateOptions::new()
        .password("synthetic test keychain password")
        .create(&keychain.0)
        .unwrap();
    fs::set_permissions(&keychain.0, fs::Permissions::from_mode(0o600)).unwrap();
    let store_config = format!(
        "store = \"keychain\"\nkeychain_path = \"{}\"",
        keychain.0.display()
    );
    (keychain, store_config)
}

#[test]
fn concurrent_private_directory_creation_is_never_observed_as_public() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Barrier;

    let tmp = TempDir::new().unwrap();
    let directory = tmp.path().join("cache-locks");
    let barrier = Barrier::new(8);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                barrier.wait();
                keymaker::fs_guard::ensure_private_dir(&directory, true).unwrap();
                assert_eq!(
                    fs::metadata(&directory).unwrap().permissions().mode() & 0o077,
                    0,
                );
            });
        }
    });
}

#[cfg(unix)]
#[test]
fn run_clear_env_allowlist_drops_github_tokens_and_writes_secret_free_audit_log() {
    let tmp = TempDir::new().unwrap();
    let fake_op = install_fake_op(&tmp);
    let audit = tmp.path().join("audit.jsonl");
    let toml = format!(
        r#"
version = 1
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"
[profiles.personal.keys]
EXAMPLE_SIGNING_KEY = "op://{VAULT_A}/item/field"
"#,
        fake_op.display()
    );
    let root = setup_protected_config(&tmp, &toml, Some("svc-tok-123"));
    let out = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args([
            "run",
            "personal",
            "--key",
            "EXAMPLE_SIGNING_KEY",
            "--clear-env",
            "--allow-env",
            "KEEP_THIS",
            "--audit-log",
            audit.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            "[ -z \"${GH_TOKEN+x}\" ] && [ -z \"${GITHUB_TOKEN+x}\" ] && [ \"$KEEP_THIS\" = ok ] && [ \"$EXAMPLE_SIGNING_KEY\" = resolved-field ]",
        ])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .env("GH_TOKEN", "synthetic-gh-token")
        .env("GITHUB_TOKEN", "synthetic-github-token")
        .env("KEEP_THIS", "ok")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = fs::read_to_string(&audit).unwrap();
    assert!(!raw.contains("resolved-field"));
    assert!(!raw.contains("svc-tok-123"));
    let rec: serde_json::Value = serde_json::from_str(raw.trim()).unwrap();
    assert_eq!(rec["profile"], "personal");
    assert_eq!(rec["keys"], serde_json::json!(["EXAMPLE_SIGNING_KEY"]));
    assert_eq!(rec["clear_env"], true);
    assert_eq!(rec["exit_code"], 0);
}

#[cfg(unix)]
#[test]
fn run_secret_file_key_creates_0600_file_and_cleans_up_and_redacts_output() {
    let tmp = TempDir::new().unwrap();
    let fake_op = install_fake_op(&tmp);
    let recorded_path = tmp.path().join("recorded-path");
    let toml = format!(
        r#"
version = 1
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
token_store = "file"
binary = "{}"
[profiles.personal.keys]
EXAMPLE_SIGNING_CERT = "op://{VAULT_A}/item/field"
"#,
        fake_op.display()
    );
    let root = setup_protected_config(&tmp, &toml, Some("svc-tok-123"));
    let out = Command::new(env!("CARGO_BIN_EXE_keymaker"))
        .args([
            "run",
            "personal",
            "--secret-file-key",
            "EXAMPLE_SIGNING_CERT",
            "--redact-output",
            "--",
            "/bin/sh",
            "-c",
            &format!(
                "printf '%s' \"$EXAMPLE_SIGNING_CERT\" > {} && python3 -c 'import os,stat,sys; assert stat.S_IMODE(os.stat(sys.argv[1]).st_mode) == 0o600' \"$EXAMPLE_SIGNING_CERT\" && cat \"$EXAMPLE_SIGNING_CERT\"",
                recorded_path.display()
            ),
        ])
        .env("KEYMAKER_CONFIG_DIR", &root)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("resolved-field"));
    assert!(stdout.contains("[REDACTED]"));
    let secret_path = PathBuf::from(fs::read_to_string(&recorded_path).unwrap());
    assert!(
        !secret_path.exists(),
        "secret temp file must be deleted on exit"
    );
}

#[test]
fn cache_config_accepts_7d_and_signing_suffixes_and_rejects_8d() {
    let ok_toml = format!(
        r#"
version = 1
[profiles.personal]
backend = "1password"
vaults = ["{VAULT_A}"]
[profiles.personal.keys]
APPLE_DEVID_SIGNING_CERT = "op://{VAULT_A}/item/cert"
[profiles.personal.cache]
store = "os"
keys = ["APPLE_DEVID_SIGNING_CERT"]
refresh_after = "1d"
max_age = "7d"
"#
    );
    let parsed: keymaker::config::KeymakerConfig = toml::from_str(&ok_toml).unwrap();
    let cache = parsed.profiles["personal"].cache.as_ref().unwrap();
    assert_eq!(cache.lifetimes().unwrap(), (86_400, 604_800));
    assert!(keymaker::cache::key_supported(
        "APPLE_DEVID_SIGNING_CERT",
        true
    ));
    assert!(keymaker::cache::key_supported(
        "APPLE_NOTARY_SIGNING_KEY",
        true
    ));
    assert!(!keymaker::cache::key_supported(
        "APPLE_DEVID_SIGNING_CERT",
        false
    ));
    assert!(!keymaker::cache::key_supported("SSH_KEY", true));

    let bad_toml = ok_toml.replace("max_age = \"7d\"", "max_age = \"8d\"");
    let bad: keymaker::config::KeymakerConfig = toml::from_str(&bad_toml).unwrap();
    assert!(bad.profiles["personal"]
        .cache
        .as_ref()
        .unwrap()
        .lifetimes()
        .is_err());
}
