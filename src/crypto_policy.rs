//! SSH key and cipher policy mirroring `Keymaker.allowSshKey` / `allowCipher` in Lean 4.

use crate::error::KeymakerError;
use serde::Serialize;

pub const HARDENED_CIPHERS: &str =
    "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com";
pub const HARDENED_KEX: &str = "sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512";
pub const HARDENED_MACS: &str =
    "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com";
pub const HARDENED_PUBKEY_ALGOS: &str = "sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521";

const WEAK_ALGO_TOKENS: &[(&str, &str)] = &[
    ("3des-cbc", "weak 64-bit block CBC cipher"),
    ("aes128-cbc", "legacy CBC mode cipher"),
    ("aes192-cbc", "legacy CBC mode cipher"),
    ("aes256-cbc", "legacy CBC mode cipher"),
    ("arcfour", "broken RC4 stream cipher"),
    ("blowfish-cbc", "weak 64-bit block cipher"),
    ("cast128-cbc", "weak 64-bit block cipher"),
    ("diffie-hellman-group1-sha1", "weak 1024-bit DH + SHA-1"),
    ("diffie-hellman-group14-sha1", "deprecated SHA-1 KEX"),
    ("diffie-hellman-group-exchange-sha1", "deprecated SHA-1 KEX"),
    ("hmac-sha1", "deprecated SHA-1 MAC"),
    ("hmac-md5", "broken MD5 MAC"),
    ("ssh-dss", "broken DSA key algorithm"),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CryptoFinding {
    pub severity: Severity,
    pub subject: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshKeyKind {
    Ed25519,
    SkEd25519,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    Rsa(u32),
    Dsa,
    Unknown(String),
}

pub fn classify_ssh_pubkey_line(line: &str) -> Result<SshKeyKind, KeymakerError> {
    let trimmed = line.trim();
    let mut parts = trimmed.split_whitespace();
    let key_type = parts
        .next()
        .ok_or_else(|| KeymakerError::Refusal("empty SSH public key".into()))?;
    let b64 = parts.next().ok_or_else(|| {
        KeymakerError::Refusal("malformed SSH public key (missing key blob)".into())
    })?;

    match key_type {
        "ssh-ed25519" => Ok(SshKeyKind::Ed25519),
        "sk-ssh-ed25519@openssh.com" => Ok(SshKeyKind::SkEd25519),
        "ecdsa-sha2-nistp256" => Ok(SshKeyKind::EcdsaP256),
        "ecdsa-sha2-nistp384" => Ok(SshKeyKind::EcdsaP384),
        "ecdsa-sha2-nistp521" => Ok(SshKeyKind::EcdsaP521),
        "ssh-dss" => Ok(SshKeyKind::Dsa),
        "ssh-rsa" => {
            let bits = parse_rsa_key_bits(b64)?;
            Ok(SshKeyKind::Rsa(bits))
        }
        other => Ok(SshKeyKind::Unknown(other.to_string())),
    }
}

pub fn validate_ssh_pubkey(line: &str) -> Result<Option<CryptoFinding>, KeymakerError> {
    match classify_ssh_pubkey_line(line)? {
        SshKeyKind::Ed25519 | SshKeyKind::SkEd25519 | SshKeyKind::EcdsaP384 | SshKeyKind::EcdsaP521 => Ok(None),
        SshKeyKind::EcdsaP256 => Ok(Some(CryptoFinding {
            severity: Severity::Warn,
            subject: "ssh-key".into(),
            detail: "ecdsa-sha2-nistp256 is permitted with warning; prefer ssh-ed25519 or sk-ssh-ed25519@openssh.com".into(),
        })),
        SshKeyKind::Rsa(bits) if bits >= 3072 => Ok(None),
        SshKeyKind::Rsa(bits) => Err(KeymakerError::Refusal(format!(
            "weak RSA SSH key ({bits} bits); minimum allowed is 3072 bits (prefer ed25519)"
        ))),
        SshKeyKind::Dsa => Err(KeymakerError::Refusal(
            "weak DSA SSH key (ssh-dss) is blocked".into(),
        )),
        SshKeyKind::Unknown(algo) => Err(KeymakerError::Refusal(format!(
            "unsupported or unverified SSH key algorithm '{algo}'"
        ))),
    }
}

/// Validate an inline OpenSSH public identity before reading vault credentials.
pub(crate) fn validate_local_ssh_pin(line: &str) -> Result<(), KeymakerError> {
    let invalid = || KeymakerError::Refusal("invalid local SSH public key pin".into());
    if line.contains(['\r', '\n', '\0']) {
        return Err(invalid());
    }
    let mut fields = line.split_whitespace();
    let algorithm = fields.next().ok_or_else(invalid)?;
    let blob = fields.next().ok_or_else(invalid)?;
    let bytes = decode_base64(blob).ok_or_else(invalid)?;
    let mut cursor = 0;
    if read_ssh_string(&bytes, &mut cursor).map_err(|_| invalid())? != algorithm.as_bytes()
        || cursor == bytes.len()
    {
        return Err(invalid());
    }
    validate_ssh_pubkey(line).map(|_| ()).map_err(|_| invalid())
}

pub fn audit_ssh_config_text(path_label: &str, text: &str) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let is_crypto_directive = lower.starts_with("ciphers")
            || lower.starts_with("kexalgorithms")
            || lower.starts_with("macs")
            || lower.starts_with("hostkeyalgorithms")
            || lower.starts_with("pubkeyacceptedalgorithms")
            || lower.starts_with("pubkeyacceptedkeytypes");
        if !is_crypto_directive {
            continue;
        }
        for (weak, reason) in WEAK_ALGO_TOKENS {
            if lower.contains(weak) {
                findings.push(CryptoFinding {
                    severity: Severity::Error,
                    subject: format!("{path_label}:{}", idx + 1),
                    detail: format!("weak SSH algorithm '{weak}' ({reason})"),
                });
            }
        }
        if (lower.starts_with("pubkeyaccepted") || lower.starts_with("hostkeyalgorithms"))
            && lower
                .split(|c: char| c.is_whitespace() || c == ',' || c == '=' || c == '+')
                .any(|tok| tok == "ssh-rsa")
        {
            findings.push(CryptoFinding {
                severity: Severity::Warn,
                subject: format!("{path_label}:{}", idx + 1),
                detail: "legacy SHA-1 RSA signature algorithm 'ssh-rsa' enabled; prefer rsa-sha2-512/256 or ssh-ed25519".into(),
            });
        }
    }
    findings
}

pub fn hardened_ssh_options() -> Vec<String> {
    hardened_ssh_options_with_kex(HARDENED_KEX)
}

pub(crate) fn hardened_ssh_options_with_kex(kex: &str) -> Vec<String> {
    vec![
        "-o".into(),
        format!("Ciphers={HARDENED_CIPHERS}"),
        "-o".into(),
        format!("KexAlgorithms={kex}"),
        "-o".into(),
        format!("MACs={HARDENED_MACS}"),
        "-o".into(),
        format!("PubkeyAcceptedAlgorithms={HARDENED_PUBKEY_ALGOS}"),
        "-o".into(),
        "IdentitiesOnly=yes".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "StrictHostKeyChecking=yes".into(),
    ]
}

fn parse_rsa_key_bits(b64: &str) -> Result<u32, KeymakerError> {
    let raw = decode_base64(b64)
        .ok_or_else(|| KeymakerError::Refusal("invalid base64 in ssh-rsa public key".into()))?;
    let mut cursor = 0usize;
    let _algo = read_ssh_string(&raw, &mut cursor)?;
    let _exp = read_ssh_string(&raw, &mut cursor)?;
    let modulus = read_ssh_string(&raw, &mut cursor)?;
    let trimmed = modulus
        .iter()
        .skip_while(|&&b| b == 0)
        .copied()
        .collect::<Vec<u8>>();
    if trimmed.is_empty() {
        return Err(KeymakerError::Refusal("empty RSA modulus".into()));
    }
    let leading_bits = 8 - trimmed[0].leading_zeros();
    Ok(((trimmed.len() - 1) as u32) * 8 + leading_bits)
}

fn read_ssh_string<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], KeymakerError> {
    if *cursor + 4 > buf.len() {
        return Err(KeymakerError::Refusal(
            "truncated SSH key wire format".into(),
        ));
    }
    let len = u32::from_be_bytes([
        buf[*cursor],
        buf[*cursor + 1],
        buf[*cursor + 2],
        buf[*cursor + 3],
    ]) as usize;
    *cursor += 4;
    if *cursor + len > buf.len() {
        return Err(KeymakerError::Refusal("truncated SSH key field".into()));
    }
    let out = &buf[*cursor..*cursor + len];
    *cursor += len;
    Ok(out)
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut val: u32 = 0;
    let mut bits: i32 = -8;
    for ch in input.bytes() {
        if ch == b'=' {
            break;
        }
        let d = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'a'..=b'z' => (ch - b'a' + 26) as u32,
            b'0'..=b'9' => (ch - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        };
        val = (val << 6) | d;
        bits += 6;
        if bits >= 0 {
            out.push(((val >> bits) & 0xFF) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rsa_pubkey_b64(modulus_bytes: usize) -> String {
        fn push_str(buf: &mut Vec<u8>, data: &[u8]) {
            buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
            buf.extend_from_slice(data);
        }
        let mut wire = Vec::new();
        push_str(&mut wire, b"ssh-rsa");
        push_str(&mut wire, &[1, 0, 1]);
        let mut modulus = vec![0u8; modulus_bytes];
        modulus[0] = 0x80;
        push_str(&mut wire, &modulus);
        encode_base64(&wire)
    }

    fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    #[test]
    fn accepts_ed25519_and_4096_rsa_rejects_dsa_and_2048_rsa() {
        assert!(
            validate_ssh_pubkey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host")
                .unwrap()
                .is_none()
        );
        assert!(validate_ssh_pubkey("ssh-dss AAAAB3NzaC1kc3MAAACB user@host").is_err());
        let rsa2048 = format!("ssh-rsa {} user@host", make_rsa_pubkey_b64(256));
        assert!(validate_ssh_pubkey(&rsa2048).is_err());
        let rsa4096 = format!("ssh-rsa {} user@host", make_rsa_pubkey_b64(512));
        assert!(validate_ssh_pubkey(&rsa4096).unwrap().is_none());
    }

    #[test]
    fn flags_weak_ciphers_kex_and_macs_in_ssh_config() {
        let cfg = "Host legacy\n  Ciphers aes128-cbc,3des-cbc\n  KexAlgorithms +diffie-hellman-group1-sha1\n  MACs hmac-sha1\n";
        let findings = audit_ssh_config_text("~/.ssh/config", cfg);
        assert_eq!(findings.len(), 4);
        assert!(findings.iter().all(|f| f.severity == Severity::Error));
    }
}
