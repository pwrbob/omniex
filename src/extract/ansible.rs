//! Ansible Vault extraction.

use std::str;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, TEXT_PROBE_PREFIX};
use crate::parse;
use crate::types::AnsibleVault;
use crate::{HashType, HashValue};

pub struct AnsibleVaultExtractor;

const HEADER: &str = "$ANSIBLE_VAULT;";

/// Reads the vault whose header, after its tag, and body are given.
fn vault(header: &str, body: &str) -> Result<AnsibleVault, ExtractError> {
    let mut fields = header.trim_end().split(';').map(str::trim);
    let (Some(version), Some(cipher)) = (fields.next(), fields.next()) else {
        return Err(ExtractError::Invalid(
            "malformed Ansible Vault header".to_owned(),
        ));
    };
    let vault_id = fields.next();
    if fields.next().is_some() || !matches!((version, vault_id), ("1.1", None) | ("1.2", Some(_))) {
        return Err(ExtractError::Unsupported(format!(
            "unsupported Ansible Vault header version `{version}`"
        )));
    }
    if cipher != "AES256" {
        return Err(ExtractError::Unsupported(format!(
            "unsupported Ansible Vault cipher `{cipher}`"
        )));
    }

    if body.is_empty() {
        return Err(ExtractError::Invalid(
            "Ansible Vault body is empty".to_owned(),
        ));
    }
    let decoded = parse::decode_hex(body, 0)
        .map_err(|error| ExtractError::Invalid(format!("invalid Ansible Vault body: {error}")))?;
    let decoded = str::from_utf8(&decoded)
        .map_err(|_| ExtractError::Invalid("Ansible Vault body is not ASCII".to_owned()))?;
    let fields = decoded.split('\n').collect::<Vec<_>>();
    if fields.len() != 3 {
        return Err(ExtractError::Invalid(
            "Ansible Vault body must contain salt, HMAC, and ciphertext".to_owned(),
        ));
    }

    let decode = |value: &str, field: &str| {
        parse::decode_hex(value, 0).map_err(|error| {
            ExtractError::Invalid(format!("invalid Ansible Vault {field}: {error}"))
        })
    };
    let salt = decode(fields[0], "salt")?;
    let hmac = decode(fields[1], "HMAC")?;
    let ciphertext = decode(fields[2], "ciphertext")?;
    if salt.len() != 32 {
        return Err(ExtractError::Invalid(
            "Ansible Vault salt must be 32 bytes".to_owned(),
        ));
    }
    if hmac.len() != 32 {
        return Err(ExtractError::Invalid(
            "Ansible Vault HMAC must be 32 bytes".to_owned(),
        ));
    }
    if ciphertext.is_empty() {
        return Err(ExtractError::Invalid(
            "Ansible Vault ciphertext is empty".to_owned(),
        ));
    }

    Ok(AnsibleVault {
        version: 0,
        cipher: 0,
        salt: salt.try_into().expect("checked salt length"),
        ciphertext,
        hmac: hmac.try_into().expect("checked HMAC length"),
    })
}

fn is_hex(line: &str) -> bool {
    !line.is_empty() && line.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Reads a vault file, and the vault values that a YAML file holds as blocks
/// of indented lines.
fn vaults(artifact: &Artifact) -> Result<Vec<AnsibleVault>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let text = String::from_utf8_lossy(&data);
    let mut lines = text
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .peekable();
    let mut found = Vec::new();
    let mut left_out = Vec::new();
    while let Some(line) = lines.next() {
        let Some(header) = line.strip_prefix(HEADER) else {
            continue;
        };
        let mut body = String::new();
        while let Some(line) = lines.next_if(|line| is_hex(line)) {
            body.push_str(line);
        }
        if body.is_empty() {
            // Name what stands in the place of the body.
            body.push_str(lines.peek().unwrap_or(&""));
        }
        match vault(header, &body) {
            Ok(vault) => found.push(vault),
            Err(error) => left_out.push(error),
        }
    }
    if found.is_empty() {
        return Err(if left_out.is_empty() {
            ExtractError::Unsupported("missing Ansible Vault header".to_owned())
        } else {
            left_out.swap_remove(0)
        });
    }
    for error in left_out {
        artifact.note_skipped(format!("an Ansible Vault: {error}"));
    }
    Ok(found)
}

impl Extractor for AnsibleVaultExtractor {
    fn slug(&self) -> &'static str {
        AnsibleVault::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        const EVIDENCE: &str = "Ansible Vault header";
        let mut prefix = [0; HEADER.len()];
        match artifact.primary().read_at(0, &mut prefix) {
            Ok(read) if &prefix[..read] == HEADER.as_bytes() => return Probe::yes(EVIDENCE),
            Ok(_) => {}
            Err(error) => return Probe::maybe(format!("cannot read artifact: {error}")),
        }
        match artifact.text_prefix(TEXT_PROBE_PREFIX) {
            Ok(text) if vaults(&text).is_ok() => Probe::yes(EVIDENCE),
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vaults(artifact)?
            .into_iter()
            .map(|vault| Box::new(vault) as Box<dyn HashValue>)
            .collect())
    }
}
