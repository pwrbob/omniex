//! The shared parser for Kerberos database credential exports.

use std::collections::HashSet;

use super::{Artifact, ExtractError, OptionSpec, Probe, TEXT_PROBE_PREFIX, read_text};

const MAX_BYTES: u64 = 16 * 1024 * 1024;

const ETYPES: [u8; 5] = [1, 2, 3, 17, 18];

const HISTORY_GROUPS: [&str; 2] = ["OldCredentials", "OlderCredentials"];

pub(crate) const OPTIONS: &[OptionSpec] = &[OptionSpec::value(
    "realm",
    "Kerberos realm (upper case) for keys printed without a salt, such as secretsdump and ntdissector output",
)];

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum KeyAccount {
    Named {
        username: String,
        realm: String,
    },
    /// The salt of an account that was renamed: it ends with the old name.
    Salt(String),
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct KeyRecord {
    pub etype: u8,
    pub account: KeyAccount,
    pub key: Vec<u8>,
}

/// The username, realm and salt to record for a key. hashcat upper-cases the
/// realm it is given, so a salt whose realm is not upper case is kept whole
/// and offered only to John.
pub(crate) fn account(record: &KeyRecord) -> (Option<String>, Option<String>, Option<String>) {
    match &record.account {
        KeyAccount::Named { username, realm } if *realm == realm.to_ascii_uppercase() => {
            (Some(username.clone()), Some(realm.clone()), None)
        }
        KeyAccount::Named { username, realm } => (
            Some(username.clone()),
            None,
            Some(format!("{realm}{username}")),
        ),
        KeyAccount::Salt(salt) => (None, None, Some(salt.clone())),
    }
}

#[derive(Default)]
pub(crate) struct DbScan {
    pub keys: Vec<KeyRecord>,
    seen: HashSet<KeyRecord>,
    /// Encryption types of the keys printed without a salt.
    pub unsalted: Vec<u8>,
    /// Keys of an unexpected length.
    damaged: usize,
}

fn etype_of(label: &str) -> Option<u8> {
    let folded = label.to_ascii_lowercase().replace('-', "_");
    match folded.as_str() {
        "des_cbc_crc" | "dec_cbc_crc" => Some(1),
        "des_cbc_md4" => Some(2),
        "des_cbc_md5" => Some(3),
        "aes128_hmac" | "aes128_cts_hmac_sha1_96" => Some(17),
        "aes256_hmac" | "aes256_cts_hmac_sha1_96" => Some(18),
        _ => {
            let value = if let Some(hex) = label.strip_prefix("0x") {
                u8::from_str_radix(hex, 16).ok()?
            } else {
                label.parse::<u8>().ok()?
            };
            ETYPES.contains(&value).then_some(value)
        }
    }
}

fn key_length(etype: u8) -> usize {
    match etype {
        17 => 16,
        18 => 32,
        _ => 8,
    }
}

fn is_hex(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Whether a label is the bare number of an encryption type. Such a line can
/// also be a time, so its value must have the length of a key.
fn bare_number(label: &str) -> bool {
    label.trim().bytes().all(|byte| byte.is_ascii_digit())
}

fn plausible(label: &str, etype: u8, value: &str) -> bool {
    is_hex(value) && (!bare_number(label) || value.len() == 2 * key_length(etype))
}

fn group_name(line: &str) -> Option<&str> {
    let name = line.trim().strip_suffix(':').unwrap_or(line.trim());
    matches!(
        name,
        "Credentials" | "OldCredentials" | "OlderCredentials" | "ServiceCredentials"
    )
    .then_some(name)
}

fn account_name(line: &str) -> Option<&str> {
    let (name, value) = line.split_once(':')?;
    if !matches!(name.trim(), "SAM Username" | "User" | "SamAccountName") {
        return None;
    }
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}

fn salt_line(line: &str) -> Option<&str> {
    let (name, value) = line.split_once(':')?;
    if !matches!(name.trim(), "Default Salt" | "Salt") {
        return None;
    }
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}

fn labeled_key(line: &str) -> Option<(&str, &str)> {
    if !line.starts_with(char::is_whitespace) {
        return None;
    }
    let (label, value) = line.split_once(':')?;
    let label = label.trim();
    let label = match label.split_once('(') {
        Some((name, _)) => name.trim(),
        None => label,
    };
    let value = value.trim();
    let etype = etype_of(label)?;
    plausible(label, etype, value).then_some((label, value))
}

fn key_value(line: &str) -> Option<&str> {
    if !line.starts_with(char::is_whitespace) {
        return None;
    }
    let (name, value) = line.split_once(':')?;
    if name.trim() != "Key" {
        return None;
    }
    let value = value.trim();
    is_hex(value).then_some(value)
}

fn etype_line(line: &str) -> Option<u8> {
    let label = line.trim();
    if label.is_empty()
        || !label
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return None;
    }
    etype_of(label)
}

fn split_salt<'a>(salt: &'a str, user: &str) -> Option<(&'a str, &'a str)> {
    if user.ends_with('$') || !user.is_ascii() || !salt.is_ascii() || salt.len() <= user.len() {
        return None;
    }
    let split = salt.len() - user.len();
    let principal = salt.get(split..)?;
    let realm = salt.get(..split)?;
    if realm.is_empty() || !principal.eq_ignore_ascii_case(user) {
        return None;
    }
    Some((principal, realm))
}

fn push_key(scan: &mut DbScan, user: &str, salt: &str, etype: u8, value: &str) {
    let key = match crate::parse::decode_hex(value, 0) {
        Ok(key) if key.len() == key_length(etype) => key,
        _ => {
            scan.damaged += 1;
            return;
        }
    };
    if user.ends_with('$') || salt.contains('$') {
        scan.unsalted.push(etype);
        return;
    }
    let account = match split_salt(salt, user) {
        Some((username, realm)) => KeyAccount::Named {
            username: username.to_owned(),
            realm: realm.to_owned(),
        },
        None => KeyAccount::Salt(salt.to_owned()),
    };
    let record = KeyRecord {
        etype,
        account,
        key,
    };
    if scan.seen.insert(record.clone()) {
        scan.keys.push(record);
    }
}

fn secretsdump_key(line: &str) -> Option<(u8, &str, &str)> {
    let (account, rest) = line.split_once(':')?;
    let (label, value) = rest.split_once(':')?;
    let user = account.rsplit_once('\\').map_or(account, |(_, user)| user);
    let etype = etype_of(label)?;
    let value = value.trim();
    (!user.is_empty() && plausible(label, etype, value)).then_some((etype, user, value))
}

/// The default salt, the upper-case realm followed by the account name, for
/// a key printed without one when the caller named the realm.
fn realm_salt(realm: Option<&str>, user: &str) -> Option<String> {
    Some(format!("{}{user}", realm?.to_ascii_uppercase()))
}

/// The sAMAccountName and keys of an ntdissector JSON record.
fn ntdissector_keys(line: &str) -> Option<(String, Vec<(u8, String)>)> {
    let record: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    let user = record.get("sAMAccountName")?.as_str()?.to_owned();
    let credentials = record.get("supplementalCredentials")?;
    let mut keys = Vec::new();
    for group in ["Primary:Kerberos-Newer-Keys", "Primary:Kerberos"] {
        for entry in credentials
            .get(group)
            .and_then(|value| value.as_array())
            .into_iter()
            .flatten()
        {
            let Some((label, value)) = entry.as_str().and_then(|entry| entry.split_once(':'))
            else {
                continue;
            };
            if let Some(etype) = etype_of(label)
                && is_hex(value)
            {
                keys.push((etype, value.to_owned()));
            }
        }
    }
    Some((user, keys))
}

fn flush_pending(
    pending: &mut Vec<(u8, String)>,
    user: Option<&str>,
    salt: Option<&str>,
    realm: Option<&str>,
    scan: &mut DbScan,
) {
    let Some(user) = user else {
        pending.clear();
        return;
    };
    let fallback = realm_salt(realm, user);
    if let Some(salt) = salt.or(fallback.as_deref()) {
        for (etype, value) in pending.drain(..) {
            push_key(scan, user, salt, etype, &value);
        }
    } else {
        for (etype, _) in pending.drain(..) {
            scan.unsalted.push(etype);
        }
    }
}

pub(crate) fn scan(artifact: &Artifact) -> Result<DbScan, ExtractError> {
    if artifact.primary().len() > MAX_BYTES {
        return Err(ExtractError::Unsupported(format!(
            "{} is larger than the Kerberos database limit",
            artifact.label()
        )));
    }
    let text = read_text(artifact, "Kerberos database export")
        .map_err(|error| ExtractError::Unsupported(error.to_string()))?;

    let realm = artifact
        .option("realm")
        .map(str::trim)
        .filter(|realm| !realm.is_empty());
    let mut scan = DbScan::default();
    let mut user: Option<String> = None;
    let mut salt: Option<String> = None;
    let mut group: Option<String> = None;
    let mut pending_etype: Option<u8> = None;
    let mut pending: Vec<(u8, String)> = Vec::new();

    for line in text.lines() {
        if let Some(name) = account_name(line) {
            flush_pending(
                &mut pending,
                user.as_deref(),
                salt.as_deref(),
                realm,
                &mut scan,
            );
            user = Some(name.to_owned());
            salt = None;
            group = None;
            pending_etype = None;
            continue;
        }

        if let Some(name) = group_name(line) {
            group = Some(name.to_owned());
            continue;
        }

        if let Some(value) = salt_line(line) {
            if line
                .split_once(':')
                .is_some_and(|(name, _)| name.trim() == "Salt")
            {
                flush_pending(&mut pending, user.as_deref(), Some(value), realm, &mut scan);
            } else {
                salt = Some(value.to_owned());
            }
            continue;
        }

        if let Some((label, value)) = labeled_key(line) {
            let Some(etype) = etype_of(label) else {
                continue;
            };
            let Some(user) = user.as_deref() else {
                scan.unsalted.push(etype);
                continue;
            };
            if group
                .as_deref()
                .is_some_and(|group| HISTORY_GROUPS.contains(&group))
            {
                continue;
            }
            if let Some(salt) = salt.as_deref() {
                push_key(&mut scan, user, salt, etype, value);
            } else {
                pending.push((etype, value.to_owned()));
            }
            continue;
        }

        if let Some(etype) = etype_line(line) {
            pending_etype = Some(etype);
            continue;
        }

        if let Some(value) = key_value(line) {
            let Some(etype) = pending_etype else {
                continue;
            };
            if user.is_none() {
                scan.unsalted.push(etype);
                continue;
            }
            if group
                .as_deref()
                .is_some_and(|group| HISTORY_GROUPS.contains(&group))
            {
                continue;
            }
            pending.push((etype, value.to_owned()));
            continue;
        }

        if let Some((etype, user, value)) = secretsdump_key(line) {
            if !user.ends_with('$') {
                match realm_salt(realm, user) {
                    Some(salt) => push_key(&mut scan, user, &salt, etype, value),
                    None => scan.unsalted.push(etype),
                }
            }
            continue;
        }

        if line.trim_start().starts_with('{')
            && line.contains("supplementalCredentials")
            && let Some((user, keys)) = ntdissector_keys(line)
            && !user.ends_with('$')
        {
            match realm_salt(realm, &user) {
                Some(salt) => {
                    for (etype, value) in keys {
                        push_key(&mut scan, &user, &salt, etype, &value);
                    }
                }
                None => scan
                    .unsalted
                    .extend(keys.into_iter().map(|(etype, _)| etype)),
            }
        }
    }
    flush_pending(
        &mut pending,
        user.as_deref(),
        salt.as_deref(),
        realm,
        &mut scan,
    );

    Ok(scan)
}

pub(crate) fn probe_for(artifact: &Artifact, etypes: &[u8]) -> Probe {
    let artifact = match artifact.text_prefix(TEXT_PROBE_PREFIX) {
        Ok(prefix) => prefix,
        Err(error) => return Probe::maybe(format!("cannot read artifact: {error}")),
    };
    match scan(&artifact) {
        Ok(scan) => {
            if scan
                .keys
                .iter()
                .any(|record| etypes.contains(&record.etype))
            {
                Probe::yes("Kerberos database key")
            } else if scan.unsalted.iter().any(|etype| etypes.contains(etype)) {
                Probe::maybe("Kerberos database keys without a salt; pass `--opt realm=`")
            } else if scan.damaged > 0 {
                Probe::maybe("Kerberos database keys that are cut off")
            } else {
                Probe::No
            }
        }
        Err(ExtractError::Unsupported(_)) => Probe::No,
        Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
    }
}

pub(crate) fn records(artifact: &Artifact, etypes: &[u8]) -> Result<Vec<KeyRecord>, ExtractError> {
    let scan = scan(artifact)?;
    if scan.damaged > 0 {
        artifact.note_skipped(format!(
            "{} Kerberos keys that are cut off or have a wrong length",
            scan.damaged
        ));
    }
    let unsalted = scan.unsalted.iter().filter(|etype| etypes.contains(etype));
    let unsalted = unsalted.count();
    let records: Vec<KeyRecord> = scan
        .keys
        .into_iter()
        .filter(|record| etypes.contains(&record.etype))
        .collect();
    if records.is_empty() {
        return Err(ExtractError::Unsupported(
            "no Kerberos database keys with a derivable realm; keys printed without a salt need `--opt realm=`".to_owned(),
        ));
    }
    if unsalted > 0 {
        artifact.note_skipped(format!(
            "{unsalted} Kerberos keys without a usable salt, of machine accounts or printed without one, which needs `--opt realm=`"
        ));
    }
    Ok(records)
}
