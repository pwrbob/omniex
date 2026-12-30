//! Kerberos 4 KDC reply extraction.

use std::collections::BTreeSet;

use super::{Artifact, ExtractError, Extracted, Extractor, OptionSpec, Probe, streams};
use crate::extract::net;
use crate::types::Krb4;
use crate::{HashType, HashValue};

const KDC_REPLY: u8 = 2 << 1;
const TGT_LENGTH: usize = 16;
/// Time (4), ticket count (1), expiration date (4) and key version (1).
const REPLY_FIELDS: usize = 10;
/// The Kerberos 4 port, and that of Kerberos 5, which old servers share.
const PORTS: [u16; 2] = [750, 88];

fn truncated() -> ExtractError {
    ExtractError::Invalid("truncated Kerberos 4 KDC reply".to_owned())
}

fn c_string(data: &[u8], offset: &mut usize, limit: usize) -> Result<String, ExtractError> {
    let rest = data.get(*offset..).ok_or_else(truncated)?;
    let length = rest
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| ExtractError::Invalid("unterminated Kerberos 4 string".to_owned()))?;
    if length > limit {
        return Err(ExtractError::Invalid(
            "Kerberos 4 string is too long".to_owned(),
        ));
    }
    let value = String::from_utf8_lossy(&rest[..length]).into_owned();
    *offset += length + 1;
    Ok(value)
}

fn reply(data: &[u8]) -> Result<Option<(String, [u8; TGT_LENGTH])>, ExtractError> {
    if data.len() < 2 || data[0] != 4 || data[1] & 0xfe != KDC_REPLY {
        return Ok(None);
    }
    let little_endian = data[1] & 1 != 0;
    let mut offset = 2;
    let _name = c_string(data, &mut offset, 64)?;
    let _instance = c_string(data, &mut offset, 64)?;
    let realm = c_string(data, &mut offset, 64)?;
    if realm.is_empty() {
        return Err(ExtractError::Invalid(
            "Kerberos 4 KDC reply has an empty realm".to_owned(),
        ));
    }
    offset += REPLY_FIELDS;
    let length_bytes = data.get(offset..offset + 2).ok_or_else(truncated)?;
    let length = if little_endian {
        usize::from(u16::from_le_bytes([length_bytes[0], length_bytes[1]]))
    } else {
        usize::from(u16::from_be_bytes([length_bytes[0], length_bytes[1]]))
    };
    offset += 2;
    if length < TGT_LENGTH || length % 8 != 0 {
        return Err(ExtractError::Invalid(
            "Kerberos 4 reply ciphertext has an invalid length".to_owned(),
        ));
    }
    let cipher = data.get(offset..offset + length).ok_or_else(truncated)?;
    let tgt = cipher
        .get(..TGT_LENGTH)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(truncated)?;
    Ok(Some((realm, tgt)))
}

/// Whether the string-to-key function is that of AFS, which salts the key with
/// the realm. A reply does not tell.
fn afs(artifact: &Artifact) -> Result<bool, ExtractError> {
    match artifact.option("key") {
        Some("afs") => Ok(true),
        Some("des") => Ok(false),
        Some(other) => Err(ExtractError::Invalid(format!(
            "`key` must be `des` or `afs`, not {other:?}"
        ))),
        None => Err(ExtractError::Unsupported(
            "a Kerberos 4 reply does not tell how the password became the key; \
             pass `--opt key=des`, or `--opt key=afs` for an AFS server"
                .to_owned(),
        )),
    }
}

/// The realm and the first bytes of the ticket of each reply.
fn replies(artifact: &Artifact) -> Result<BTreeSet<(String, [u8; TGT_LENGTH])>, ExtractError> {
    let source = artifact.primary();
    let mut records = BTreeSet::new();
    if net::is_capture(source) {
        let mut left_out = Vec::new();
        let end = streams::scan(
            source,
            |flow| flow.is_some_and(|flow| PORTS.iter().any(|port| flow.has_port(*port))),
            |piece| match reply(piece.data) {
                Ok(Some(record)) => {
                    records.insert(record);
                }
                Ok(None) => {}
                Err(error) => left_out.push(error.to_string()),
            },
        )?;
        end.check(!records.is_empty())?;
        if records.is_empty() {
            return Err(ExtractError::Unsupported(match left_out.first() {
                Some(reason) => format!("no Kerberos 4 KDC replies: {reason}"),
                None => "no Kerberos 4 KDC replies".to_owned(),
            }));
        }
        for reason in left_out {
            artifact.note_skipped(reason);
        }
    } else {
        // A raw KDC reply is one datagram.
        if source.len() > 64 * 1024 {
            return Err(ExtractError::Unsupported(
                "not a Kerberos 4 KDC reply".to_owned(),
            ));
        }
        let data = source
            .read_all()
            .map_err(|error| ExtractError::Invalid(format!("cannot read artifact: {error}")))?;
        match reply(&data)? {
            Some(record) => {
                records.insert(record);
            }
            None => {
                return Err(ExtractError::Unsupported(
                    "not a Kerberos 4 KDC reply".to_owned(),
                ));
            }
        }
    }
    Ok(records)
}

pub struct Krb4Extractor;

const OPTIONS: &[OptionSpec] = &[OptionSpec::value(
    "key",
    "how the server makes keys: des (Kerberos 4) or afs",
)];

impl Extractor for Krb4Extractor {
    fn slug(&self) -> &'static str {
        Krb4::SLUG
    }

    fn options(&self) -> &'static [OptionSpec] {
        OPTIONS
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match replies(artifact) {
            Ok(_) => Probe::yes("Kerberos 4 KDC reply"),
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let replies = replies(artifact)?;
        let afs = afs(artifact)?;
        let values: BTreeSet<_> = replies
            .into_iter()
            .map(|(realm, ticket)| (afs.then_some(realm), ticket))
            .collect();
        Ok(values
            .into_iter()
            .map(|(realm, ticket)| Box::new(Krb4 { realm, ticket }) as Box<dyn HashValue>)
            .collect())
    }
}
