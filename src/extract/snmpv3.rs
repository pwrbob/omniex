//! SNMPv3 USM authenticated message extraction.
//!
//! Each message is re-serialized with `msgAuthenticationParameters` zeroed so
//! the captured HMAC can be attacked as a `$SNMPv3$` hash.

use super::net::{self, Protocol};
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Snmpv3;
use omniex::{HashType, HashValue};
use std::collections::BTreeSet;

const SNMP_PORTS: [u16; 2] = [161, 162];
const MAX_ARTIFACT: u64 = 1024 * 1024;
/// Longest message hashcat and John read.
const MAX_MESSAGE: usize = 1500;

/// Extracts SNMPv3 USM authenticated messages from a packet capture.
pub struct Snmpv3Extractor;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Message {
    algorithm: u8,
    packet_number: u32,
    message: Vec<u8>,
    engine_id: Vec<u8>,
    digest: Vec<u8>,
}

fn tlv(data: &[u8], offset: usize) -> Option<(u8, usize, usize, usize)> {
    let tag = *data.get(offset)?;
    let first = *data.get(offset + 1)?;
    let (length, body) = if first & 0x80 == 0 {
        (usize::from(first), offset + 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let bytes = data.get(offset + 2..offset + 2 + count)?;
        let mut length = 0usize;
        for byte in bytes {
            length = (length << 8) | usize::from(*byte);
        }
        (length, offset + 2 + count)
    };
    if length > data.len().checked_sub(body)? {
        return None;
    }
    Some((tag, body, length, body + length))
}

fn integer(data: &[u8], start: usize, length: usize) -> Option<u64> {
    let bytes = data.get(start..start + length)?;
    if bytes.is_empty() || bytes.len() > 8 || bytes[0] & 0x80 != 0 {
        return None;
    }
    let mut value = 0u64;
    for byte in bytes {
        value = (value << 8) | u64::from(*byte);
    }
    Some(value)
}

fn algorithm(auth_length: usize) -> Option<u8> {
    match auth_length {
        12 => Some(0),
        16 => Some(3),
        24 => Some(4),
        32 => Some(5),
        48 => Some(6),
        _ => None,
    }
}

fn parse_message(data: &[u8], packet_number: u32) -> Option<Message> {
    let (tag, start, length, end) = tlv(data, 0)?;
    if tag != 0x30 || end != data.len() {
        return None;
    }
    let outer_end = start + length;
    let (tag, version_start, version_len, mut cursor) = tlv(data, start)?;
    if tag != 0x02 || cursor > outer_end || integer(data, version_start, version_len)? != 3 {
        return None;
    }
    let (tag, global_start, global_len, next) = tlv(data, cursor)?;
    if tag != 0x30 {
        return None;
    }
    cursor = next;

    let mut global = global_start;
    let global_end = global_start + global_len;
    let (tag, _, _, next) = tlv(data, global)?;
    if tag != 0x02 {
        return None;
    }
    global = next;
    let (tag, _, _, next) = tlv(data, global)?;
    if tag != 0x02 {
        return None;
    }
    global = next;
    let (tag, flags_start, flags_len, next) = tlv(data, global)?;
    if tag != 0x04 || flags_len == 0 {
        return None;
    }
    let authenticated = data.get(flags_start).is_some_and(|flags| flags & 0x01 != 0);
    global = next;
    let (tag, model_start, model_len, next) = tlv(data, global)?;
    if tag != 0x02 || integer(data, model_start, model_len)? != 3 || next > global_end {
        return None;
    }

    let (tag, security_start, security_len, _) = tlv(data, cursor)?;
    if tag != 0x04 {
        return None;
    }
    let security_end = security_start + security_len;
    let (tag, parameters_start, parameters_len, _) = tlv(data, security_start)?;
    if tag != 0x30 || parameters_start + parameters_len > security_end {
        return None;
    }

    let mut parameters = parameters_start;
    let parameters_end = parameters_start + parameters_len;
    let (tag, engine_start, engine_len, next) = tlv(data, parameters)?;
    if tag != 0x04 {
        return None;
    }
    let engine_id = data.get(engine_start..engine_start + engine_len)?.to_vec();
    parameters = next;
    for _ in 0..2 {
        let (tag, _, _, next) = tlv(data, parameters)?;
        if tag != 0x02 {
            return None;
        }
        parameters = next;
    }
    let (tag, user_start, user_len, next) = tlv(data, parameters)?;
    if tag != 0x04 {
        return None;
    }
    let user = data.get(user_start..user_start + user_len)?;
    parameters = next;
    let (tag, auth_start, auth_len, _) = tlv(data, parameters)?;
    if tag != 0x04 {
        return None;
    }
    if !(5..=32).contains(&engine_len) || auth_start + auth_len > parameters_end {
        return None;
    }
    if !authenticated || auth_len == 0 || user.is_empty() {
        return None;
    }
    let algorithm = algorithm(auth_len)?;
    let digest = data.get(auth_start..auth_start + auth_len)?.to_vec();
    let mut zeroed = data.to_vec();
    zeroed.get_mut(auth_start..auth_start + auth_len)?.fill(0);
    Some(Message {
        algorithm,
        packet_number,
        message: zeroed,
        engine_id,
        digest,
    })
}

/// The version of an SNMP message. Other DER files start with a number too, and
/// an EC private key goes on like version 2c does up to the PDU.
fn snmp_version(data: &[u8]) -> Option<u64> {
    let (tag, start, length, end) = tlv(data, 0)?;
    if tag != 0x30 || end > data.len() {
        return None;
    }
    let (tag, version_start, version_len, next) = tlv(data, start)?;
    if tag != 0x02 || start + length < version_start + version_len {
        return None;
    }
    let version = integer(data, version_start, version_len)?;
    let (tag, _, _, pdu) = tlv(data, next)?;
    let is_message = match version {
        // A community string, then the PDU. A version 1 trap starts with an
        // object identifier, every other PDU with a number.
        0 | 1 if tag == 0x04 => {
            let (kind, content, ..) = tlv(data, pdu)?;
            let first = *data.get(content)?;
            matches!((kind, first), (0xa4, 0x06) | (0xa0..=0xa8, 0x02))
        }
        3 => tag == 0x30,
        _ => false,
    };
    is_message.then_some(version)
}

fn scan(artifact: &Artifact) -> Result<(Vec<Message>, bool, net::End), ExtractError> {
    let source = artifact.primary();
    if !net::is_capture(source) {
        if source.is_empty() || source.len() > MAX_ARTIFACT {
            return Err(ExtractError::Unsupported(
                "not an SNMPv3 capture or message".to_owned(),
            ));
        }
        let data = source.read_all().map_err(|error| {
            ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
        })?;
        if let Some(message) = parse_message(&data, 1) {
            return Ok((vec![message], true, net::End::default()));
        }
        return match snmp_version(&data) {
            Some(_) => Ok((Vec::new(), true, net::End::default())),
            None => Err(ExtractError::Unsupported(
                "not an SNMPv3 message".to_owned(),
            )),
        };
    }

    let mut messages = Vec::new();
    let mut seen = false;
    let end = net::scan_datagrams(source, |datagram| {
        if datagram.protocol != Protocol::Udp {
            return;
        }
        if !SNMP_PORTS.contains(&datagram.source.port())
            && !SNMP_PORTS.contains(&datagram.destination.port())
        {
            return;
        }
        if snmp_version(datagram.payload).is_some() {
            seen = true;
        }
        let message = u32::try_from(datagram.index)
            .ok()
            .and_then(|index| parse_message(datagram.payload, index));
        messages.extend(message);
    })?;
    Ok((messages, seen, end))
}

impl Extractor for Snmpv3Extractor {
    fn slug(&self) -> &'static str {
        Snmpv3::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match scan(artifact) {
            Ok((messages, ..)) if !messages.is_empty() => {
                Probe::yes("SNMPv3 USM authenticated message")
            }
            Ok((_, true, _)) => Probe::Maybe("SNMP message without USM authentication".to_owned()),
            Ok((_, false, end)) => end.probe(),
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (messages, _, end) = scan(artifact)?;
        if messages.is_empty() {
            return Err(end.error("no authenticated SNMPv3 messages"));
        }
        let (readable, too_long): (BTreeSet<_>, BTreeSet<_>) = messages
            .into_iter()
            .partition(|message| message.message.len() <= MAX_MESSAGE);
        if !too_long.is_empty() {
            let reason = format!(
                "{} SNMPv3 messages longer than the {MAX_MESSAGE} bytes the tools read",
                too_long.len()
            );
            if readable.is_empty() {
                return Err(ExtractError::Unsupported(format!("found only {reason}")));
            }
            artifact.note_skipped(reason);
        }
        Ok(readable
            .into_iter()
            .map(|message| {
                Box::new(Snmpv3 {
                    algorithm: message.algorithm,
                    packet_number: message.packet_number,
                    message: message.message,
                    engine_id: message.engine_id,
                    digest: message.digest,
                }) as Box<dyn HashValue>
            })
            .collect())
    }
}
