//! RADIUS PAP exchange extraction.
//!
//! The RADIUS hash type attacks the encrypted `User-Password` attribute, so
//! either the shared secret or the user password must come from a sidecar. A
//! `.salt` sidecar is treated as the shared secret, allowing the recovered
//! value to be the user password.

use std::collections::BTreeSet;

use super::net::{self, Protocol};
use super::{Artifact, CompanionSpec, ExtractError, Extracted, Extractor, OptionSpec, Probe};
use crate::types::Radius;
use crate::{HashType, HashValue};

const AUTH_PORTS: [u16; 2] = [1812, 1645];
const ACCESS_REQUEST: u8 = 1;
const USER_NAME: u8 = 1;
const USER_PASSWORD: u8 = 2;

const OPTIONS: &[OptionSpec] = &[OptionSpec::value(
    "user",
    "user whose password `radius-password` holds, for captures of several users",
)];

/// Extracts RADIUS PAP exchanges from a packet capture.
pub struct RadiusExtractor;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Record {
    user: Option<Vec<u8>>,
    authenticator: [u8; 16],
    ciphertext: [u8; 16],
}

fn attributes(data: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut result = Vec::new();
    let mut offset = 20;
    while offset < data.len() {
        let kind = *data.get(offset)?;
        let length = usize::from(*data.get(offset + 1)?);
        if length < 2 || offset + length > data.len() {
            return None;
        }
        result.push((kind, &data[offset + 2..offset + length]));
        offset += length;
    }
    Some(result)
}

/// The packet without what follows its length, which RFC 2865, section 3, has
/// receivers ignore.
fn radius_packet(data: &[u8]) -> Option<&[u8]> {
    let length = usize::from(u16::from_be_bytes([*data.get(2)?, *data.get(3)?]));
    let packet = data.get(..length)?;
    (packet.len() >= 20 && matches!(packet[0], 1..=5 | 11)).then_some(packet)
}

fn records(artifact: &Artifact) -> Result<(Vec<Record>, bool, net::End), ExtractError> {
    let source = artifact.primary();
    if !net::is_capture(source) {
        return Err(ExtractError::Unsupported(
            "not a RADIUS packet capture".to_owned(),
        ));
    }
    let mut records = Vec::new();
    let mut seen = false;
    let end = net::scan_datagrams(source, |datagram| {
        if datagram.protocol != Protocol::Udp
            || !AUTH_PORTS.contains(&datagram.source.port())
                && !AUTH_PORTS.contains(&datagram.destination.port())
        {
            return;
        }
        let Some(data) = radius_packet(datagram.payload) else {
            return;
        };
        seen = true;
        if data[0] != ACCESS_REQUEST {
            return;
        }
        let Some(fields) = attributes(data) else {
            return;
        };
        let authenticator: [u8; 16] = match data.get(4..20).and_then(|value| value.try_into().ok())
        {
            Some(value) => value,
            None => return,
        };
        let user = fields
            .iter()
            .find(|(kind, _)| *kind == USER_NAME)
            .map(|(_, value)| value.to_vec());
        for (kind, value) in fields {
            if kind != USER_PASSWORD || value.len() < 16 || value.len() % 16 != 0 {
                continue;
            }
            if let Ok(ciphertext) = <[u8; 16]>::try_from(&value[..16]) {
                records.push(Record {
                    user: user.clone(),
                    authenticator,
                    ciphertext,
                });
            }
        }
    })?;
    Ok((records, seen, end))
}

fn parameter(artifact: &Artifact) -> Result<(u8, String), ExtractError> {
    let (name, mode) = if artifact.member("radius-password").is_some() {
        ("radius-password", KNOWN_PASSWORD)
    } else if artifact.member("radius-secret").is_some() {
        ("radius-secret", 1)
    } else if artifact.member("salt").is_some() {
        ("salt", 1)
    } else {
        return Err(ExtractError::Unsupported(
            "RADIUS extraction needs the shared secret or user password in a sidecar".to_owned(),
        ));
    };
    let mut bytes = data(artifact, name)?;
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(ExtractError::Invalid(format!(
            "RADIUS {name} sidecar is empty or contains a NUL byte"
        )));
    }
    if bytes.contains(&b'*') {
        return Err(ExtractError::Invalid(format!(
            "RADIUS {name} sidecar contains `*`, which separates the fields of the hash line"
        )));
    }
    let secret = String::from_utf8(bytes)
        .map_err(|_| ExtractError::Invalid(format!("RADIUS {name} sidecar is not UTF-8")))?;
    Ok((mode, secret))
}

/// The authenticator and the first encrypted password block.
type Request = ([u8; 16], [u8; 16]);

/// The requests the secret belongs to: all of them for the shared secret, and
/// those of one user for a password.
fn matching(
    artifact: &Artifact,
    records: Vec<Record>,
    mode: u8,
) -> Result<BTreeSet<Request>, ExtractError> {
    let users: BTreeSet<_> = records.iter().map(|record| record.user.clone()).collect();
    let wanted = artifact.option("user").map(|user| user.as_bytes().to_vec());
    if mode == KNOWN_PASSWORD && wanted.is_none() && users.len() > 1 {
        return Err(ExtractError::Unsupported(format!(
            "the capture holds logins of {} users; name the one the password belongs to with \
             `--opt user=`",
            users.len()
        )));
    }
    Ok(records
        .into_iter()
        .filter(|record| mode != KNOWN_PASSWORD || wanted.is_none() || record.user == wanted)
        .map(|record| (record.authenticator, record.ciphertext))
        .collect())
}

const KNOWN_PASSWORD: u8 = 0;

fn data(artifact: &Artifact, name: &str) -> Result<Vec<u8>, ExtractError> {
    let member = artifact
        .member(name)
        .ok_or_else(|| ExtractError::Unsupported(format!("missing RADIUS {name} sidecar")))?;
    member.read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read RADIUS {name} sidecar: {error}"))
    })
}

const COMPANIONS: &[CompanionSpec] = &[
    CompanionSpec::optional(
        "radius-password",
        "user password; one of the three sidecars is required",
    ),
    CompanionSpec::optional(
        "radius-secret",
        "shared secret; one of the three sidecars is required",
    ),
    CompanionSpec::optional(
        "salt",
        "shared secret; one of the three sidecars is required",
    ),
];

impl Extractor for RadiusExtractor {
    fn companions(&self) -> &'static [CompanionSpec] {
        COMPANIONS
    }

    fn options(&self) -> &'static [OptionSpec] {
        OPTIONS
    }

    fn slug(&self) -> &'static str {
        Radius::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match records(artifact) {
            Ok((records, ..)) if !records.is_empty() => {
                match parameter(artifact).and_then(|(mode, _)| matching(artifact, records, mode)) {
                    Ok(_) => Probe::yes("RADIUS User-Password attribute"),
                    Err(ExtractError::Unsupported(reason)) => Probe::maybe(reason),
                    Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
                }
            }
            Ok((_, true, _)) => {
                Probe::Maybe("RADIUS exchange without a User-Password attribute".to_owned())
            }
            Ok((_, false, end)) => end.probe(),
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (records, _, end) = records(artifact)?;
        if records.is_empty() {
            return Err(end.error("no RADIUS User-Password attributes"));
        }
        let (mode, secret) = parameter(artifact)?;
        let requests = matching(artifact, records, mode)?;
        if requests.is_empty() {
            return Err(ExtractError::Unsupported(
                "no RADIUS login of the user named by `--opt user=`".to_owned(),
            ));
        }
        Ok(requests
            .into_iter()
            .map(|(digest, data)| {
                Box::new(Radius {
                    version: 1,
                    kind: mode,
                    secret: secret.clone(),
                    digest,
                    data,
                }) as Box<dyn HashValue>
            })
            .collect())
    }
}
