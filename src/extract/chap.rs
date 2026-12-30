//! PPP and iSCSI CHAP exchange extraction.
//!
//! PPP CHAP packets are shared with the MSCHAPv2 extractor, so the PPP reader
//! lives in [`ppp`]. iSCSI login PDUs carry the same CHAP fields in their text
//! key/value data segment.

use std::collections::BTreeSet;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, iscsi_chap, net};
use crate::types::Chap;
use crate::{HashType, HashValue};

pub(crate) mod ppp {
    //! Reads PPP CHAP challenge and response packets from captures.

    use std::collections::BTreeMap;

    use super::super::{Artifact, ExtractError, net};

    const PROTOCOL_CHAP: [u8; 2] = [0xc2, 0x23];
    const MAX_RAW_ARTIFACT: u64 = 64 * 1024;

    const CHALLENGE: u8 = 1;
    const RESPONSE: u8 = 2;

    #[derive(Debug, Clone)]
    pub(crate) struct Exchange {
        pub(crate) id: u8,
        pub(crate) challenge: Vec<u8>,
        pub(crate) response: Vec<u8>,
        /// The bytes the response covers, whatever their encoding.
        pub(crate) name: Vec<u8>,
    }

    /// Challenges by who sent them to whom, and their identifier. Both sides
    /// of a link can challenge each other with the same identifier.
    #[derive(Default)]
    struct Exchanges {
        challenges: BTreeMap<(Vec<u8>, Vec<u8>, u8), Vec<u8>>,
        found: Vec<Exchange>,
    }

    fn truncated() -> ExtractError {
        ExtractError::Invalid("truncated PPP CHAP packet".to_owned())
    }

    impl Exchanges {
        /// Reads one CHAP packet (RFC 1994, section 4). `None` when it is a
        /// damaged challenge or response.
        fn add(&mut self, from: Vec<u8>, to: Vec<u8>, packet: &[u8]) -> Option<()> {
            let (header, _) = packet.split_at_checked(4)?;
            let (code, id) = (header[0], header[1]);
            // Success and Failure carry a message instead of a value.
            if !matches!(code, CHALLENGE | RESPONSE) {
                return Some(());
            }
            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
            let (size, data) = packet.get(4..length)?.split_first()?;
            let (value, name) = data.split_at_checked(usize::from(*size))?;
            if code == CHALLENGE {
                self.challenges.insert((from, to, id), value.to_vec());
            } else if let Some(challenge) = self.challenges.get(&(to, from, id)) {
                self.found.push(Exchange {
                    id,
                    challenge: challenge.clone(),
                    response: value.to_vec(),
                    name: name.to_vec(),
                });
            }
            Some(())
        }
    }

    /// The CHAP packet of a file that holds one frame without a capture: PPP
    /// with or without its address field, or Ethernet with PPPoE.
    fn bare_packet(frame: &[u8]) -> Option<&[u8]> {
        let ppp = if frame.get(12..14) == Some(&[0x88, 0x64]) {
            frame.get(20..)?
        } else {
            frame.strip_prefix(&[0xff, 0x03]).unwrap_or(frame)
        };
        ppp.strip_prefix(&PROTOCOL_CHAP)
    }

    /// Decodes every PPP CHAP challenge/response pair in the artifact.
    pub(crate) fn exchanges(
        artifact: &Artifact,
    ) -> Result<(Vec<Exchange>, net::End), ExtractError> {
        let source = artifact.primary();
        let mut exchanges = Exchanges::default();
        if net::is_capture(source) {
            let end = net::scan(source, |link_type, frame| {
                if let Some(ppp) = net::tunneled_ppp(link_type, frame)
                    && ppp.protocol.to_be_bytes() == PROTOCOL_CHAP
                {
                    let _ = exchanges.add(ppp.from, ppp.to, ppp.payload);
                }
            })?;
            return Ok((exchanges.found, end));
        }
        if source.len() > MAX_RAW_ARTIFACT {
            return Err(ExtractError::Unsupported(
                "PPP CHAP artifact is too large".to_owned(),
            ));
        }
        let data = source.read_all().map_err(|error| {
            ExtractError::Invalid(format!("cannot read PPP CHAP artifact: {error}"))
        })?;
        if let Some(packet) = bare_packet(&data) {
            exchanges
                .add(Vec::new(), Vec::new(), packet)
                .ok_or_else(truncated)?;
        }
        Ok((exchanges.found, net::End::default()))
    }
}

mod iscsi {
    //! Reads CHAP key/value fields from iSCSI login text, wherever it is.

    use super::super::{Artifact, ExtractError, net};

    const MAX_RAW_ARTIFACT: u64 = 64 * 1024;

    pub(super) struct Exchange {
        pub(super) id: u8,
        pub(super) challenge: Vec<u8>,
        pub(super) response: Vec<u8>,
    }

    type Event = (u8, Vec<u8>, Vec<u8>);

    fn field<'a>(data: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
        let mut offset = 0;
        while let Some(found) = data[offset..]
            .windows(name.len())
            .position(|window| window == name)
        {
            let start = offset + found;
            let boundary = start == 0 || data[start - 1] == 0;
            if boundary {
                let value_start = start + name.len();
                let value_end = data[value_start..]
                    .iter()
                    .position(|byte| *byte == 0)
                    .map_or(data.len(), |length| value_start + length);
                return data.get(value_start..value_end);
            }
            offset = start + name.len();
        }
        None
    }

    fn binary(value: &[u8]) -> Result<Vec<u8>, ExtractError> {
        std::str::from_utf8(value)
            .ok()
            .and_then(crate::extract::iscsi_chap::decode_binary)
            .ok_or_else(|| ExtractError::Invalid("invalid iSCSI CHAP value".to_owned()))
    }

    fn frame(frame: &[u8], events: &mut Vec<Event>) -> Result<(), ExtractError> {
        // An initiator that authenticates the target too sends its response
        // and its own challenge together.
        if let Some(response) = field(frame, b"CHAP_R=") {
            let response = binary(response)?;
            if let Some(last) = events.last_mut() {
                last.2 = response;
            }
        }
        if let (Some(id), Some(challenge)) = (field(frame, b"CHAP_I="), field(frame, b"CHAP_C=")) {
            let id = std::str::from_utf8(id)
                .ok()
                .and_then(|value| value.parse::<u8>().ok())
                .ok_or_else(|| ExtractError::Invalid("invalid iSCSI CHAP identifier".to_owned()))?;
            events.push((id, binary(challenge)?, Vec::new()));
        }
        Ok(())
    }

    fn events(artifact: &Artifact) -> Result<Vec<Event>, ExtractError> {
        let source = artifact.primary();
        let mut events = Vec::new();
        if net::is_capture(source) {
            net::scan(source, |_, packet| {
                // Text that only looks like a login does not end the scan.
                let _ = frame(packet, &mut events);
            })?;
        } else {
            if source.len() > MAX_RAW_ARTIFACT {
                return Err(ExtractError::Unsupported(
                    "iSCSI CHAP artifact is too large".to_owned(),
                ));
            }
            let data = source.read_all().map_err(|error| {
                ExtractError::Invalid(format!("cannot read iSCSI CHAP artifact: {error}"))
            })?;
            frame(&data, &mut events)?;
        }
        Ok(events)
    }

    pub(super) fn exchanges(artifact: &Artifact) -> Result<Vec<Exchange>, ExtractError> {
        Ok(events(artifact)?
            .into_iter()
            .filter_map(|(id, challenge, response)| {
                (!challenge.is_empty() && !response.is_empty()).then_some(Exchange {
                    id,
                    challenge,
                    response,
                })
            })
            .collect())
    }
}

pub struct ChapExtractor;

fn value(id: u8, challenge: &[u8], response: &[u8]) -> Option<Chap> {
    if !(1..=Chap::MAX_CHALLENGE).contains(&challenge.len()) {
        return None;
    }
    Some(Chap {
        id,
        challenge: challenge.to_vec(),
        response: response.try_into().ok()?,
    })
}

struct Found {
    ppp: Vec<Chap>,
    iscsi: Vec<Chap>,
    left_out: LeftOut,
    end: net::End,
}

fn find(artifact: &Artifact) -> Result<Found, ExtractError> {
    let (exchanges, end) = ppp::exchanges(artifact)?;
    let ppp = exchanges
        .iter()
        .filter_map(|found| value(found.id, &found.challenge, &found.response))
        .collect();
    let (logins, left_out) = iscsi_chap::logins(artifact);
    let mut iscsi: Vec<Chap> = logins
        .iter()
        .filter_map(|login| value(login.id, &login.challenge, &login.response))
        .collect();
    // Login text outside a readable PDU, unless a PDU said why it is no hash.
    if iscsi.is_empty() && left_out.is_empty() {
        iscsi = iscsi::exchanges(artifact)?
            .iter()
            .filter_map(|found| value(found.id, &found.challenge, &found.response))
            .collect();
    }
    Ok(Found {
        ppp,
        iscsi,
        left_out,
        end,
    })
}

impl Extractor for ChapExtractor {
    fn slug(&self) -> &'static str {
        Chap::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match find(artifact) {
            Ok(found) if !found.ppp.is_empty() => Probe::yes("CHAP challenge-response"),
            // The same hash in the serialization hashcat reads.
            Ok(found) if !found.iscsi.is_empty() && iscsi_chap::is_loaded(artifact) => {
                Probe::maybe("iSCSI CHAP login, which `iscsi-chap` extracts")
            }
            Ok(found) if !found.iscsi.is_empty() => Probe::yes("CHAP challenge-response"),
            Ok(found) => found.end.probe(),
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let found = find(artifact)?;
        let records: BTreeSet<_> = found
            .ppp
            .into_iter()
            .chain(found.iscsi)
            .map(|chap| (chap.id, chap.challenge, chap.response))
            .collect();
        found.left_out.report(artifact, !records.is_empty())?;
        if records.is_empty() {
            return Err(found.end.error("no CHAP challenge-response exchanges"));
        }
        Ok(records
            .into_iter()
            .map(|(id, challenge, response)| {
                Box::new(Chap {
                    id,
                    challenge,
                    response,
                }) as Box<dyn HashValue>
            })
            .collect())
    }
}
