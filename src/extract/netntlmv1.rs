//! NTLMSSP exchange extraction for NetNTLMv1 and NetNTLMv2.
//!
//! Both hash types come from the same NTLMSSP challenge/authenticate pair, so
//! the message parser lives in [`ntlm`] and is shared by both extractors.

use std::collections::BTreeSet;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, none_found};
use crate::types::NetNtlmV1;
use crate::{HashType, HashValue};

pub(crate) mod ntlm {
    //! Minimal NTLMSSP message parser shared by the NetNTLM extractors.

    use std::collections::{BTreeMap, HashMap};

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use memchr::memmem;

    use crate::extract::net;
    use crate::extract::streams::{self, Flow, Start};
    use crate::extract::{Artifact, ExtractError};

    const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
    /// What precedes a message in the text protocols: the signature in base64,
    /// and the HTTP scheme whose token can wrap the message in SPNEGO.
    const TOKEN: &[u8] = b"TlRMTVNTUA";
    const NEGOTIATE: &[u8] = b"Negotiate ";
    /// Largest message, base64 included, put together from TCP segments.
    const MAX_PENDING: usize = 128 * 1024;
    const MAX_RAW_ARTIFACT: u64 = 64 * 1024;
    const NEGOTIATE_UNICODE: u32 = 0x0000_0001;

    #[derive(Debug, Clone)]
    pub(crate) struct Authenticate {
        pub(crate) username: String,
        pub(crate) domain: String,
        pub(crate) lm_response: Vec<u8>,
        pub(crate) nt_response: Vec<u8>,
    }

    #[derive(Debug, Clone)]
    pub(crate) struct V1 {
        pub(crate) username: String,
        pub(crate) domain: String,
        pub(crate) lm_response: Vec<u8>,
        pub(crate) nt_response: [u8; 24],
        pub(crate) challenge: [u8; 8],
    }

    #[derive(Debug, Clone)]
    pub(crate) struct V2 {
        pub(crate) username: String,
        pub(crate) domain: String,
        pub(crate) challenge: [u8; 8],
        pub(crate) nt_proof: [u8; 16],
        pub(crate) blob: Vec<u8>,
    }

    #[derive(Debug, Clone)]
    pub(crate) enum Exchange {
        V1(V1),
        V2(V2),
    }

    enum Message {
        Challenge([u8; 8]),
        Authenticate(Authenticate),
    }

    fn truncated() -> ExtractError {
        ExtractError::Invalid("truncated NTLMSSP exchange".to_owned())
    }

    fn u16_at(data: &[u8], offset: usize) -> Option<usize> {
        let value = data.get(offset..offset + 2)?;
        Some(usize::from(u16::from_le_bytes([value[0], value[1]])))
    }

    fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
        let value = data.get(offset..offset + 4)?;
        Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
    }

    fn buffer(data: &[u8], offset: usize) -> Option<Vec<u8>> {
        let length = u16_at(data, offset)?;
        let start = usize::try_from(u32_at(data, offset + 4)?).ok()?;
        let end = start.checked_add(length)?;
        Some(data.get(start..end)?.to_vec())
    }

    fn decode(value: &[u8], unicode: bool) -> String {
        if unicode {
            let units: Vec<u16> = value
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(value).into_owned()
        }
    }

    /// Whether a message can hold a field at the offset it gives.
    fn plausible(data: &[u8], field: usize) -> bool {
        u32_at(data, field + 4).is_none_or(|offset| u64::from(offset) <= MAX_RAW_ARTIFACT)
    }

    /// Reads the message at the start of `data`, or fails when it is cut off.
    fn parse(data: &[u8]) -> Result<Option<Message>, ExtractError> {
        match u32_at(data, 8).ok_or_else(truncated)? {
            2 => {
                let challenge = data.get(24..32).ok_or_else(truncated)?;
                Ok(Some(Message::Challenge(
                    challenge.try_into().map_err(|_| truncated())?,
                )))
            }
            3 if [12, 20, 28, 36].iter().all(|field| plausible(data, *field)) => {
                let flags = u32_at(data, 60).ok_or_else(truncated)?;
                let unicode = flags & NEGOTIATE_UNICODE != 0;
                let lm_response = buffer(data, 12).ok_or_else(truncated)?;
                let nt_response = buffer(data, 20).ok_or_else(truncated)?;
                let domain = buffer(data, 28).ok_or_else(truncated)?;
                let username = buffer(data, 36).ok_or_else(truncated)?;
                Ok(Some(Message::Authenticate(Authenticate {
                    username: decode(&username, unicode),
                    domain: decode(&domain, unicode),
                    lm_response,
                    nt_response,
                })))
            }
            _ => Ok(None),
        }
    }

    /// Bytes that a message with its fields takes. What lies inside is no
    /// message of its own.
    fn message_length(data: &[u8], message: Option<&Message>) -> usize {
        match message {
            Some(Message::Challenge(_)) => 32,
            Some(Message::Authenticate(_)) => [12, 20, 28, 36]
                .iter()
                .filter_map(|field| {
                    let start = usize::try_from(u32_at(data, field + 4)?).ok()?;
                    Some(start + u16_at(data, *field)?)
                })
                .max()
                .unwrap_or(0),
            None => 0,
        }
    }

    /// Decodes the base64 token at the start of `data`, and tells whether it
    /// ends before the data does.
    fn token(data: &[u8]) -> (Vec<u8>, bool) {
        let end = data
            .iter()
            .position(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')));
        let text = &data[..end.unwrap_or(data.len())];
        let text = &text[..text.len() - usize::from(text.len() % 4 == 1)];
        // The unused bits of a cut token are not zero, so its last group goes.
        let whole = &text[..text.len() / 4 * 4];
        let decoded = STANDARD_NO_PAD
            .decode(text)
            .or_else(|_| STANDARD_NO_PAD.decode(whole))
            .unwrap_or_default();
        (decoded, end.is_some())
    }

    /// Collects the messages in `data`. A message that is cut off at the end
    /// is counted, or with `more` its offset is returned, as long as the rest of
    /// it can follow.
    fn scan_data(
        data: &[u8],
        more: bool,
        messages: &mut Vec<Message>,
        cut: &mut usize,
    ) -> Option<usize> {
        let mut starts: Vec<usize> = memmem::find_iter(data, SIGNATURE)
            .chain(memmem::find_iter(data, TOKEN))
            .chain(memmem::find_iter(data, NEGOTIATE))
            .collect();
        starts.sort_unstable();
        let mut done = 0;
        for start in starts {
            if start < done {
                continue;
            }
            let rest = &data[start..];
            let wait = more && rest.len() <= MAX_PENDING;
            if rest.starts_with(SIGNATURE) {
                let mut length = SIGNATURE.len();
                match parse(rest) {
                    Ok(message) => {
                        length = length.max(message_length(rest, message.as_ref()));
                        messages.extend(message);
                    }
                    Err(_) if wait => return Some(start),
                    Err(_) => *cut += 1,
                }
                done = start + length;
                continue;
            }
            let prefix = if rest.starts_with(NEGOTIATE) {
                NEGOTIATE.len()
            } else {
                0
            };
            let (decoded, ended) = token(&rest[prefix..]);
            let message = memmem::find(&decoded, SIGNATURE).map(|at| parse(&decoded[at..]));
            match message {
                Some(Ok(message)) => messages.extend(message),
                Some(Err(_)) | None if wait && !ended => return Some(start),
                Some(Err(_)) => *cut += 1,
                None => {}
            }
            done = start + prefix + TOKEN.len().max(decoded.len() / 3 * 4);
        }
        None
    }

    /// The messages of a capture with their connections, in frame order.
    fn capture(artifact: &Artifact) -> Result<Vec<(Option<Flow>, Message)>, ExtractError> {
        let mut pending: HashMap<Flow, Vec<u8>> = HashMap::new();
        let mut found: BTreeMap<(usize, usize), (Option<Flow>, Message)> = BTreeMap::new();
        let mut cut = 0;
        let end = streams::scan(
            artifact.primary(),
            |_| true,
            |piece| {
                let connection = piece.flow.map(Flow::connection);
                let mut messages = Vec::new();
                match piece.flow {
                    Some(flow) if piece.start != Start::Alone => {
                        let mut buffer = pending.remove(&flow).unwrap_or_default();
                        if piece.start == Start::Fresh {
                            scan_data(&buffer, false, &mut messages, &mut cut);
                            buffer.clear();
                        }
                        buffer.extend_from_slice(piece.data);
                        let keep = match scan_data(&buffer, true, &mut messages, &mut cut) {
                            Some(start) => start,
                            // A signature may continue in the next segment.
                            None => (1..TOKEN.len())
                                .rev()
                                .map(|length| buffer.len().saturating_sub(length))
                                .find(|start| {
                                    let tail = &buffer[*start..];
                                    [&SIGNATURE[..], TOKEN, NEGOTIATE]
                                        .iter()
                                        .any(|marker| marker.starts_with(tail))
                                })
                                .unwrap_or(buffer.len()),
                        };
                        buffer.drain(..keep);
                        if !buffer.is_empty() {
                            pending.insert(flow, buffer);
                        }
                    }
                    _ => {
                        scan_data(piece.data, false, &mut messages, &mut cut);
                    }
                }
                for message in messages {
                    found.insert((piece.frame, found.len()), (connection, message));
                }
            },
        )?;
        for (flow, buffer) in pending {
            let mut messages = Vec::new();
            scan_data(&buffer, false, &mut messages, &mut cut);
            for message in messages {
                found.insert(
                    (usize::MAX, found.len()),
                    (Some(flow.connection()), message),
                );
            }
        }
        if cut > 0 {
            artifact.note_skipped(format!("{cut} NTLMSSP messages that the capture cuts off"));
        }
        end.check(!found.is_empty())?;
        Ok(found.into_values().collect())
    }

    fn collect(artifact: &Artifact) -> Result<Vec<(Option<Flow>, Message)>, ExtractError> {
        let source = artifact.primary();
        if net::is_capture(source) {
            return capture(artifact);
        }
        if source.len() > MAX_RAW_ARTIFACT {
            return Err(ExtractError::Unsupported(
                "NTLMSSP artifact is too large".to_owned(),
            ));
        }
        let data = source.read_all().map_err(|error| {
            ExtractError::Invalid(format!("cannot read NTLMSSP artifact: {error}"))
        })?;
        if !data.starts_with(SIGNATURE) {
            return Err(ExtractError::Unsupported(
                "not an NTLMSSP artifact".to_owned(),
            ));
        }
        let mut messages = Vec::new();
        let mut cut = 0;
        scan_data(&data, false, &mut messages, &mut cut);
        if messages.is_empty() && cut > 0 {
            return Err(truncated());
        }
        Ok(messages
            .into_iter()
            .map(|message| (None, message))
            .collect())
    }

    fn exchange(auth: Authenticate, challenge: [u8; 8]) -> Result<Exchange, &'static str> {
        let Authenticate {
            username,
            domain,
            lm_response,
            nt_response,
        } = auth;
        if let Ok(nt_response) = nt_response.as_slice().try_into() {
            if !matches!(lm_response.len(), 0 | 24) {
                return Err("an LM response of an unexpected length");
            }
            return Ok(Exchange::V1(V1 {
                username,
                domain,
                lm_response,
                nt_response,
                challenge,
            }));
        }
        match nt_response.split_first_chunk() {
            Some((proof, blob)) if blob.len() >= 28 => Ok(Exchange::V2(V2 {
                username,
                domain,
                challenge,
                nt_proof: *proof,
                blob: blob.to_vec(),
            })),
            _ => Err("an NT response of an unexpected length"),
        }
    }

    /// Decodes every complete NTLMSSP challenge/authenticate exchange. A
    /// response belongs to the last challenge of its own connection.
    pub(crate) fn exchanges(artifact: &Artifact) -> Result<Vec<Exchange>, ExtractError> {
        let mut result = Vec::new();
        let mut challenges = HashMap::new();
        let mut left_out: BTreeMap<&str, usize> = BTreeMap::new();
        for (connection, message) in collect(artifact)? {
            let auth = match message {
                Message::Challenge(value) => {
                    challenges.insert(connection, value);
                    continue;
                }
                Message::Authenticate(auth) => auth,
            };
            let value = if auth.nt_response.is_empty() {
                Err("no NT response, as in an anonymous login")
            } else {
                challenges
                    .get(&connection)
                    .ok_or("no server challenge in the capture")
                    .and_then(|challenge| exchange(auth, *challenge))
            };
            match value {
                Ok(value) => result.push(value),
                Err(reason) => *left_out.entry(reason).or_default() += 1,
            }
        }
        for (reason, count) in left_out {
            artifact.note_skipped(format!("{count} NTLMSSP logins with {reason}"));
        }
        Ok(result)
    }
}

pub struct NetNtlmV1Extractor;

fn values(artifact: &Artifact) -> Result<Vec<NetNtlmV1>, ExtractError> {
    let mut records = BTreeSet::new();
    for exchange in ntlm::exchanges(artifact)? {
        if let ntlm::Exchange::V1(value) = exchange {
            records.insert((
                value.username,
                value.domain,
                value.lm_response,
                value.nt_response,
                value.challenge,
            ));
        }
    }
    Ok(records
        .into_iter()
        .map(
            |(username, domain, lm_response, nt_response, challenge)| NetNtlmV1 {
                username,
                domain,
                lm_response,
                nt_response: Some(nt_response),
                challenge,
            },
        )
        .collect())
}

impl Extractor for NetNtlmV1Extractor {
    fn slug(&self) -> &'static str {
        NetNtlmV1::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match ntlm::exchanges(artifact) {
            Ok(exchanges)
                if exchanges
                    .iter()
                    .any(|value| matches!(value, ntlm::Exchange::V1(_))) =>
            {
                Probe::yes("NTLMSSP NetNTLMv1 challenge-response")
            }
            Ok(_) => Probe::No,
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let values = values(artifact)?;
        if values.is_empty() {
            return Err(none_found(artifact, "no NTLMSSP NetNTLMv1 exchanges"));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
