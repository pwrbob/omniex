//! WPA/WPA2 EAPOL and PMKID extraction from packet captures.

use std::collections::{BTreeMap, BTreeSet};

pub(crate) use super::net;
use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe};
use crate::types::WpaPmkid;
use crate::types::wpa_pmkid::{
    FRAME_MIC, KIND_EAPOL, KIND_FT_EAPOL, MAX_EAPOL, MAX_KEY_HOLDER, MIN_EAPOL, PMKID_SHA256,
    key_version,
};
use crate::{HashType, HashValue};

type Address = [u8; 6];

/// Messages further apart belong to different logins, whose nonces differ
/// although the replay counters can be the same. An access point repeats a
/// message a few times, a second apart.
const MAX_LOGIN: u64 = 5_000_000;

const ELEMENT_ESSID: u8 = 0;
const ELEMENT_RSN: u8 = 48;
const ELEMENT_MOBILITY_DOMAIN: u8 = 54;
const ELEMENT_FAST_TRANSITION: u8 = 55;
const ELEMENT_VENDOR: u8 = 221;

/// How the network derives its master key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum KeyManagement {
    Passphrase,
    /// A passphrase with HMAC-SHA256.
    PassphraseSha256,
    /// A passphrase with fast roaming (802.11r).
    FastTransition,
    /// 802.1X, which has no passphrase to test.
    Enterprise,
    /// WPA3 and others that no tool attacks through the handshake.
    Other,
}

impl KeyManagement {
    fn from_suite(suite: [u8; 4]) -> Self {
        match suite {
            [0x00, 0x0f, 0xac, 2] | [0x00, 0x50, 0xf2, 2] => Self::Passphrase,
            [0x00, 0x0f, 0xac, 6] => Self::PassphraseSha256,
            [0x00, 0x0f, 0xac, 4] => Self::FastTransition,
            [0x00, 0x0f, 0xac, 1 | 3 | 5 | 11 | 12 | 13] | [0x00, 0x50, 0xf2, 1] => {
                Self::Enterprise
            }
            _ => Self::Other,
        }
    }

    /// Why no line can be written, if so.
    fn left_out(self) -> Option<&'static str> {
        match self {
            Self::Enterprise => Some("WPA-Enterprise logins, which have no passphrase"),
            Self::Other => Some("WPA logins with a key management that no tool attacks"),
            _ => None,
        }
    }
}

/// What fast roaming adds to the key derivation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FastTransition {
    mobility_domain: [u8; 2],
    r0_key_holder: Vec<u8>,
    r1_key_holder: Vec<u8>,
}

/// The security settings a station chose, from its association request or
/// message 2.
#[derive(Clone, Default)]
struct Settings {
    key_management: Option<KeyManagement>,
    fast_transition: Option<FastTransition>,
    pmkids: Vec<[u8; 16]>,
}

impl Settings {
    fn read(elements: &[(u8, &[u8])]) -> Self {
        let mut settings = Self::default();
        let mut mobility_domain = None;
        let mut holders = None;
        for (id, value) in elements {
            match *id {
                ELEMENT_RSN => settings.read_rsn(value),
                ELEMENT_VENDOR => settings.read_wpa(value),
                ELEMENT_MOBILITY_DOMAIN => {
                    mobility_domain = value.get(..2).and_then(|id| id.try_into().ok());
                }
                ELEMENT_FAST_TRANSITION => holders = key_holders(value),
                _ => {}
            }
        }
        if let (Some(mobility_domain), Some((r0_key_holder, r1_key_holder))) =
            (mobility_domain, holders)
        {
            settings.fast_transition = Some(FastTransition {
                mobility_domain,
                r0_key_holder,
                r1_key_holder,
            });
        }
        settings
    }

    /// Reads as much of an RSN element as there is; every field after the
    /// version is optional.
    fn read_rsn(&mut self, data: &[u8]) {
        let mut cursor = Cursor { data };
        if cursor.count() == Some(1)
            && cursor.take(4).is_some()
            && cursor.suites().is_some()
            && let Some(suites) = cursor.suites()
        {
            self.key_management = suites.first().copied().map(KeyManagement::from_suite);
            let _capabilities = cursor.take(2);
            for _ in 0..cursor.count().unwrap_or_default() {
                let Some(pmkid) = cursor.take(16) else {
                    break;
                };
                self.pmkids.extend(<[u8; 16]>::try_from(pmkid));
            }
        }
    }

    /// Reads the vendor element that WPA used before RSN.
    fn read_wpa(&mut self, data: &[u8]) {
        let Some(data) = data.strip_prefix(&[0x00, 0x50, 0xf2, 1]) else {
            return;
        };
        let mut cursor = Cursor { data };
        if self.key_management.is_none()
            && cursor.count() == Some(1)
            && cursor.take(4).is_some()
            && cursor.suites().is_some()
            && let Some(suites) = cursor.suites()
        {
            self.key_management = suites.first().copied().map(KeyManagement::from_suite);
        }
    }
}

/// The key holders in a fast-transition element: after the MIC control, MIC
/// and two nonces come subelements, 1 for R1 and 3 for R0.
fn key_holders(element: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let elements = information_elements(element.get(2 + 16 + 32 + 32..)?);
    let holder = |wanted: u8| {
        elements
            .iter()
            .find(|(id, value)| *id == wanted && (1..=MAX_KEY_HOLDER).contains(&value.len()))
            .map(|(_, value)| value.to_vec())
    };
    Some((holder(3)?, holder(1)?))
}

struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.data.split_at_checked(length)?;
        self.data = rest;
        Some(taken)
    }

    /// 802.11 elements are little-endian.
    fn count(&mut self) -> Option<usize> {
        let value = self.take(2)?;
        Some(usize::from(u16::from_le_bytes([value[0], value[1]])))
    }

    fn suites(&mut self) -> Option<Vec<[u8; 4]>> {
        let count = self.count()?;
        Some(self.take(count * 4)?.as_chunks::<4>().0.to_vec())
    }
}

/// A station frame, and the access point nonce of the message it answers or
/// is answered by.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Handshake {
    access_point_nonce: [u8; 32],
    station_nonce: [u8; 32],
    frame: Vec<u8>,
}

/// What was known about the login when its messages were captured.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Context {
    essid: Option<Vec<u8>>,
    key_management: Option<KeyManagement>,
    fast_transition: Option<FastTransition>,
}

/// The station's nonce and the frame whose MIC is tested.
type StationFrame = ([u8; 32], Vec<u8>);

/// A message and when it was captured.
struct Message<T> {
    time: Option<u64>,
    content: T,
}

impl<T: Clone> Message<T> {
    fn near(&self, time: Option<u64>) -> Option<T> {
        match (self.time, time) {
            (Some(first), Some(second)) if first.abs_diff(second) > MAX_LOGIN => None,
            _ => Some(self.content.clone()),
        }
    }
}

/// Messages of one access point and station. The replay counter of messages 3
/// and 4 is one above that of messages 1 and 2, and counters restart with
/// each association, so each map keeps the latest message by counter.
#[derive(Default)]
struct Session {
    /// The name and settings in the station's association request.
    essid: Option<Vec<u8>>,
    settings: Settings,
    m1: BTreeMap<u64, Message<[u8; 32]>>,
    m2: BTreeMap<u64, Message<StationFrame>>,
    m3: BTreeMap<u64, Message<[u8; 32]>>,
    /// PMKIDs with the key version of the message that held them.
    pmkids: BTreeMap<([u8; 16], u8), Context>,
    /// Message pair number by handshake.
    handshakes: BTreeMap<Handshake, (u8, Context)>,
}

/// The names an access point gave. A probe response can carry another one,
/// which a station asked for.
#[derive(Default)]
struct Names {
    beacon: Option<Vec<u8>>,
    response: Option<Vec<u8>>,
}

impl Names {
    fn get(&self) -> Option<Vec<u8>> {
        self.beacon.clone().or_else(|| self.response.clone())
    }
}

#[derive(Default)]
struct Capture {
    names: BTreeMap<Address, Names>,
    sessions: BTreeMap<(Address, Address), Session>,
    left_out: LeftOut,
}

fn address(frame: &[u8], offset: usize) -> Option<Address> {
    frame.get(offset..offset + 6)?.try_into().ok()
}

fn information_elements(mut data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut elements = Vec::new();
    while data.len() >= 2 {
        let id = data[0];
        let length = usize::from(data[1]);
        let Some(value) = data.get(2..2 + length) else {
            break;
        };
        elements.push((id, value));
        data = &data[2 + length..];
    }
    elements
}

/// PMKIDs in the key data of message 1.
fn key_data_pmkids(data: &[u8]) -> Vec<[u8; 16]> {
    information_elements(data)
        .into_iter()
        .filter(|(id, _)| *id == ELEMENT_VENDOR)
        .filter_map(|(_, value)| {
            value
                .strip_prefix(&[0x00, 0x0f, 0xac, 0x04])?
                .try_into()
                .ok()
        })
        .collect()
}

const ASSOCIATION_REQUEST: u8 = 0;
const REASSOCIATION_REQUEST: u8 = 2;
const PROBE_RESPONSE: u8 = 5;
const BEACON: u8 = 8;

impl Capture {
    fn context(&self, access_point: Address, station: Address) -> Context {
        let session = self.sessions.get(&(access_point, station));
        let settings = session.map(|session| session.settings.clone());
        let settings = settings.unwrap_or_default();
        Context {
            essid: session
                .and_then(|session| session.essid.clone())
                .or_else(|| self.names.get(&access_point)?.get()),
            key_management: settings.key_management,
            fast_transition: settings.fast_transition,
        }
    }

    fn management(&mut self, subtype: u8, body: &[u8], receiver: Address, sender: Address) {
        let fixed = match subtype {
            ASSOCIATION_REQUEST => 4,
            REASSOCIATION_REQUEST => 10,
            PROBE_RESPONSE | BEACON => 12,
            _ => return,
        };
        let Some(elements) = body.get(fixed..).map(information_elements) else {
            return;
        };
        let essid = elements
            .iter()
            .find(|(id, _)| *id == ELEMENT_ESSID)
            .map(|(_, value)| *value)
            .filter(|value| (1..=32).contains(&value.len()) && value.iter().any(|byte| *byte != 0))
            .map(<[u8]>::to_vec);
        if matches!(subtype, PROBE_RESPONSE | BEACON) {
            let names = self.names.entry(sender).or_default();
            let name = if subtype == BEACON {
                &mut names.beacon
            } else {
                &mut names.response
            };
            if essid.is_some() {
                *name = essid;
            }
            return;
        }
        let session = self.sessions.entry((receiver, sender)).or_default();
        session.m1.clear();
        session.m2.clear();
        session.m3.clear();
        if essid.is_some() {
            session.essid = essid;
        }
        session.settings = Settings::read(&elements);
        let pmkids = session.settings.pmkids.clone();
        let version = match session.settings.key_management {
            Some(KeyManagement::PassphraseSha256 | KeyManagement::FastTransition) => 3,
            _ => 2,
        };
        self.add_pmkids(receiver, sender, &pmkids, version);
    }

    fn add_pmkids(
        &mut self,
        access_point: Address,
        station: Address,
        pmkids: &[[u8; 16]],
        version: u8,
    ) {
        let context = self.context(access_point, station);
        let session = self.sessions.entry((access_point, station)).or_default();
        // Access points without a cached key send zeros, and version 0 is
        // WPA3, whose PMKID no passphrase can be tested with.
        for pmkid in pmkids.iter().filter(|pmkid| **pmkid != [0; 16]) {
            if (1..=3).contains(&version) {
                session
                    .pmkids
                    .entry((*pmkid, version))
                    .or_insert_with(|| context.clone());
            }
        }
    }

    fn pair(
        &mut self,
        ends: (Address, Address),
        access_point_nonce: [u8; 32],
        station_nonce: [u8; 32],
        frame: Vec<u8>,
        pair: u8,
    ) {
        let context = self.context(ends.0, ends.1);
        self.sessions
            .entry(ends)
            .or_default()
            .handshakes
            .entry(Handshake {
                access_point_nonce,
                station_nonce,
                frame,
            })
            .or_insert((pair, context));
    }

    fn eapol_key(
        &mut self,
        ends: (Address, Address),
        eapol: &[u8],
        time: Option<u64>,
    ) -> Option<()> {
        // Every version of 802.1X so far lays the frame out like this.
        if *eapol.first()? == 0 || *eapol.get(1)? != 3 {
            return None;
        }
        let length = usize::from(u16::from_be_bytes([*eapol.get(2)?, *eapol.get(3)?]));
        if length < 95 {
            return None;
        }
        let frame = eapol.get(..4 + length)?;
        let body = &frame[4..];
        if !matches!(body[0], 2 | 254) {
            return None;
        }
        let key_info = u16::from_be_bytes([body[1], body[2]]);
        let ack = key_info & 0x0080 != 0;
        let mic = key_info & 0x0100 != 0;
        let install = key_info & 0x0040 != 0;
        let secure = key_info & 0x0200 != 0;
        let nonce: [u8; 32] = body[13..45].try_into().ok()?;
        let replay = u64::from_be_bytes(body[5..13].try_into().ok()?);
        let key_data_length = usize::from(u16::from_be_bytes([body[93], body[94]]));
        let key_data = body.get(95..95 + key_data_length).unwrap_or(&[]);

        if key_version(frame) == 0 && mic && !ack && !secure && nonce != [0; 32] {
            self.left_out
                .add("WPA3 and similar logins, which no tool attacks offline");
            return None;
        }
        let previous = replay.checked_sub(1);
        match (ack, mic, install, secure) {
            (true, false, false, false) => {
                self.add_pmkids(
                    ends.0,
                    ends.1,
                    &key_data_pmkids(key_data),
                    key_version(frame),
                );
                let message = Message {
                    time,
                    content: nonce,
                };
                let session = self.sessions.entry(ends).or_default();
                session.m1.insert(replay, message);
            }
            (false, true, false, false) if crackable(frame, nonce) => {
                let settings = Settings::read(&information_elements(key_data));
                let session = self.sessions.entry(ends).or_default();
                if settings.key_management.is_some() {
                    session.settings = settings;
                }
                let answered = session.m1.get(&replay).and_then(|m1| m1.near(time));
                let message = Message {
                    time,
                    content: (nonce, frame.to_vec()),
                };
                session.m2.insert(replay, message);
                if let Some(access_point_nonce) = answered {
                    self.pair(ends, access_point_nonce, nonce, frame.to_vec(), 0);
                }
            }
            (true, true, true, _) => {
                let session = self.sessions.entry(ends).or_default();
                let message = Message {
                    time,
                    content: nonce,
                };
                session.m3.insert(replay, message);
                let answered = previous
                    .and_then(|replay| session.m2.get(&replay))
                    .and_then(|m2| m2.near(time));
                if let Some((station_nonce, frame)) = answered {
                    self.pair(ends, nonce, station_nonce, frame, 2);
                }
            }
            (false, true, false, true) if crackable(frame, nonce) => {
                let session = self.sessions.entry(ends).or_default();
                let third = session.m3.get(&replay).and_then(|m3| m3.near(time));
                let first = previous
                    .and_then(|replay| session.m1.get(&replay))
                    .and_then(|m1| m1.near(time));
                if let Some(access_point_nonce) = third {
                    self.pair(ends, access_point_nonce, nonce, frame.to_vec(), 5);
                } else if let Some(access_point_nonce) = first {
                    self.pair(ends, access_point_nonce, nonce, frame.to_vec(), 1);
                }
            }
            _ => {}
        }
        Some(())
    }

    fn frame(&mut self, frame: &[u8], time: Option<u64>) -> Option<()> {
        let control = u16::from_le_bytes([*frame.first()?, *frame.get(1)?]);
        let kind = (control >> 2) & 0x3;
        let subtype = ((control >> 4) & 0xf) as u8;
        let flags = (control >> 8) as u8;
        const PROTECTED: u8 = 0x40;
        if flags & PROTECTED != 0 {
            return None;
        }
        let body = frame.get(net::dot11_header_len(frame)?..)?;
        let receiver = address(frame, 4)?;
        let sender = address(frame, 10)?;
        match kind {
            0 => self.management(subtype, body, receiver, sender),
            2 => {
                let eapol = body
                    .strip_prefix(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00])?
                    .strip_prefix(&[0x88, 0x8e])?;
                let ends = match (flags & 0x01 != 0, flags & 0x02 != 0) {
                    (true, false) => (receiver, sender),
                    (false, true) => (sender, receiver),
                    // Between two bridges the frame does not tell which is
                    // the access point, but only that one asks for an
                    // acknowledgement.
                    (true, true) if eapol.get(6)? & 0x80 != 0 => (sender, receiver),
                    (true, true) => (receiver, sender),
                    (false, false) => return None,
                };
                self.eapol_key(ends, eapol, time)?;
            }
            _ => {}
        }
        Some(())
    }
}

/// Whether the MIC of a station frame can be attacked: many stations send
/// message 4 without their nonce, and key version 0 names no MIC algorithm.
fn crackable(frame: &[u8], nonce: [u8; 32]) -> bool {
    nonce != [0; 32]
        && (MIN_EAPOL..=MAX_EAPOL).contains(&frame.len())
        && (1..=3).contains(&key_version(frame))
}

fn scan_capture(artifact: &Artifact) -> Result<(Capture, net::End), ExtractError> {
    let source = artifact.primary();
    if !net::is_capture(source) {
        return Err(ExtractError::Unsupported("not a packet capture".to_owned()));
    }
    let mut capture = Capture::default();
    let end = net::scan_frames(source, |frame| {
        if let Some(data) = net::monitor_frame(frame.link_type, frame.data) {
            let _ = capture.frame(data, frame.time);
        }
    })?;
    Ok((capture, end))
}

/// The hashes of a capture, PMKIDs first, and why others are left out.
fn build(capture: Capture) -> (Vec<WpaPmkid>, LeftOut) {
    const NO_NAME: &str = "WPA handshakes and PMKIDs of networks whose name is not in the capture";
    let mut left_out = capture.left_out;
    let mut pmkids = Vec::new();
    let mut handshakes = Vec::new();
    for ((access_point, station), session) in capture.sessions {
        let later = capture
            .names
            .get(&access_point)
            .and_then(Names::get)
            .or(session.essid);
        for ((pmkid, version), context) in session.pmkids {
            let key_management = context.key_management.or(session.settings.key_management);
            if let Some(reason) = key_management.and_then(KeyManagement::left_out) {
                left_out.add(reason);
                continue;
            }
            if key_management == Some(KeyManagement::FastTransition) {
                left_out.add("PMKIDs of networks with fast roaming");
                continue;
            }
            let Some(essid) = context.essid.or_else(|| later.clone()) else {
                left_out.add(NO_NAME);
                continue;
            };
            pmkids.push(WpaPmkid {
                message_pair: (version == 3).then_some(PMKID_SHA256 | 1),
                ..WpaPmkid::from_pmkid(pmkid, access_point, station, essid)
            });
        }
        for (handshake, (pair, context)) in session.handshakes {
            if let Some(reason) = context.key_management.and_then(KeyManagement::left_out) {
                left_out.add(reason);
                continue;
            }
            let Some(essid) = context.essid.or_else(|| later.clone()) else {
                left_out.add(NO_NAME);
                continue;
            };
            let mut frame = handshake.frame;
            let mut mic = [0; 16];
            mic.swap_with_slice(&mut frame[FRAME_MIC]);
            let mut value = WpaPmkid {
                kind: KIND_EAPOL,
                access_point_nonce: Some(handshake.access_point_nonce),
                station_nonce: Some(handshake.station_nonce),
                eapol: Some(frame),
                message_pair: Some(pair),
                ..WpaPmkid::from_pmkid(mic, access_point, station, essid)
            };
            if context.key_management == Some(KeyManagement::FastTransition) {
                let Some(roaming) = context.fast_transition else {
                    left_out.add("WPA logins with fast roaming whose key holders are missing");
                    continue;
                };
                value.kind = KIND_FT_EAPOL;
                value.mobility_domain = Some(roaming.mobility_domain);
                value.r0_key_holder = Some(roaming.r0_key_holder);
                value.r1_key_holder = Some(roaming.r1_key_holder);
            }
            handshakes.push(value);
        }
    }
    pmkids.extend(handshakes);
    (pmkids, left_out)
}

pub struct WpaPmkidExtractor;

impl Extractor for WpaPmkidExtractor {
    fn slug(&self) -> &'static str {
        WpaPmkid::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match scan_capture(artifact) {
            Ok((capture, end)) => {
                let (values, _) = build(capture);
                let pmkid = values.iter().any(|value| value.eapol.is_none());
                let eapol = values.iter().any(|value| value.eapol.is_some());
                match (pmkid, eapol) {
                    (true, true) => Probe::yes("WPA PMKID and EAPOL records"),
                    (true, false) => Probe::yes("WPA PMKID records"),
                    (false, true) => Probe::yes("WPA EAPOL records"),
                    (false, false) => end.probe(),
                }
            }
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (capture, end) = scan_capture(artifact)?;
        let (values, left_out) = build(capture);
        left_out.report(artifact, !values.is_empty())?;
        if values.is_empty() {
            return Err(end.error("no WPA handshake or PMKID records"));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}

/// The PMKID records that the older serialization holds as well: it has no
/// flag for HMAC-SHA256.
pub(crate) fn scan_for_pmkids(
    artifact: &Artifact,
) -> Result<(BTreeSet<PmkidRecord>, net::End), ExtractError> {
    let (capture, end) = scan_capture(artifact)?;
    let records = build(capture)
        .0
        .into_iter()
        .filter(|value| value.eapol.is_none() && value.message_pair.is_none())
        .map(|value| (value.access_point, value.station, value.digest, value.essid))
        .collect();
    Ok((records, end))
}

pub(crate) type PmkidRecord = (Address, Address, [u8; 16], Vec<u8>);
