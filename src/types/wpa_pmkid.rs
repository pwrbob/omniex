//! WPA PMKID and EAPOL records in hashcat's `WPA*` format, or for John as
//! `<pmkid>*<ap>*<station>*<essid>` and `$WPAPSK$<essid>#<hccap>`.

use base64::Engine;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// A WPA PMKID, or the MIC of one EAPOL handshake frame.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "WPA-PMKID/EAPOL",
    slug = "wpa-pmkid",
    hashcat = [22000, 22001],
    john = ["wpapsk", "wpapsk-pmk"],
    modes_fn = wpa_pmkid_modes,
)]
pub struct WpaPmkid {
    /// Record type: 1 (PMKID), 2 (EAPOL), 3 (FT PMKID) or 4 (FT EAPOL)
    #[field(role = other, encoding = decimal)]
    pub kind: u8,

    /// 16-byte PMKID, or MIC of the EAPOL frame
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],

    /// Access point MAC address
    #[field(role = other, encoding = hex)]
    pub access_point: [u8; 6],

    /// Station MAC address
    #[field(role = other, encoding = hex)]
    pub station: [u8; 6],

    /// ESSID (at most 32 bytes)
    #[field(role = salt, encoding = hex)]
    pub essid: Vec<u8>,

    /// Access point nonce (EAPOL only)
    #[field(role = other, encoding = hex)]
    pub access_point_nonce: Option<[u8; 32]>,

    /// Station nonce (EAPOL only)
    #[field(role = other, encoding = hex)]
    pub station_nonce: Option<[u8; 32]>,

    /// EAPOL frame with its MIC zeroed (EAPOL only)
    #[field(role = ciphertext, encoding = hex)]
    pub eapol: Option<Vec<u8>>,

    /// hcxtools message pair flags (unknown in John's form)
    #[field(role = other, encoding = decimal)]
    pub message_pair: Option<u8>,

    /// Mobility domain identifier (FT only)
    #[field(role = other, encoding = hex)]
    pub mobility_domain: Option<[u8; 2]>,

    /// PMK-R0 key holder identifier (FT only)
    #[field(role = other, encoding = hex)]
    pub r0_key_holder: Option<Vec<u8>>,

    /// PMK-R1 key holder identifier (FT only)
    #[field(role = other, encoding = hex)]
    pub r1_key_holder: Option<Vec<u8>>,
}

pub(crate) const KIND_PMKID: u8 = 1;
pub(crate) const KIND_EAPOL: u8 = 2;
const KIND_FT_PMKID: u8 = 3;
pub(crate) const KIND_FT_EAPOL: u8 = 4;

const MAX_ESSID: usize = 32;
pub(crate) const MAX_KEY_HOLDER: usize = 48;

/// An EAPOL-Key frame up to and including its key data length.
pub(crate) const MIN_EAPOL: usize = 99;
/// hashcat's limit on the EAPOL frame.
pub(crate) const MAX_EAPOL: usize = 512;

const FRAME_NONCE: std::ops::Range<usize> = 17..49;
/// Position of the MIC in an EAPOL-Key frame.
pub(crate) const FRAME_MIC: std::ops::Range<usize> = 81..97;

/// Message pair flag: the replay counters were not checked.
const REPLAY_UNCHECKED: u8 = 0x80;
/// Message pair flag on a PMKID: computed with HMAC-SHA256.
pub(crate) const PMKID_SHA256: u8 = 0x02;

const JOHN_TAG: &str = "$WPAPSK$";
const HCCAP_LEN: usize = 356;
const HCCAP_TEXT_LEN: usize = 475;
const HCCAP_EAPOL: usize = 256;

const CRYPT_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::CRYPT,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

fn key_information(frame: &[u8]) -> u16 {
    match frame.get(5..7) {
        Some(bytes) => u16::from_be_bytes([bytes[0], bytes[1]]),
        None => 0,
    }
}

/// The key descriptor version, which selects the MIC algorithm.
pub(crate) fn key_version(frame: &[u8]) -> u8 {
    (key_information(frame) & 0x0007) as u8
}

/// Only the access point asks for an acknowledgement.
fn sent_by_access_point(frame: &[u8]) -> bool {
    key_information(frame) & 0x0080 != 0
}

fn frame_nonce(frame: &[u8]) -> Option<[u8; 32]> {
    frame.get(FRAME_NONCE)?.try_into().ok()
}

impl WpaPmkid {
    /// Builds a PMKID record.
    pub(crate) fn from_pmkid(
        pmkid: [u8; 16],
        access_point: [u8; 6],
        station: [u8; 6],
        essid: Vec<u8>,
    ) -> Self {
        Self {
            kind: KIND_PMKID,
            digest: pmkid,
            access_point,
            station,
            essid,
            access_point_nonce: None,
            station_nonce: None,
            eapol: None,
            message_pair: None,
            mobility_domain: None,
            r0_key_holder: None,
            r1_key_holder: None,
        }
    }

    fn is_eapol(&self) -> bool {
        matches!(self.kind, KIND_EAPOL | KIND_FT_EAPOL)
    }

    /// The nonce of the frame's receiver. hashcat stores only this one and
    /// reads the sender's from the frame.
    fn peer_nonce(&self) -> Option<[u8; 32]> {
        let frame = self.eapol.as_deref()?;
        let (sender, peer) = if sent_by_access_point(frame) {
            (self.access_point_nonce?, self.station_nonce?)
        } else {
            (self.station_nonce?, self.access_point_nonce?)
        };
        (frame_nonce(frame)? == sender).then_some(peer)
    }

    /// The ESSID as John reads it: a C string inside a line split at colons.
    fn john_essid(&self) -> Option<&str> {
        std::str::from_utf8(&self.essid)
            .ok()
            .filter(|essid| !essid.contains(|c: char| c == ':' || c.is_control()))
    }

    fn john_fits(&self) -> bool {
        match (self.kind, self.eapol.as_deref()) {
            (KIND_PMKID, _) => {
                !self.essid.is_empty()
                    && !self.essid.contains(&0)
                    && self
                        .message_pair
                        .is_none_or(|flags| flags & PMKID_SHA256 == 0)
            }
            (KIND_EAPOL, Some(frame)) => {
                frame.len() <= HCCAP_EAPOL
                    && (1..=3).contains(&key_version(frame))
                    && self.john_essid().is_some()
            }
            _ => false,
        }
    }

    fn hccap(&self) -> Vec<u8> {
        let frame = self.eapol.as_deref().unwrap_or_default();
        let mut hccap = Vec::with_capacity(HCCAP_LEN);
        hccap.extend_from_slice(&self.access_point);
        hccap.extend_from_slice(&self.station);
        hccap.extend_from_slice(&self.station_nonce.unwrap_or_default());
        hccap.extend_from_slice(&self.access_point_nonce.unwrap_or_default());
        hccap.extend_from_slice(frame);
        hccap.resize(HCCAP_LEN - 24, 0);
        hccap.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        hccap.extend_from_slice(&u32::from(key_version(frame)).to_le_bytes());
        hccap.extend_from_slice(&self.digest);
        hccap
    }

    fn render_hashcat(&self) -> String {
        let mut line = format!(
            "WPA*{:02x}*{}*{}*{}*{}*{}*{}*",
            self.kind,
            crate::format::hex(self.digest),
            crate::format::hex(self.access_point),
            crate::format::hex(self.station),
            crate::format::hex(&self.essid),
            self.peer_nonce()
                .map(crate::format::hex)
                .unwrap_or_default(),
            self.eapol
                .as_deref()
                .map(crate::format::hex)
                .unwrap_or_default(),
        );
        let message_pair = self.message_pair.or_else(|| {
            let frame = self.eapol.as_deref()?;
            Some(REPLAY_UNCHECKED | if sent_by_access_point(frame) { 3 } else { 0 })
        });
        if let Some(flags) = message_pair {
            line.push_str(&format!("{flags:02x}"));
        }
        if let (Some(domain), Some(r0), Some(r1)) = (
            self.mobility_domain,
            &self.r0_key_holder,
            &self.r1_key_holder,
        ) {
            line.push_str(&format!(
                "*{}*{}*{}",
                crate::format::hex(domain),
                crate::format::hex(r0),
                crate::format::hex(r1)
            ));
        }
        line
    }
}

/// hashcat needs the sender's nonce to be the one in the frame. John has no
/// fast-transition or HMAC-SHA256 PMKID records and a smaller frame buffer.
pub fn wpa_pmkid_modes(value: &WpaPmkid) -> Vec<Mode> {
    let mut modes = Vec::new();
    if !value.is_eapol() || value.peer_nonce().is_some() {
        modes.extend([Mode::Hashcat(22000), Mode::Hashcat(22001)]);
    }
    if value.john_fits() {
        modes.extend([Mode::John("wpapsk"), Mode::John("wpapsk-pmk")]);
    }
    modes
}

fn bytes_up_to(
    (text, base): (&str, usize),
    max: usize,
    field: &str,
) -> Result<Vec<u8>, ParseError> {
    parse::check_text_length(text, base, 2 * max, field)?;
    parse::decode_hex(text, base)
}

fn parse_hashcat(input: &str) -> Result<WpaPmkid, ParseError> {
    parse::strip_prefix(input, "WPA*", 0)?;
    let count = if input.matches('*').count() == 11 {
        12
    } else {
        9
    };
    let fields = parse::split_fields(input, '*', count)?;
    let kind = parse::decode_hex_field::<1>(fields[1].0, fields[1].1, "record type")?[0];
    if !(KIND_PMKID..=KIND_FT_EAPOL).contains(&kind) {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            fields[1].1,
            "WPA record type must be 01, 02, 03 or 04",
        ));
    }
    let fast_transition = matches!(kind, KIND_FT_PMKID | KIND_FT_EAPOL);
    if fast_transition != (count == 12) {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            input.len(),
            "only types 03 and 04 carry the three fast-transition fields",
        ));
    }

    let mut value = WpaPmkid {
        kind,
        ..WpaPmkid::from_pmkid(
            parse::decode_hex_field(fields[2].0, fields[2].1, "PMKID or MIC")?,
            parse::decode_hex_field(fields[3].0, fields[3].1, "access point")?,
            parse::decode_hex_field(fields[4].0, fields[4].1, "station")?,
            bytes_up_to(fields[5], MAX_ESSID, "ESSID")?,
        )
    };

    if value.is_eapol() {
        let peer = parse::decode_hex_field(fields[6].0, fields[6].1, "nonce")?;
        let frame = bytes_up_to(fields[7], MAX_EAPOL, "EAPOL frame")?;
        check_frame(&frame, fields[7].1)?;
        if kind == KIND_FT_EAPOL && key_version(&frame) & 3 != 3 {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                fields[7].1,
                "fast-transition EAPOL frames use key version 3",
            ));
        }
        let sender = frame_nonce(&frame).expect("the frame length is checked");
        let (access_point, station) = if sent_by_access_point(&frame) {
            (sender, peer)
        } else {
            (peer, sender)
        };
        value.access_point_nonce = Some(access_point);
        value.station_nonce = Some(station);
        value.eapol = Some(frame);
    } else if let Some(field) = fields[6..8].iter().find(|field| !field.0.is_empty()) {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            field.1,
            "PMKID records have no nonce or EAPOL frame",
        ));
    }
    if value.is_eapol() || !fields[8].0.is_empty() {
        value.message_pair =
            Some(parse::decode_hex_field::<1>(fields[8].0, fields[8].1, "message pair")?[0]);
    }
    if fast_transition {
        value.mobility_domain = Some(parse::decode_hex_field(
            fields[9].0,
            fields[9].1,
            "mobility domain",
        )?);
        value.r0_key_holder = Some(bytes_up_to(fields[10], MAX_KEY_HOLDER, "R0 key holder")?);
        value.r1_key_holder = Some(bytes_up_to(fields[11], MAX_KEY_HOLDER, "R1 key holder")?);
    }
    Ok(value)
}

fn check_frame(frame: &[u8], offset: usize) -> Result<(), ParseError> {
    if frame.len() < MIN_EAPOL {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            format!("EAPOL frame must be at least {MIN_EAPOL} bytes"),
        ));
    }
    if key_version(frame) & 3 == 0 {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            offset,
            "EAPOL key version must be 1, 2 or 3",
        ));
    }
    Ok(())
}

fn parse_john_pmkid(input: &str) -> Result<WpaPmkid, ParseError> {
    let fields = parse::split_fields(input, '*', 4)?;
    let essid = bytes_up_to(fields[3], MAX_ESSID, "ESSID")?;
    if essid.is_empty() {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            fields[3].1,
            "ESSID is empty",
        ));
    }
    Ok(WpaPmkid::from_pmkid(
        parse::decode_hex_field(fields[0].0, fields[0].1, "PMKID")?,
        parse::decode_hex_field(fields[1].0, fields[1].1, "access point")?,
        parse::decode_hex_field(fields[2].0, fields[2].1, "station")?,
        essid,
    ))
}

fn parse_john_eapol(rest: &str) -> Result<WpaPmkid, ParseError> {
    let base = JOHN_TAG.len();
    let Some((essid, text)) = rest.rsplit_once('#') else {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            base,
            "missing `#` after the ESSID",
        ));
    };
    parse::check_text_length(essid, base, MAX_ESSID, "ESSID")?;
    let base = base + essid.len() + 1;
    if text.len() != HCCAP_TEXT_LEN {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            base,
            format!("handshake must be {HCCAP_TEXT_LEN} characters"),
        ));
    }
    let hccap = CRYPT_BASE64.decode(text).map_err(|_| {
        parse::error(
            ParseErrorKind::InvalidBase64,
            base,
            "invalid crypt base64 in the handshake",
        )
    })?;

    let (access_point, rest) = take::<6>(&hccap);
    let (station, rest) = take::<6>(rest);
    let (station_nonce, rest) = take::<32>(rest);
    let (access_point_nonce, rest) = take::<32>(rest);
    let (buffer, rest) = take::<HCCAP_EAPOL>(rest);
    let (length, rest) = take::<4>(rest);
    let (version, rest) = take::<4>(rest);
    let (digest, _) = take::<16>(rest);

    let frame = usize::try_from(u32::from_le_bytes(length))
        .ok()
        .and_then(|length| buffer.get(..length))
        .ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidLength,
                base,
                format!("EAPOL frame must be at most {HCCAP_EAPOL} bytes"),
            )
        })?;
    check_frame(frame, base)?;
    if key_version(frame) > 3 {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            base,
            "EAPOL key version must be 1, 2 or 3",
        ));
    }
    if u32::from_le_bytes(version) != u32::from(key_version(frame)) {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            base,
            "key version differs from the EAPOL frame's",
        ));
    }

    Ok(WpaPmkid {
        kind: KIND_EAPOL,
        access_point_nonce: Some(access_point_nonce),
        station_nonce: Some(station_nonce),
        eapol: Some(frame.to_vec()),
        ..WpaPmkid::from_pmkid(digest, access_point, station, essid.as_bytes().to_vec())
    })
}

fn take<const N: usize>(bytes: &[u8]) -> ([u8; N], &[u8]) {
    let (head, rest) = bytes
        .split_first_chunk::<N>()
        .expect("the handshake length is checked");
    (*head, rest)
}

impl Parse for WpaPmkid {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some(rest) = input.strip_prefix(JOHN_TAG) {
            parse_john_eapol(rest)
        } else if input.as_bytes().get(32) == Some(&b'*') {
            parse_john_pmkid(input)
        } else {
            parse_hashcat(input)
        }
    }
}

impl Render for WpaPmkid {
    fn render_value(&self, opts: &RenderOptions) -> String {
        if opts.tool == crate::Tool::Hashcat || !self.john_fits() {
            return self.render_hashcat();
        }
        match self.john_essid() {
            Some(essid) if self.is_eapol() => {
                format!("{JOHN_TAG}{essid}#{}", CRYPT_BASE64.encode(self.hccap()))
            }
            _ => format!(
                "{}*{}*{}*{}",
                crate::format::hex(self.digest),
                crate::format::hex(self.access_point),
                crate::format::hex(self.station),
                crate::format::hex(&self.essid)
            ),
        }
    }
}
