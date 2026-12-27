//! SNMPv3 authentication, rendered as
//! `$SNMPv3$<algorithm>$<packet>$<message>$<engine ID>$<digest>`.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// Authenticated SNMPv3 message.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SNMPv3 HMAC",
    slug = "snmpv3",
    hashcat = [25000, 25100, 25200, 26700, 26800, 26900, 27300],
    john = ["SNMP"],
    modes_fn = snmpv3_modes,
)]
pub struct Snmpv3 {
    /// Digest: 0 (MD5 or SHA1), 1 (MD5), 2 (SHA1), 3 (SHA224), 4 (SHA256), 5 (SHA384) or 6 (SHA512)
    #[field(role = other, encoding = decimal)]
    pub algorithm: u8,

    /// Packet number in the capture
    #[field(role = other, encoding = decimal)]
    pub packet_number: u32,

    /// Whole message with the digest zeroed (at most 1500 bytes)
    #[field(role = salt, encoding = hex)]
    pub message: Vec<u8>,

    /// Authoritative engine ID (5 to 32 bytes)
    #[field(role = salt, encoding = hex)]
    pub engine_id: Vec<u8>,

    /// Truncated HMAC (12 to 48 bytes)
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

const TAG: &str = "$SNMPv3$";
const MODES: [u32; 7] = [25000, 25100, 25200, 26700, 26800, 26900, 27300];
const DIGEST_LENS: [usize; 7] = [12, 12, 12, 16, 24, 32, 48];
const JOHN_MAX_ALGORITHM: u8 = 2;
const MAX_MESSAGE: usize = 1500;
const HASHCAT_MAX_PACKET: u32 = 99_999_999;

fn snmpv3_modes(value: &Snmpv3) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.packet_number <= HASHCAT_MAX_PACKET {
        modes.push(Mode::Hashcat(MODES[usize::from(value.algorithm)]));
    }
    if value.algorithm <= JOHN_MAX_ALGORITHM {
        modes.extend(Snmpv3::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for Snmpv3 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let algorithm = fields.decimal_max("algorithm", MODES.len() as u32 - 1)? as u8;
        let digest_len = DIGEST_LENS[usize::from(algorithm)];
        let packet_number = fields.decimal("packet number")?;
        let message = fields.hex("message", MAX_MESSAGE)?;
        let engine_id = fields.hex("engine ID", 32)?;
        if engine_id.len() < 5 {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "engine ID must be 5 to 32 bytes",
            ));
        }
        let value = Self {
            algorithm,
            packet_number,
            message,
            engine_id,
            digest: fields.hex_of_length("digest", digest_len, digest_len)?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Snmpv3 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}${}",
            self.algorithm,
            self.packet_number,
            crate::format::hex(&self.message),
            crate::format::hex(&self.engine_id),
            crate::format::hex(&self.digest)
        )
    }
}
