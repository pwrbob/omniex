//! DNSSEC NSEC3, rendered as `<base32hex digest>:.<zone>:<hex salt>:<iterations>`,
//! or for John as `$NSEC3$<iterations>$<hex salt>$<hex digest>$<zone>.`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// DNSSEC NSEC3 hashes: SHA-1 of a name's first label, its zone and the
/// salt, iterated over the digest and the salt.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "DNSSEC (NSEC3)",
    slug = "nsec3",
    hashcat = [8300],
    john = ["nsec3"],
)]
pub struct Nsec3 {
    /// 20-byte SHA-1 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],

    /// Zone (without the final dot; empty for the root)
    #[field(role = other, encoding = ascii)]
    pub zone: String,

    /// Salt (at most 255 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u16,
}

const JOHN_TAG: &str = "$NSEC3$";
const BASE32HEX: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
/// RFC 1035 2.3.4 holds a name to 255 bytes; a zone leaves room for a label.
const MAX_ZONE: usize = 253;
const MAX_LABEL: usize = 63;
const MAX_SALT: usize = 255;

fn base32hex(digest: &[u8; 20]) -> String {
    let mut out = String::with_capacity(32);
    for chunk in digest.chunks(5) {
        let bits = chunk
            .iter()
            .fold(0u64, |bits, byte| (bits << 8) | u64::from(*byte));
        for shift in (0..8).rev() {
            out.push(char::from(BASE32HEX[((bits >> (shift * 5)) & 31) as usize]));
        }
    }
    out
}

fn decode_base32hex(text: &str, offset: usize) -> Result<[u8; 20], ParseError> {
    if text.len() != 32 {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            "NSEC3 digests are 32 base32hex characters",
        ));
    }
    let mut digest = [0; 20];
    for (index, chunk) in text.as_bytes().chunks(8).enumerate() {
        let mut bits = 0u64;
        for (position, byte) in chunk.iter().enumerate() {
            let value = BASE32HEX
                .iter()
                .position(|digit| *digit == byte.to_ascii_lowercase())
                .ok_or_else(|| {
                    parse::error(
                        ParseErrorKind::InvalidCharacter,
                        offset + index * 8 + position,
                        "invalid base32hex character",
                    )
                })?;
            bits = (bits << 5) | value as u64;
        }
        digest[index * 5..index * 5 + 5].copy_from_slice(&bits.to_be_bytes()[3..]);
    }
    Ok(digest)
}

fn zone(text: &str, offset: usize) -> Result<String, ParseError> {
    if text.len() > MAX_ZONE {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            "NSEC3 zones are at most 253 bytes",
        ));
    }
    if text.is_empty() {
        return Ok(String::new());
    }
    let mut start = 0;
    for label in text.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                offset + start,
                "DNS labels are 1 to 63 bytes",
            ));
        }
        if let Some(index) = label
            .bytes()
            .position(|byte| !byte.is_ascii_graphic() || matches!(byte, b':' | b'$'))
        {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                offset + start + index,
                "invalid character in an NSEC3 zone",
            ));
        }
        start += label.len() + 1;
    }
    Ok(text.to_owned())
}

fn salt(text: &str, offset: usize) -> Result<Vec<u8>, ParseError> {
    let salt = parse::decode_hex(text, offset)?;
    if salt.len() > MAX_SALT {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            "NSEC3 salts are at most 255 bytes",
        ));
    }
    Ok(salt)
}

fn iterations(text: &str, offset: usize, max_digits: usize) -> Result<u16, ParseError> {
    if text.is_empty() || text.len() > max_digits || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            offset,
            "invalid NSEC3 iteration count",
        ));
    }
    text.parse::<u16>().map_err(|_| {
        parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            "NSEC3 iteration counts are at most 65535",
        )
    })
}

fn lower_hex(text: &str, offset: usize) -> Result<(), ParseError> {
    match text
        .bytes()
        .position(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Some(index) => Err(parse::error(
            ParseErrorKind::InvalidHex,
            offset + index,
            "John's NSEC3 fields are lower-case hex",
        )),
        None => Ok(()),
    }
}

fn parse_john(input: &str) -> Result<Nsec3, ParseError> {
    let rest = &input[JOHN_TAG.len()..];
    let mut offset = JOHN_TAG.len();
    let mut fields = Vec::with_capacity(4);
    for field in rest.splitn(4, '$') {
        fields.push((field, offset));
        offset += field.len() + 1;
    }
    if fields.len() != 4 {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            input.len(),
            "expected `$NSEC3$<iterations>$<salt>$<digest>$<zone>`",
        ));
    }
    let (count, salt_text, digest, zone_text) = (fields[0], fields[1], fields[2], fields[3]);
    lower_hex(salt_text.0, salt_text.1)?;
    lower_hex(digest.0, digest.1)?;
    let Some(zone_text_body) = zone_text.0.strip_suffix('.') else {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            input.len(),
            "John's NSEC3 zone ends with `.`",
        ));
    };
    Ok(Nsec3 {
        iterations: iterations(count.0, count.1, 5)?,
        salt: salt(salt_text.0, salt_text.1)?,
        digest: parse::decode_hex_field::<20>(digest.0, digest.1, "digest")?,
        zone: zone(zone_text_body, zone_text.1)?,
    })
}

impl Parse for Nsec3 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if input.starts_with(JOHN_TAG) {
            return parse_john(input);
        }
        let fields = parse::split_fields(input, ':', 4)?;
        let (domain, domain_offset) = fields[1];
        let zone_text = match domain.strip_prefix('.') {
            Some(zone) => zone,
            None if domain.is_empty() => "",
            None => {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    domain_offset,
                    "hashcat's NSEC3 domain starts with `.`",
                ));
            }
        };
        if domain == "." {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                domain_offset,
                "hashcat writes the root zone as an empty domain",
            ));
        }
        Ok(Self {
            digest: decode_base32hex(fields[0].0, 0)?,
            zone: zone(zone_text, domain_offset + 1)?,
            salt: salt(fields[2].0, fields[2].1)?,
            iterations: iterations(fields[3].0, fields[3].1, 6)?,
        })
    }
}

impl Render for Nsec3 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let salt = crate::format::hex(&self.salt);
        if opts.tool == crate::Tool::John {
            return format!(
                "{JOHN_TAG}{}${salt}${}${}.",
                self.iterations,
                crate::format::hex(self.digest),
                self.zone
            );
        }
        let domain = if self.zone.is_empty() {
            String::new()
        } else {
            format!(".{}", self.zone)
        };
        format!(
            "{}:{domain}:{salt}:{}",
            base32hex(&self.digest),
            self.iterations
        )
    }
}
