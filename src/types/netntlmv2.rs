//! NetNTLMv2, rendered as `user::domain:challenge:nt_proof:blob`.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// NetNTLMv2 challenge-response.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "NetNTLMv2",
    slug = "netntlmv2",
    hashcat = [5600, 27100],
    john = ["netntlmv2", "ntlmv2-opencl", "netlmv2"],
    modes_fn = netntlmv2_modes,
)]
pub struct NetNtlmV2 {
    /// User name (empty when only the combined identity is known)
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Domain or workgroup (or the uppercased user name and domain together)
    #[field(role = other, encoding = ascii)]
    pub domain: String,

    /// 8-byte server challenge
    #[field(role = ciphertext, encoding = hex)]
    pub challenge: [u8; 8],

    /// 16-byte NT proof string
    #[field(role = ciphertext, encoding = hex)]
    pub nt_proof: [u8; 16],

    /// NTLMv2 client blob (the 8-byte client challenge for LMv2)
    #[field(role = salt, encoding = hex)]
    pub blob: Vec<u8>,
}

const LMV2_TAG: &str = "$NETLMv2$";
const TAG: &str = "$NETNTLMv2$";
/// An LMv2 response is the NTLMv2 computation over an 8-byte client challenge.
const LMV2_BLOB: usize = 8;
/// Blob sizes John's NTLMv2 formats read.
const JOHN_BLOB: std::ops::RangeInclusive<usize> = 14..=512;
const HASHCAT_MAX_BLOB: usize = 512;
const MAX_USERNAME: usize = 60;
const MAX_DOMAIN: usize = 45;

/// LMv2 responses are John's netlmv2; John's NTLMv2 formats need a longer
/// blob. hashcat reads both, within its user and domain limits; it widens the
/// identity to UTF-16 byte by byte, which is right only for ASCII. Both tools
/// end a field at `:`, and John also ends the identity at `$`, so an identity
/// holding a separator is not offered to that tool.
pub fn netntlmv2_modes(value: &NetNtlmV2) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if value.username.len() <= MAX_USERNAME
        && value.domain.len() <= MAX_DOMAIN
        && (1..=HASHCAT_MAX_BLOB).contains(&value.blob.len())
        && value.username.is_ascii()
        && value.domain.is_ascii()
        && !value.username.contains(':')
        && !value.domain.contains(':')
    {
        modes.extend([crate::Mode::Hashcat(5600), crate::Mode::Hashcat(27100)]);
    }
    let identity = value.identity();
    // Upper case may take more bytes than the name had.
    if identity.len() <= MAX_USERNAME + MAX_DOMAIN && !identity.contains(['$', ':']) {
        if value.blob.len() == LMV2_BLOB {
            modes.push(crate::Mode::John("netlmv2"));
        } else if JOHN_BLOB.contains(&value.blob.len()) {
            modes.extend([
                crate::Mode::John("netntlmv2"),
                crate::Mode::John("ntlmv2-opencl"),
            ]);
        }
    }
    modes
}

impl NetNtlmV2 {
    /// What both tools hash: the uppercased user name, then the domain.
    fn identity(&self) -> String {
        let username: String = self.username.chars().map(uppercase).collect();
        format!("{username}{}", self.domain)
    }
}

/// Windows upcases each character on its own, so `ß` stays as it is.
fn uppercase(character: char) -> char {
    let mut upper = character.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(upper), None) => upper,
        _ => character,
    }
}

/// Parses `<tag><identity>$<challenge>$<proof>$<blob>`, John's form, which
/// joins the uppercased user name and the domain.
fn parse_tagged(input: &str, tag: &str) -> Result<NetNtlmV2, ParseError> {
    let mut fields = FieldReader::new(input, tag, '$')?;
    let identity = fields.text("identity")?;
    if identity.len() > MAX_USERNAME + MAX_DOMAIN || identity.bytes().any(|byte| byte < 0x20) {
        return Err(fields.error(
            ParseErrorKind::InvalidLength,
            "the user name and domain are at most 105 printable bytes",
        ));
    }
    if let Some(colon) = identity.find(':') {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            fields.offset() + colon,
            "John splits the line at `:`, so the user name and domain cannot contain one",
        ));
    }
    let challenge = fields.hex_array("challenge")?;
    let nt_proof = fields.hex_array("response")?;
    let blob = fields.hex("client challenge", *JOHN_BLOB.end())?;
    let fits = if tag == LMV2_TAG {
        blob.len() == LMV2_BLOB
    } else {
        JOHN_BLOB.contains(&blob.len())
    };
    if !fits {
        return Err(fields.error(
            ParseErrorKind::InvalidLength,
            "the client challenge is 8 bytes for LMv2 and 14 to 512 for NTLMv2",
        ));
    }
    let value = NetNtlmV2 {
        username: String::new(),
        domain: identity.to_owned(),
        challenge,
        nt_proof,
        blob,
    };
    fields.finish()?;
    Ok(value)
}

impl Parse for NetNtlmV2 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some(tag) = [LMV2_TAG, TAG]
            .into_iter()
            .find(|tag| input.starts_with(tag))
        {
            return parse_tagged(input, tag);
        }

        let fields = parse::split_fields(input, ':', 6)?;
        let (mut username, mut domain) = (fields[0].0, fields[2].0);
        if domain.is_empty()
            && let Some((prefix, name)) = username.split_once('\\')
        {
            (username, domain) = (name, prefix);
        }
        let challenge = fields[3];
        let proof = fields[4];
        let blob = fields[5];

        if !fields[1].0.is_empty() {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                fields[1].1,
                "the NetNTLM separator must be `::`",
            ));
        }

        parse::check_text_length(username, fields[0].1, 60, "username")?;
        parse::check_text_length(domain, fields[2].1, 45, "domain")?;
        parse::check_hex_length(challenge.0, challenge.1, 16, "challenge")?;
        parse::check_hex_length(proof.0, proof.1, 32, "proof")?;
        parse::check_hex(blob.0, blob.1, "blob")?;
        if blob.0.is_empty() || blob.0.len() > 1024 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                blob.1,
                "blob must contain between 1 and 512 bytes",
            ));
        }

        Ok(Self {
            username: username.to_owned(),
            domain: domain.to_owned(),
            challenge: parse::decode_hex_field::<8>(challenge.0, challenge.1, "challenge")?,
            nt_proof: parse::decode_hex_field::<16>(proof.0, proof.1, "NT proof")?,
            blob: parse::decode_hex(blob.0, blob.1)?,
        })
    }
}

impl Render for NetNtlmV2 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let lmv2 = self.blob.len() == LMV2_BLOB;
        // John splits a plain line at a backslash in the user name, but a
        // client that sent one there hashed it as part of the name.
        if opts.tool == crate::Tool::John
            && (lmv2 || self.username.is_empty() || self.username.contains('\\'))
        {
            let tag = if lmv2 { LMV2_TAG } else { TAG };
            return format!(
                "{tag}{}${}${}${}",
                self.identity(),
                crate::format::hex(self.challenge),
                crate::format::hex(self.nt_proof),
                crate::format::hex(&self.blob)
            );
        }
        format!(
            "{}::{}:{}:{}:{}",
            self.username,
            self.domain,
            crate::format::hex(self.challenge),
            crate::format::hex(self.nt_proof),
            crate::format::hex(&self.blob)
        )
    }
}
