//! NetNTLMv2, rendered as `user::domain:challenge:nt_proof:blob`.

use crate::parse;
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
/// An LMv2 response is the NTLMv2 computation over an 8-byte client challenge.
const LMV2_BLOB: usize = 8;
const MAX_USERNAME: usize = 60;
const MAX_DOMAIN: usize = 45;

/// LMv2 responses are John's netlmv2; John's NTLMv2 formats need a longer
/// blob. hashcat reads both, within its user and domain limits. Both tools end
/// a field at `:`, and John's `$NETLMv2$` identity also ends at `$`, so an
/// identity holding a separator is not offered to that tool.
pub fn netntlmv2_modes(value: &NetNtlmV2) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if value.username.len() <= MAX_USERNAME
        && value.domain.len() <= MAX_DOMAIN
        && !value.username.contains(':')
        && !value.domain.contains(':')
    {
        modes.extend([crate::Mode::Hashcat(5600), crate::Mode::Hashcat(27100)]);
    }
    if value.blob.len() == LMV2_BLOB {
        if !value.identity().contains(['$', ':']) {
            modes.push(crate::Mode::John("netlmv2"));
        }
    } else {
        modes.extend([
            crate::Mode::John("netntlmv2"),
            crate::Mode::John("ntlmv2-opencl"),
        ]);
    }
    modes
}

impl NetNtlmV2 {
    /// What both tools hash: the uppercased user name, then the domain.
    fn identity(&self) -> String {
        format!("{}{}", self.username.to_ascii_uppercase(), self.domain)
    }
}

fn parse_lmv2(input: &str) -> Result<NetNtlmV2, ParseError> {
    let rest = &input[LMV2_TAG.len()..];
    let fields = parse::split_fields(rest, '$', 4)?;
    let field = |index: usize| (fields[index].0, LMV2_TAG.len() + fields[index].1);
    let (identity, identity_offset) = field(0);
    if identity.len() > MAX_USERNAME + MAX_DOMAIN || identity.bytes().any(|byte| byte < 0x20) {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            identity_offset,
            "the LMv2 identity is at most 105 printable bytes",
        ));
    }
    if let Some(colon) = identity.find(':') {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            identity_offset + colon,
            "John splits an LMv2 line at `:`, so the identity cannot contain one",
        ));
    }
    let (challenge, proof, client) = (field(1), field(2), field(3));
    Ok(NetNtlmV2 {
        username: String::new(),
        domain: identity.to_owned(),
        challenge: parse::decode_hex_field::<8>(challenge.0, challenge.1, "challenge")?,
        nt_proof: parse::decode_hex_field::<16>(proof.0, proof.1, "LMv2 response")?,
        blob: parse::decode_hex_field::<LMV2_BLOB>(client.0, client.1, "client challenge")?
            .to_vec(),
    })
}

impl Parse for NetNtlmV2 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if input.starts_with(LMV2_TAG) {
            return parse_lmv2(input);
        }

        let fields = parse::split_fields(input, ':', 6)?;
        let username = fields[0].0;
        let domain = fields[2].0;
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
        if opts.tool == crate::Tool::John && self.blob.len() == LMV2_BLOB {
            return format!(
                "{LMV2_TAG}{}${}${}${}",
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
