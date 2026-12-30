//! NetNTLMv1, rendered as `user::domain:lm_response:nt_response:challenge`.
//! John's `$NETNTLM$`, `$NETLM$` and `$NETHALFLM$` lines, which name no user,
//! are read too.

use crate::parse::{self, FieldReader};
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// NetNTLMv1 challenge-response, including LM-only and ESS exchanges.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "NetNTLMv1",
    slug = "netntlmv1",
    hashcat = [5500, 27000],
    john = ["netntlm", "netntlm-naive", "netlm", "nethalflm"],
    modes_fn = netntlmv1_modes,
)]
pub struct NetNtlmV1 {
    /// User name (may be empty)
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Domain or workgroup
    #[field(role = other, encoding = ascii)]
    pub domain: String,

    /// LM response (empty for NT-only; client challenge and zeros for ESS)
    #[field(role = ciphertext, encoding = hex)]
    pub lm_response: Vec<u8>,

    /// NT response (absent for LM-only exchanges)
    #[field(role = ciphertext, encoding = hex)]
    pub nt_response: Option<[u8; 24]>,

    /// 8-byte server challenge
    #[field(role = ciphertext, encoding = hex)]
    pub challenge: [u8; 8],
}

const NETNTLM_TAG: &str = "$NETNTLM$";
const LM_TAGS: [&str; 2] = ["$NETLM$", "$NETHALFLM$"];

impl NetNtlmV1 {
    /// ESS puts the client challenge in the LM field and pads it with zeros.
    pub fn is_ess(&self) -> bool {
        self.lm_response.len() == 24 && self.lm_response[8..].iter().all(|&b| b == 0)
    }

    /// John's loaders take a response ending in this blob for misplaced NTLMv2.
    fn nt_looks_like_v2(&self) -> bool {
        self.nt_response
            .is_some_and(|nt| nt[16..] == [1, 1, 0, 0, 0, 0, 0, 0])
    }

    /// The LM response that John's netlm and nethalflm attack, when there is one.
    fn lm_attackable(&self) -> bool {
        self.lm_response.len() == 24
            && !self.is_ess()
            && self.nt_response.as_ref().map(|nt| &nt[..]) != Some(&self.lm_response[..])
            && !self.nt_looks_like_v2()
    }
}

/// Longest names hashcat reads, in bytes.
const HASHCAT_MAX_USERNAME: usize = 60;
const HASHCAT_MAX_DOMAIN: usize = 45;

/// hashcat and John's NTLM formats crack the NT response; netlm and nethalflm
/// crack the LM response, which ESS replaces with the client challenge. The
/// names take no part in the response, but both tools split the line at `:`.
pub fn netntlmv1_modes(value: &NetNtlmV1) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.username.contains(':') || value.domain.contains(':') {
        return modes;
    }
    if value.nt_response.is_some() {
        if value.username.len() <= HASHCAT_MAX_USERNAME && value.domain.len() <= HASHCAT_MAX_DOMAIN
        {
            modes.extend([Mode::Hashcat(5500), Mode::Hashcat(27000)]);
        }
        if !value.nt_looks_like_v2() {
            modes.extend([Mode::John("netntlm"), Mode::John("netntlm-naive")]);
        }
    }
    if value.lm_attackable() {
        modes.extend([Mode::John("netlm"), Mode::John("nethalflm")]);
    }
    modes
}

/// Parses `$NETNTLM$<challenge>$<nt response>`. An ESS challenge holds the
/// client challenge after the server's.
fn parse_nt_only(input: &str) -> Result<NetNtlmV1, ParseError> {
    let mut fields = FieldReader::new(input, NETNTLM_TAG, '$')?;
    let challenge = fields.hex("challenge", 16)?;
    let (server, client) = match challenge.split_first_chunk::<8>() {
        Some((server, client)) if matches!(client.len(), 0 | 8) => (*server, client),
        _ => {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "the challenge must be 8 bytes, or 16 with the client challenge",
            ));
        }
    };
    let mut lm_response = client.to_vec();
    if !lm_response.is_empty() {
        lm_response.resize(24, 0);
    }
    let value = NetNtlmV1 {
        username: String::new(),
        domain: String::new(),
        lm_response,
        nt_response: Some(fields.hex_array("NT response")?),
        challenge: server,
    };
    fields.finish()?;
    Ok(value)
}

/// Parses `$NETLM$<challenge>$<lm response>`.
fn parse_lm_only(input: &str, tag: &str) -> Result<NetNtlmV1, ParseError> {
    let mut fields = FieldReader::new(input, tag, '$')?;
    let challenge = fields.hex_array("challenge")?;
    let lm_response: [u8; 24] = fields.hex_array("LM response")?;
    let value = NetNtlmV1 {
        username: String::new(),
        domain: String::new(),
        lm_response: lm_response.to_vec(),
        nt_response: None,
        challenge,
    };
    if value.is_ess() {
        return Err(fields.error(
            ParseErrorKind::Unsupported,
            "the LM response is the client challenge of an ESS exchange",
        ));
    }
    fields.finish()?;
    Ok(value)
}

impl Parse for NetNtlmV1 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if input.starts_with(NETNTLM_TAG) {
            return parse_nt_only(input);
        }
        if let Some(tag) = LM_TAGS.into_iter().find(|tag| input.starts_with(tag)) {
            return parse_lm_only(input, tag);
        }

        let fields = parse::split_fields(input, ':', 6)?;
        let username = fields[0].0;
        let domain = fields[2].0;
        let lm = fields[3];
        let nt = fields[4];
        let challenge = fields[5];

        if !fields[1].0.is_empty() {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                fields[1].1,
                "the NetNTLM separator must be `::`",
            ));
        }

        parse::check_hex(lm.0, lm.1, "LM response")?;
        if !lm.0.is_empty() && lm.0.len() != 48 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                lm.1,
                "LM response must be empty or 48 hexadecimal digits",
            ));
        }
        if lm.0.is_empty() && nt.0.is_empty() {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                nt.1,
                "an LM or NT response is required",
            ));
        }
        let nt_response = if nt.0.is_empty() {
            None
        } else {
            Some(parse::decode_hex_field::<24>(nt.0, nt.1, "NT response")?)
        };

        Ok(Self {
            username: username.to_owned(),
            domain: domain.to_owned(),
            lm_response: parse::decode_hex(lm.0, lm.1)?,
            nt_response,
            challenge: parse::decode_hex_field::<8>(challenge.0, challenge.1, "challenge")?,
        })
    }
}

impl Render for NetNtlmV1 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{}::{}:{}:{}:{}",
            self.username,
            self.domain,
            crate::format::hex(&self.lm_response),
            self.nt_response.map(crate::format::hex).unwrap_or_default(),
            crate::format::hex(self.challenge)
        )
    }
}
