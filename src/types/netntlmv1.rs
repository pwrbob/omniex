//! NetNTLMv1, rendered as `user::domain:lm_response:nt_response:challenge`.

use crate::parse;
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
    /// User name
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

/// hashcat and John's NTLM formats crack the NT response; netlm and nethalflm
/// crack the LM response, which ESS replaces with the client challenge.
pub fn netntlmv1_modes(value: &NetNtlmV1) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.nt_response.is_some() {
        modes.extend([Mode::Hashcat(5500), Mode::Hashcat(27000)]);
        if !value.nt_looks_like_v2() {
            modes.extend([Mode::John("netntlm"), Mode::John("netntlm-naive")]);
        }
    }
    if value.lm_attackable() {
        modes.extend([Mode::John("netlm"), Mode::John("nethalflm")]);
    }
    modes
}

impl Parse for NetNtlmV1 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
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

        parse::check_text_length(username, fields[0].1, 60, "username")?;
        parse::check_text_length(domain, fields[2].1, 45, "domain")?;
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
