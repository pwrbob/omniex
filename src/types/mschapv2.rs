//! MSCHAPv2, rendered as `user:::server_challenge:nt_response:peer_challenge`,
//! or as `$MSCHAPv2$<challenge hash>$<nt_response>$$` when only the hash of the
//! challenges and the user name is known.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// MSCHAPv2 challenge-response.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "MSCHAPv2",
    slug = "mschapv2",
    hashcat = [],
    john = ["mschapv2-naive", "MSCHAPv2"],
)]
pub struct Mschapv2 {
    /// Domain (if recorded; not part of the challenge hash)
    #[field(role = other, encoding = ascii)]
    pub domain: Option<String>,

    /// User name without the domain
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// 16-byte server (authenticator) challenge (if recorded)
    #[field(role = salt, encoding = hex)]
    pub server_challenge: Option<[u8; 16]>,

    /// NT response
    #[field(role = ciphertext, encoding = hex)]
    pub nt_response: [u8; 24],

    /// 16-byte peer (client) challenge (if recorded)
    #[field(role = salt, encoding = hex)]
    pub peer_challenge: Option<[u8; 16]>,

    /// 8-byte challenge hash (if recorded instead of the challenges)
    #[field(role = salt, encoding = hex)]
    pub challenge_hash: Option<[u8; 8]>,
}

const TAG: &str = "$MSCHAPv2$";

impl Mschapv2 {
    /// Longest user name John's MSCHAPv2 formats load.
    pub(crate) const MAX_USERNAME: usize = 256;

    /// Splits `DOMAIN\user` at the first backslash, as John does.
    pub(crate) fn split_account(account: &str) -> (Option<String>, String) {
        match account.split_once('\\') {
            Some((domain, username)) => (Some(domain.to_owned()), username.to_owned()),
            None => (None, account.to_owned()),
        }
    }
}

/// Parses `$MSCHAPv2$<server challenge>$<response>$<peer challenge>$<user>`,
/// or `$MSCHAPv2$<challenge hash>$<response>$$`, where John ignores the text
/// after the response.
fn parse_tagged(input: &str) -> Result<Mschapv2, ParseError> {
    let mut fields = FieldReader::new(input, TAG, '$')?;
    let challenge = fields.hex("challenge", 16)?;
    if !matches!(challenge.len(), 8 | 16) {
        return Err(fields.error(
            ParseErrorKind::InvalidLength,
            "the challenge must be 8 or 16 bytes",
        ));
    }
    let nt_response = fields.hex_array("NT response")?;
    let challenge_hash = challenge.as_slice().try_into().ok();
    let peer_challenge = match challenge_hash {
        Some(_) => None,
        None => Some(fields.hex_array("peer challenge")?),
    };
    let username = fields.remainder("user name")?;
    let username = match challenge_hash {
        Some(_) => username.strip_prefix('$').unwrap_or(username),
        None => username,
    };
    parse::check_text_length(
        username,
        fields.offset(),
        Mschapv2::MAX_USERNAME,
        "username",
    )?;
    if username.contains(':') {
        return Err(fields.error(
            ParseErrorKind::InvalidCharacter,
            "John splits the line at `:`, so the user name cannot contain one",
        ));
    }
    Ok(Mschapv2 {
        domain: None,
        username: username.to_owned(),
        server_challenge: challenge.as_slice().try_into().ok(),
        nt_response,
        peer_challenge,
        challenge_hash,
    })
}

impl Parse for Mschapv2 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if input.starts_with(TAG) {
            return parse_tagged(input);
        }
        let fields = parse::split_fields(input, ':', 6)?;
        if !fields[1].0.is_empty() {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                fields[1].1,
                "the field after the user name must be empty",
            ));
        }
        let (mut domain, username) = Self::split_account(fields[0].0);
        if !fields[2].0.is_empty() {
            if domain.is_some() {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    fields[2].1,
                    "the domain is given twice",
                ));
            }
            domain = Some(fields[2].0.to_owned());
        }
        parse::check_text_length(&username, fields[0].1, Self::MAX_USERNAME, "username")?;

        Ok(Self {
            domain,
            username,
            server_challenge: Some(parse::decode_hex_field(
                fields[3].0,
                fields[3].1,
                "server challenge",
            )?),
            nt_response: parse::decode_hex_field(fields[4].0, fields[4].1, "NT response")?,
            peer_challenge: Some(parse::decode_hex_field(
                fields[5].0,
                fields[5].1,
                "peer challenge",
            )?),
            challenge_hash: None,
        })
    }
}

impl Render for Mschapv2 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let nt_response = crate::format::hex(self.nt_response);
        if let Some(challenge) = self.challenge_hash {
            return format!(
                "{TAG}{}${nt_response}$${}",
                crate::format::hex(challenge),
                self.username
            );
        }
        let domain = match &self.domain {
            Some(domain) => format!("{domain}\\"),
            None => String::new(),
        };
        format!(
            "{domain}{}:::{}:{nt_response}:{}",
            self.username,
            self.server_challenge
                .map(crate::format::hex)
                .unwrap_or_default(),
            self.peer_challenge
                .map(crate::format::hex)
                .unwrap_or_default()
        )
    }
}
