//! MSCHAPv2, rendered as `user:::server_challenge:nt_response:peer_challenge`.

use crate::parse;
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

    /// 16-byte server (authenticator) challenge
    #[field(role = salt, encoding = hex)]
    pub server_challenge: [u8; 16],

    /// NT response
    #[field(role = ciphertext, encoding = hex)]
    pub nt_response: [u8; 24],

    /// 16-byte peer (client) challenge
    #[field(role = salt, encoding = hex)]
    pub peer_challenge: [u8; 16],
}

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

impl Parse for Mschapv2 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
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
            server_challenge: parse::decode_hex_field(
                fields[3].0,
                fields[3].1,
                "server challenge",
            )?,
            nt_response: parse::decode_hex_field(fields[4].0, fields[4].1, "NT response")?,
            peer_challenge: parse::decode_hex_field(fields[5].0, fields[5].1, "peer challenge")?,
        })
    }
}

impl Render for Mschapv2 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let domain = match &self.domain {
            Some(domain) => format!("{domain}\\"),
            None => String::new(),
        };
        format!(
            "{domain}{}:::{}:{}:{}",
            self.username,
            crate::format::hex(self.server_challenge),
            crate::format::hex(self.nt_response),
            crate::format::hex(self.peer_challenge)
        )
    }
}
