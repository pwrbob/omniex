//! MetaMask wallets, rendered as `$metamask$<salt>$<iv>$<ciphertext>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// MetaMask wallet hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "MetaMask Wallet",
    slug = "metamask",
    hashcat = [26600, 26610],
    modes_fn = metamask_modes,
)]
pub struct Metamask {
    /// PBKDF2 iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt
    #[field(role = salt, encoding = base64)]
    pub salt: Vec<u8>,

    /// 16-byte IV
    #[field(role = iv, encoding = base64)]
    pub iv: [u8; 16],

    /// Ciphertext
    #[field(role = ciphertext, encoding = base64)]
    pub ciphertext: Vec<u8>,
}

impl Parse for Metamask {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = input
            .strip_prefix("$metamask-short$")
            .or_else(|| input.strip_prefix("$metamask$"))
            .ok_or_else(|| {
                parse::error(
                    ParseErrorKind::InvalidCharacter,
                    0,
                    "expected `$metamask$` or `$metamask-short$`",
                )
            })?;
        let (iterations, rest) = parse_rounds(rest, DEFAULT_ITERATIONS)?;
        let fields = parse::split_fields(rest, '$', 3)?;
        let salt = parse::decode_base64(fields[0].0, fields[0].1)?;
        let iv = parse::decode_base64(fields[1].0, fields[1].1)?;
        let ciphertext = parse::decode_base64(fields[2].0, fields[2].1)?;
        let iv = iv.as_slice().try_into().map_err(|_| {
            parse::error(
                ParseErrorKind::InvalidLength,
                fields[1].1,
                "MetaMask IV must be 16 bytes",
            )
        })?;
        Ok(Self {
            iterations,
            salt,
            iv,
            ciphertext,
        })
    }
}

/// Iterations a vault without `keyMetadata` uses, and the count the hash
/// leaves out.
pub const DEFAULT_ITERATIONS: u32 = 10_000;

/// Reads an optional `rounds=<n>$` prefix, giving `default` without one.
pub(crate) fn parse_rounds(input: &str, default: u32) -> Result<(u32, &str), ParseError> {
    let Some(rest) = input.strip_prefix("rounds=") else {
        return Ok((default, input));
    };
    let (rounds, rest) = rest.split_once('$').ok_or_else(|| {
        parse::error(
            ParseErrorKind::InvalidLength,
            0,
            "expected `$` after the MetaMask round count",
        )
    })?;
    let rounds = rounds
        .parse::<u32>()
        .ok()
        .filter(|rounds| *rounds > 0)
        .ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                7,
                "invalid MetaMask round count",
            )
        })?;
    Ok((rounds, rest))
}

/// The `rounds=<n>$` prefix hashcat expects when the count is not `default`.
pub(crate) fn render_rounds(iterations: u32, default: u32) -> String {
    if iterations == default {
        String::new()
    } else {
        format!("rounds={iterations}$")
    }
}

pub fn metamask_modes(value: &Metamask) -> Vec<crate::Mode> {
    if value.ciphertext.len() == 64 {
        vec![crate::Mode::Hashcat(26610)]
    } else {
        vec![crate::Mode::Hashcat(26600)]
    }
}

impl Render for Metamask {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{}{}{}${}${}",
            if self.ciphertext.len() == 64 {
                "$metamask-short$"
            } else {
                "$metamask$"
            },
            render_rounds(self.iterations, DEFAULT_ITERATIONS),
            crate::format::base64(&self.salt),
            crate::format::base64(self.iv),
            crate::format::base64(&self.ciphertext)
        )
    }
}
