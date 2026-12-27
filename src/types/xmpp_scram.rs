//! XMPP SCRAM-SHA-1 verifiers, rendered as
//! `$xmpp-scram$0$<iterations>$<salt length>$<salt>$<stored key>`.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// XMPP SCRAM-SHA-1 verifier.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "XMPP SCRAM-SHA-1",
    slug = "xmpp-scram",
    hashcat = [40052],
    john = ["SCRAM-PBKDF2-SHA1"],
    modes_fn = xmpp_scram_modes,
)]
pub struct XmppScram {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt (at most 256 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// StoredKey, the hashed client key
    #[field(role = digest, encoding = hex)]
    pub stored_key: [u8; 20],
}

const TAG: &str = "$xmpp-scram$0$";
const MAX_SALT: usize = 256;
const HASHCAT_MAX_ITERATIONS: u32 = 99_999_999;
const JOHN_MAX_SALT: usize = 64;
const JOHN_MAX_ITERATIONS: u32 = i32::MAX as u32;

fn xmpp_scram_modes(value: &XmppScram) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.iterations <= HASHCAT_MAX_ITERATIONS {
        modes.push(Mode::Hashcat(40052));
    }
    if value.salt.len() <= JOHN_MAX_SALT && value.iterations <= JOHN_MAX_ITERATIONS {
        modes.extend(XmppScram::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for XmppScram {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let base = TAG.len();
        let fields = parse::split_fields(rest, '$', 4)?;
        let salt_len: usize = parse::decimal(fields[1].0, base + fields[1].1, "salt length")?;
        let salt = parse::decode_hex(fields[2].0, base + fields[2].1)?;
        if salt.len() != salt_len || salt_len > MAX_SALT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base + fields[1].1,
                format!(
                    "salt length {salt_len} does not match a salt of {} bytes (at most {MAX_SALT})",
                    salt.len()
                ),
            ));
        }
        Ok(Self {
            iterations: parse::iterations(fields[0].0, base + fields[0].1)?,
            salt,
            stored_key: parse::decode_hex_field(fields[3].0, base + fields[3].1, "stored key")?,
        })
    }
}

impl Render for XmppScram {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}",
            self.iterations,
            self.salt.len(),
            crate::format::hex(&self.salt),
            crate::format::hex(self.stored_key)
        )
    }
}
