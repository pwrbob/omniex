//! Windows Hello PIN/password, rendered as a `$WINHELLO$` field sequence.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Windows Hello PIN and password hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Windows Hello PIN/Password",
    slug = "windows-hello",
    hashcat = [28100],
)]
pub struct WindowsHello {
    /// Hash algorithm name (`SHA512`)
    #[field(role = other, encoding = ascii)]
    pub algorithm: String,

    /// Iteration count (five digits)
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 4-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 4],

    /// 64-byte signature
    #[field(role = digest, encoding = hex)]
    pub signature: [u8; 64],

    /// 64-byte master key
    #[field(role = key, encoding = hex)]
    pub master_key: [u8; 64],

    /// 32-byte HMAC
    #[field(role = other, encoding = hex)]
    pub hmac: [u8; 32],

    /// 692-byte verification blob
    #[field(role = ciphertext, encoding = hex)]
    pub blob: [u8; 692],

    /// 17-byte magic value
    #[field(role = other, encoding = hex)]
    pub magic: [u8; 17],
}

const ALGORITHM: &str = "SHA512";
const ITERATIONS: std::ops::RangeInclusive<u32> = 10_000..=99_999;

impl Parse for WindowsHello {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let mut fields = FieldReader::new(input, "$WINHELLO$*", '*')?;
        fields.expect(ALGORITHM, "hash algorithm")?;
        let iterations = fields.iterations()?;
        if !ITERATIONS.contains(&iterations) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "the iteration count must have five digits",
            ));
        }
        let value = Self {
            algorithm: ALGORITHM.to_owned(),
            iterations,
            salt: fields.hex_array("salt")?,
            signature: fields.hex_array("signature")?,
            master_key: fields.hex_array("master key")?,
            hmac: fields.hex_array("HMAC")?,
            blob: fields.hex_array("verification blob")?,
            magic: fields.hex_array("magic value")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for WindowsHello {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$WINHELLO$*{}*{}*{}*{}*{}*{}*{}*{}",
            self.algorithm,
            self.iterations,
            crate::format::hex(self.salt),
            crate::format::hex(self.signature),
            crate::format::hex(self.master_key),
            crate::format::hex(self.hmac),
            crate::format::hex(self.blob),
            crate::format::hex(self.magic)
        )
    }
}
