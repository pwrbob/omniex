//! OpenPGP passphrase hashes, rendered as either
//! `$gpg$*<version>*<encrypted size>*<key size>*<encrypted data>*<s2k fields>*<cipher>*<iv size>*<iv>*<iterations>*<salt>`
//! for secret keys or
//! `$gpg$*0*<encrypted size>*<encrypted data>*<s2k fields>*<cipher>*<iterations>*<salt>`
//! for symmetrically encrypted files. A simple string-to-key has no iterations
//! and salt, and a key protected only by a checksum is followed by the sizes
//! and values of the public numbers that John tests a password with.

use std::io::Write;

use super::ByteData;
use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// OpenPGP passphrase hashes for secret keys and symmetrically encrypted files.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "OpenPGP",
    slug = "pgp",
    hashcat = [17010, 17020, 17030, 17040, 17050], john = ["gpg"],
    modes_fn = pgp_modes,
)]
pub struct Pgp {
    /// Public-key algorithm
    #[field(role = other, encoding = decimal)]
    pub algorithm: u8,

    /// Encrypted data size (bytes)
    #[field(role = other, encoding = decimal)]
    pub encrypted_size: u32,

    /// Modulus bits (0 if symmetric)
    #[field(role = other, encoding = decimal)]
    pub modulus_size: u32,

    /// Encrypted key packet
    #[field(role = ciphertext, encoding = hex, ty = "Vec<u8>")]
    pub encrypted_data: ByteData,

    /// String-to-key type (0 simple, 1 salted, 3 iterated)
    #[field(role = other, encoding = decimal)]
    pub s2k_type: u8,

    /// String-to-key usage
    #[field(role = other, encoding = decimal)]
    pub s2k_mode: u8,

    /// String-to-key hash
    #[field(role = other, encoding = decimal)]
    pub s2k_hash: u32,

    /// Cipher algorithm identifier
    #[field(role = other, encoding = decimal)]
    pub cipher: u8,

    /// IV size (0 if symmetric)
    #[field(role = other, encoding = decimal)]
    pub iv_size: u8,

    /// IV (empty if symmetric)
    #[field(role = other, encoding = hex)]
    pub iv: Vec<u8>,

    /// String-to-key iterations (none if simple)
    #[field(role = iterations, encoding = decimal)]
    pub iterations: Option<u32>,

    /// 8-byte salt (none if simple)
    #[field(role = salt, encoding = hex)]
    pub salt: Option<[u8; 8]>,

    /// RSA modulus or prime p (checksum-protected keys)
    #[field(role = other, encoding = hex)]
    pub modulus: Option<Vec<u8>>,

    /// DSA subgroup order q (checksum-protected keys)
    #[field(role = other, encoding = hex)]
    pub order: Option<Vec<u8>>,

    /// DSA or ElGamal generator g (checksum-protected keys)
    #[field(role = other, encoding = hex)]
    pub generator: Option<Vec<u8>>,

    /// DSA or ElGamal public value y (checksum-protected keys)
    #[field(role = other, encoding = hex)]
    pub public_value: Option<Vec<u8>>,
}

const RSA: u8 = 1;
const ELGAMAL: u8 = 16;
const DSA: u8 = 17;
/// A secret key protected by a SHA-1 hash.
const USAGE_SHA1: u8 = 254;
const HASHCAT_MAX_DATA: u64 = 1536;
const S2K_SIMPLE: u8 = 0;
const S2K_ITERATED: u8 = 3;

impl Pgp {
    /// John's limit for a public number.
    pub(crate) const MAX_NUMBER: usize = 512;
    /// Usage of a secret key protected by a two-byte checksum.
    const USAGE_CHECKSUM: u8 = 255;
}

pub fn pgp_modes(value: &Pgp) -> Vec<crate::Mode> {
    use crate::Mode;

    let iterated = value.s2k_type == S2K_ITERATED;
    let hashcat = if value.algorithm == 0 || value.s2k_mode != USAGE_SHA1 || value.salt.is_none() {
        None
    } else {
        match (value.cipher, value.s2k_hash) {
            (3, 2) if matches!(value.algorithm, 1..=3) => Some(17040),
            (7 | 9, 2) if value.iv.len() == 12 => Some(17050),
            (7 | 9, 2) if iterated && matches!(value.algorithm, 1..=3) => Some(17010),
            (7 | 9, 10) if iterated && matches!(value.algorithm, 1..=3) => Some(17020),
            (7 | 9, 8) if iterated && matches!(value.algorithm, 1..=3) => Some(17030),
            _ => None,
        }
    };
    // hashcat reads at most 1536 bytes of encrypted numbers, RSA-4608 or so.
    let hashcat = hashcat.filter(|_| value.encrypted_data.len() <= HASHCAT_MAX_DATA);
    let mut modes = hashcat.map(Mode::Hashcat).into_iter().collect::<Vec<_>>();
    // John reads the IV of an 8- or 16-byte block cipher, not an OCB nonce.
    if value.algorithm == 0 || matches!(value.iv.len(), 8 | 16) {
        modes.push(Mode::John("gpg"));
    }
    modes
}

impl Parse for Pgp {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, "$gpg$*", '*')?;
        let algorithm = fields.decimal("GPG algorithm")?;
        let symmetric = algorithm == 0;
        let encrypted_size: u32 = fields.decimal("GPG encrypted size")?;
        let modulus_size = if symmetric {
            0
        } else {
            fields.decimal("GPG modulus size")?
        };
        let encrypted_data =
            fields.hex_of_length("GPG encrypted data", encrypted_size as usize, input.len())?;
        let s2k_type = fields.decimal("GPG string-to-key type")?;
        let s2k_mode = fields.decimal("GPG string-to-key usage")?;
        let s2k_hash = fields.decimal("GPG string-to-key hash")?;
        let cipher = fields.decimal("GPG cipher")?;
        let (iv_size, iv) = if symmetric {
            (0, Vec::new())
        } else {
            let size: u8 = fields.decimal("GPG IV size")?;
            (
                size,
                fields.hex_of_length("GPG IV", usize::from(size), usize::from(u8::MAX))?,
            )
        };
        let simple = s2k_type == S2K_SIMPLE;
        if simple && s2k_mode == Self::USAGE_CHECKSUM {
            return Err(fields.error(
                ParseErrorKind::Unsupported,
                "John reads no simple string-to-key with a checksum",
            ));
        }
        let (iterations, salt) = if simple {
            (None, None)
        } else {
            (
                Some(fields.decimal("GPG iterations")?),
                Some(fields.hex_array("GPG salt")?),
            )
        };
        let [has_modulus, has_order, has_generator] = public_numbers(algorithm, s2k_mode);
        let mut number = |present: bool, name: &str| {
            present
                .then(|| fields.sized_hex(name, Self::MAX_NUMBER))
                .transpose()
        };
        let value = Self {
            algorithm,
            encrypted_size,
            modulus_size,
            encrypted_data: encrypted_data.into(),
            s2k_type,
            s2k_mode,
            s2k_hash,
            cipher,
            iv_size,
            iv,
            iterations,
            salt,
            modulus: number(has_modulus, "GPG modulus")?,
            order: number(has_order, "GPG subgroup order")?,
            generator: number(has_generator, "GPG generator")?,
            public_value: number(has_generator, "GPG public value")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

/// Whether the modulus, the subgroup order, and the generator with the public
/// value follow the salt.
fn public_numbers(algorithm: u8, usage: u8) -> [bool; 3] {
    if usage != Pgp::USAGE_CHECKSUM {
        return [false; 3];
    }
    match algorithm {
        RSA => [true, false, false],
        ELGAMAL => [true, false, true],
        DSA => [true, true, true],
        _ => [false; 3],
    }
}

impl Render for Pgp {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let mut out = Vec::new();
        self.render_to(opts, &mut out)
            .expect("the artifact is readable");
        String::from_utf8(out).expect("OpenPGP lines are ASCII")
    }

    fn render_to(&self, _opts: &RenderOptions, out: &mut dyn Write) -> std::io::Result<()> {
        write!(out, "$gpg$*{}*{}*", self.algorithm, self.encrypted_size)?;
        if self.algorithm != 0 {
            write!(out, "{}*", self.modulus_size)?;
        }
        self.encrypted_data.write_hex(out)?;
        write!(
            out,
            "*{}*{}*{}*{}",
            self.s2k_type, self.s2k_mode, self.s2k_hash, self.cipher
        )?;
        if self.algorithm != 0 {
            write!(out, "*{}*{}", self.iv_size, crate::format::hex(&self.iv))?;
        }
        if let (Some(iterations), Some(salt)) = (self.iterations, self.salt) {
            write!(out, "*{iterations}*{}", crate::format::hex(salt))?;
        }
        for number in [
            &self.modulus,
            &self.order,
            &self.generator,
            &self.public_value,
        ]
        .into_iter()
        .flatten()
        {
            write!(out, "*{}*{}", number.len(), crate::format::hex(number))?;
        }
        Ok(())
    }

    fn streams(&self) -> bool {
        self.encrypted_data.is_streamed()
    }
}
