//! ENCSecurity DataVault hashes, rendered as
//! `$encdv$<version>$<algorithm>$<nonce>$<header>[$<keychain>]` with the MD5
//! key derivation, or
//! `$encdv-pbkdf2$<version>$<algorithm>$<nonce>$<header>$<salt length>$<salt>$<iterations>[$<keychain>]`
//! with PBKDF2-HMAC-SHA256. Version 3 vaults carry the keychain.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// ENCSecurity DataVault, MD5 key derivation.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "ENCSecurity DataVault (MD5)",
    slug = "encdatavault-md5",
    hashcat = [29930, 29940],
    john = ["ENCDataVault-MD5"],
    modes_fn = md5_modes,
)]
pub struct EncDataVaultMd5 {
    /// Vault version (`1` or `3`)
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// Cipher ID (1 to 4)
    #[field(role = other, encoding = decimal)]
    pub algorithm: u8,

    /// 8-byte nonce
    #[field(role = iv, encoding = hex)]
    pub nonce: [u8; 8],

    /// Encrypted header (4 to 8 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub header: Vec<u8>,

    /// 128-byte keychain (version 3 only)
    #[field(role = ciphertext, encoding = hex)]
    pub keychain: Option<Vec<u8>>,
}

/// ENCSecurity DataVault, PBKDF2-HMAC-SHA256 key derivation.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "ENCSecurity DataVault (PBKDF2)",
    slug = "encdatavault-pbkdf2",
    hashcat = [29910, 29920],
    john = ["ENCDataVault-PBKDF2"],
    modes_fn = pbkdf2_modes,
)]
pub struct EncDataVaultPbkdf2 {
    /// Vault version (`1` or `3`)
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// Cipher ID (1 to 4)
    #[field(role = other, encoding = decimal)]
    pub algorithm: u8,

    /// 8-byte nonce
    #[field(role = iv, encoding = hex)]
    pub nonce: [u8; 8],

    /// Encrypted header (4 to 8 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub header: Vec<u8>,

    /// PBKDF2 salt (at most 128 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// PBKDF2 iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 128-byte keychain (version 3 only)
    #[field(role = ciphertext, encoding = hex)]
    pub keychain: Option<Vec<u8>>,
}

const MD5_TAG: &str = "$encdv$";
const PBKDF2_TAG: &str = "$encdv-pbkdf2$";
const KEYCHAIN: usize = 128;
const MAX_SALT: usize = 128;
const HASHCAT_SALT: usize = 32;
const HASHCAT_HEADER: usize = 8;

/// hashcat reads only whole 8-byte headers.
fn hashcat_mode(header: &[u8], keychain: bool, modes: [u32; 2]) -> Option<Mode> {
    (header.len() == HASHCAT_HEADER).then(|| Mode::Hashcat(modes[usize::from(keychain)]))
}

fn md5_modes(value: &EncDataVaultMd5) -> Vec<Mode> {
    hashcat_mode(&value.header, value.keychain.is_some(), [29930, 29940])
        .into_iter()
        .chain(EncDataVaultMd5::DESCRIPTOR.john_modes())
        .collect()
}

fn pbkdf2_modes(value: &EncDataVaultPbkdf2) -> Vec<Mode> {
    hashcat_mode(&value.header, value.keychain.is_some(), [29910, 29920])
        .filter(|_| value.salt.len() == HASHCAT_SALT && value.iterations > 0)
        .into_iter()
        .chain(EncDataVaultPbkdf2::DESCRIPTOR.john_modes())
        .collect()
}

/// The fields both key derivations share, and the PBKDF2 salt and count.
struct Fields {
    version: u8,
    algorithm: u8,
    nonce: [u8; 8],
    header: Vec<u8>,
    pbkdf2: Option<(Vec<u8>, u32)>,
    keychain: Option<Vec<u8>>,
}

fn number<T: std::str::FromStr>(text: &str, offset: usize, name: &str) -> Result<T, ParseError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            offset,
            format!("invalid {name}"),
        ));
    }
    text.parse::<T>().map_err(|_| {
        parse::error(
            ParseErrorKind::InvalidCharacter,
            offset,
            format!("invalid {name}"),
        )
    })
}

fn parse_fields(input: &str, tag: &str) -> Result<Fields, ParseError> {
    if input.is_empty() {
        return Err(parse::empty());
    }
    let rest = parse::strip_prefix(input, tag, 0)?;
    let pbkdf2 = tag == PBKDF2_TAG;
    let mut fields = rest.split('$').scan(tag.len(), |offset, field| {
        let start = *offset;
        *offset += field.len() + 1;
        Some((field, start))
    });
    let mut next = |name: &str| {
        fields.next().ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidLength,
                input.len(),
                format!("missing {name}"),
            )
        })
    };

    let (text, offset) = next("version")?;
    let version = number::<u8>(text, offset, "version")?;
    if !matches!(version, 1 | 3) {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            offset,
            "ENCDataVault versions are 1 and 3",
        ));
    }
    let (text, offset) = next("cipher ID")?;
    let algorithm = number::<u8>(text, offset, "cipher ID")?;
    if !(1..=4).contains(&algorithm) {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            offset,
            "ENCDataVault cipher IDs are 1 to 4",
        ));
    }
    let (text, offset) = next("nonce")?;
    let nonce = parse::decode_hex_field::<8>(text, offset, "nonce")?;
    let (text, offset) = next("encrypted header")?;
    let header = parse::decode_hex(text, offset)?;
    if !(4..=8).contains(&header.len()) {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            "the encrypted header is 4 to 8 bytes",
        ));
    }
    let pbkdf2 = if pbkdf2 {
        let (text, offset) = next("salt length")?;
        let length = number::<usize>(text, offset, "salt length")?;
        if length > MAX_SALT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                offset,
                "ENCDataVault salts are at most 128 bytes",
            ));
        }
        let (text, offset) = next("salt")?;
        let salt = parse::decode_hex(text, offset)?;
        if salt.len() != length {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                offset,
                "salt does not match its length",
            ));
        }
        let (text, offset) = next("iteration count")?;
        Some((salt, number::<u32>(text, offset, "iteration count")?))
    } else {
        None
    };
    let keychain = if version == 3 {
        let (text, offset) = next("keychain")?;
        let keychain = parse::decode_hex(text, offset)?;
        if keychain.len() != KEYCHAIN {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                offset,
                "the keychain is 128 bytes",
            ));
        }
        Some(keychain)
    } else {
        None
    };
    if let Some((_, offset)) = fields.next() {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset - 1,
            "unexpected field",
        ));
    }
    Ok(Fields {
        version,
        algorithm,
        nonce,
        header,
        pbkdf2,
        keychain,
    })
}

fn render(
    tag: &str,
    fields: (u8, u8, &[u8; 8], &[u8]),
    pbkdf2: Option<(&[u8], u32)>,
    keychain: Option<&[u8]>,
) -> String {
    let (version, algorithm, nonce, header) = fields;
    let mut line = format!(
        "{tag}{version}${algorithm}${}${}",
        crate::format::hex(nonce),
        crate::format::hex(header)
    );
    if let Some((salt, iterations)) = pbkdf2 {
        line.push_str(&format!(
            "${}${}${iterations}",
            salt.len(),
            crate::format::hex(salt)
        ));
    }
    if let Some(keychain) = keychain {
        line.push('$');
        line.push_str(&crate::format::hex(keychain));
    }
    line
}

impl Parse for EncDataVaultMd5 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let fields = parse_fields(input, MD5_TAG)?;
        Ok(Self {
            version: fields.version,
            algorithm: fields.algorithm,
            nonce: fields.nonce,
            header: fields.header,
            keychain: fields.keychain,
        })
    }
}

impl Render for EncDataVaultMd5 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        render(
            MD5_TAG,
            (self.version, self.algorithm, &self.nonce, &self.header),
            None,
            self.keychain.as_deref(),
        )
    }
}

impl Parse for EncDataVaultPbkdf2 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let fields = parse_fields(input, PBKDF2_TAG)?;
        let (salt, iterations) = fields.pbkdf2.expect("PBKDF2 fields");
        Ok(Self {
            version: fields.version,
            algorithm: fields.algorithm,
            nonce: fields.nonce,
            header: fields.header,
            salt,
            iterations,
            keychain: fields.keychain,
        })
    }
}

impl Render for EncDataVaultPbkdf2 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        render(
            PBKDF2_TAG,
            (self.version, self.algorithm, &self.nonce, &self.header),
            Some((&self.salt, self.iterations)),
            self.keychain.as_deref(),
        )
    }
}
