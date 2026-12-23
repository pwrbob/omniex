//! TrueCrypt, rendered as `$truecrypt$<hex salt>$<hex encrypted key>`, or for
//! John as `truecrypt_<hash function>$<hex salt and encrypted key>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// TrueCrypt volume hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "TrueCrypt",
    slug = "truecrypt",
    hashcat = [29311, 29312, 29313, 29321, 29322, 29323, 29331, 29332, 29333, 29341, 29342, 29343],
    john = [
        "tc_ripemd160",
        "tc_ripemd160boot",
        "tc_sha512",
        "tc_whirlpool",
        "tc_aes_xts",
        "TrueCrypt-opencl",
    ],
    modes_fn = truecrypt_modes,
)]
pub struct TrueCrypt {
    /// PBKDF2 hash function (if known)
    #[field(role = other, encoding = ascii)]
    pub prf: Option<TrueCryptPrf>,

    /// 64-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 64],

    /// 448-byte encrypted key data
    #[field(role = ciphertext, encoding = hex)]
    pub data: [u8; 448],
}

/// The hash function TrueCrypt derives the header key with.
///
/// The header does not record it: TrueCrypt tries each one in turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrueCryptPrf {
    /// RIPEMD-160, 2000 iterations.
    Ripemd160,
    /// RIPEMD-160, 1000 iterations, for system drives.
    Ripemd160Boot,
    /// SHA-512, 1000 iterations.
    Sha512,
    /// Whirlpool, 1000 iterations.
    Whirlpool,
}

impl TrueCryptPrf {
    /// Every hash function, in hashcat's mode order.
    pub const ALL: [Self; 4] = [
        Self::Ripemd160,
        Self::Sha512,
        Self::Whirlpool,
        Self::Ripemd160Boot,
    ];

    /// The name `--opt prf=` takes.
    pub fn name(self) -> &'static str {
        match self {
            Self::Ripemd160 => "ripemd160",
            Self::Ripemd160Boot => "ripemd160-boot",
            Self::Sha512 => "sha512",
            Self::Whirlpool => "whirlpool",
        }
    }

    /// The hash function with this `--opt prf=` name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|prf| prf.name() == name)
    }

    fn john_tag(self) -> &'static str {
        match self {
            Self::Ripemd160 => "truecrypt_RIPEMD_160",
            Self::Ripemd160Boot => "truecrypt_RIPEMD_160_BOOT",
            Self::Sha512 => "truecrypt_SHA_512",
            Self::Whirlpool => "truecrypt_WHIRLPOOL",
        }
    }

    /// hashcat's modes for one, two and three cascaded ciphers.
    fn hashcat_modes(self) -> [u32; 3] {
        let base = match self {
            Self::Ripemd160 => 29310,
            Self::Sha512 => 29320,
            Self::Whirlpool => 29330,
            Self::Ripemd160Boot => 29340,
        };
        [base + 1, base + 2, base + 3]
    }

    /// John's formats, which read single-cipher volumes only.
    fn john_formats(self) -> &'static [&'static str] {
        match self {
            Self::Ripemd160 => &["tc_ripemd160", "tc_aes_xts", "TrueCrypt-opencl"],
            Self::Ripemd160Boot => &["tc_ripemd160boot"],
            Self::Sha512 => &["tc_sha512", "tc_aes_xts"],
            Self::Whirlpool => &["tc_whirlpool", "tc_aes_xts"],
        }
    }
}

impl AsRef<[u8]> for TrueCryptPrf {
    fn as_ref(&self) -> &[u8] {
        self.name().as_bytes()
    }
}

/// A known hash function selects its hashcat modes and John formats; John
/// needs it in the hash, so an unknown one leaves only hashcat.
pub fn truecrypt_modes(value: &TrueCrypt) -> Vec<crate::Mode> {
    match value.prf {
        None => TrueCrypt::DESCRIPTOR
            .all_modes
            .iter()
            .copied()
            .filter(|mode| matches!(mode, crate::Mode::Hashcat(_)))
            .collect(),
        Some(prf) => prf
            .hashcat_modes()
            .into_iter()
            .map(crate::Mode::Hashcat)
            .chain(prf.john_formats().iter().copied().map(crate::Mode::John))
            .collect(),
    }
}

fn header(
    salt: &str,
    salt_offset: usize,
    data: &str,
    data_offset: usize,
) -> Result<([u8; 64], [u8; 448]), ParseError> {
    Ok((
        parse::decode_hex_field::<64>(salt, salt_offset, "salt")?,
        parse::decode_hex_field::<448>(data, data_offset, "data")?,
    ))
}

fn parse_john(input: &str) -> Result<TrueCrypt, ParseError> {
    let (tag, rest, offset) = parse::split_once(input, '$', 0)?;
    let Some(prf) = TrueCryptPrf::ALL
        .into_iter()
        .find(|prf| prf.john_tag() == tag)
    else {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            0,
            "unknown TrueCrypt hash function",
        ));
    };
    if rest.len() != 1024 {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            "John's TrueCrypt header is 1024 hexadecimal digits",
        ));
    }
    let Some((salt, data)) = rest.split_at_checked(128) else {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            offset + 128,
            "invalid hexadecimal character",
        ));
    };
    let (salt, data) = header(salt, offset, data, offset + 128)?;
    Ok(TrueCrypt {
        prf: Some(prf),
        salt,
        data,
    })
}

impl Parse for TrueCrypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if input.starts_with("truecrypt_") {
            return parse_john(input);
        }
        let rest = parse::strip_prefix(input, "$truecrypt$", 0)?;
        let Some(separator) = rest.find('$') else {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                input.len(),
                "expected `$` between salt and encrypted key data",
            ));
        };
        let salt = &rest[..separator];
        let data = &rest[separator + 1..];
        if salt.len() != 128 || data.len() != 896 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                input.len(),
                "salt and encrypted key data have fixed lengths",
            ));
        }
        let (salt, data) = header(salt, 11, data, 11 + separator + 1)?;
        Ok(Self {
            prf: None,
            salt,
            data,
        })
    }
}

impl Render for TrueCrypt {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let salt = crate::format::hex(self.salt);
        let data = crate::format::hex(self.data);
        match self.prf {
            Some(prf) if opts.tool == crate::Tool::John => {
                format!("{}${salt}{data}", prf.john_tag())
            }
            _ => format!("$truecrypt${salt}${data}"),
        }
    }
}
