//! NetIQ SSPR and Adobe AEM hashes, rendered as
//! `$sspr$<algorithm>$<iterations>$<salt>$<digest>`, with `NONE` for the salt
//! of an unsalted algorithm.

use crate::parse::{self, FieldReader};
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// Iterated digest of NetIQ Self Service Password Reset and Adobe AEM.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "NetIQ SSPR / Adobe AEM",
    slug = "sspr",
    hashcat = [40057, 40058, 40059, 40060, 40061, 40062, 40063],
    john = ["sspr"],
    modes_fn = sspr_modes,
)]
pub struct Sspr {
    /// Digest algorithm, `salted-` when a salt precedes the password
    #[field(role = other, encoding = ascii)]
    pub algorithm: SsprAlgorithm,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt of a salted algorithm
    #[field(role = salt, encoding = ascii)]
    pub salt: Option<String>,

    /// Digest, 16 to 64 bytes depending on the algorithm
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

/// The digest algorithms of a `$sspr$` hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsprAlgorithm {
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// SHA-1 of the salt and the password.
    SaltedSha1,
    /// SHA-256 of the salt and the password.
    SaltedSha256,
    /// SHA-512 of the salt and the password.
    SaltedSha512,
}

impl SsprAlgorithm {
    /// Every algorithm, in the order of its number in the hash.
    pub const ALL: [Self; 5] = [
        Self::Md5,
        Self::Sha1,
        Self::SaltedSha1,
        Self::SaltedSha256,
        Self::SaltedSha512,
    ];

    /// Lower-case name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::SaltedSha1 => "salted-sha1",
            Self::SaltedSha256 => "salted-sha256",
            Self::SaltedSha512 => "salted-sha512",
        }
    }

    fn number(self) -> &'static str {
        match self {
            Self::Md5 => "0",
            Self::Sha1 => "1",
            Self::SaltedSha1 => "2",
            Self::SaltedSha256 => "3",
            Self::SaltedSha512 => "4",
        }
    }

    fn is_salted(self) -> bool {
        !matches!(self, Self::Md5 | Self::Sha1)
    }

    fn digest_len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 | Self::SaltedSha1 => 20,
            Self::SaltedSha256 => 32,
            Self::SaltedSha512 => 64,
        }
    }
}

impl AsRef<[u8]> for SsprAlgorithm {
    fn as_ref(&self) -> &[u8] {
        self.name().as_bytes()
    }
}

const TAG: &str = "$sspr$";
const NO_SALT: &str = "NONE";
/// Iteration counts that hashcat's modules match as part of the signature.
const SSPR_ITERATIONS: u32 = 100_000;
const AEM_ITERATIONS: u32 = 1000;
const SSPR_SALT_LEN: usize = 32;
const AEM_SALT_LEN: usize = 16;
/// Longest salt John's `sspr` reads.
const JOHN_MAX_SALT: usize = 1500;

fn hashcat_mode(value: &Sspr) -> Option<u32> {
    let salt = value.salt.as_deref().unwrap_or_default();
    let base64 = salt
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
    let sspr = value.iterations == SSPR_ITERATIONS && salt.len() == SSPR_SALT_LEN && base64;
    let aem = value.iterations == AEM_ITERATIONS && salt.len() == AEM_SALT_LEN && base64;
    match value.algorithm {
        SsprAlgorithm::Md5 if value.iterations == SSPR_ITERATIONS => Some(40057),
        SsprAlgorithm::Sha1 if value.iterations == SSPR_ITERATIONS => Some(40058),
        SsprAlgorithm::SaltedSha1 if sspr => Some(40059),
        SsprAlgorithm::SaltedSha256 if sspr => Some(40060),
        SsprAlgorithm::SaltedSha256 if aem => Some(40061),
        SsprAlgorithm::SaltedSha512 if sspr => Some(40062),
        SsprAlgorithm::SaltedSha512 if aem => Some(40063),
        _ => None,
    }
}

/// Selects the hashcat mode that reads the iteration count and salt length;
/// John reads any count.
pub fn sspr_modes(value: &Sspr) -> Vec<Mode> {
    let mut modes: Vec<Mode> = hashcat_mode(value).map(Mode::Hashcat).into_iter().collect();
    if i32::try_from(value.iterations).is_ok()
        && value.salt.as_deref().unwrap_or_default().len() <= JOHN_MAX_SALT
    {
        modes.extend(Sspr::DESCRIPTOR.john_modes());
    }
    modes
}

/// The mode of a PBKDF2 hash, if hashcat loads the iteration count.
pub(super) fn pbkdf2_modes(mode: u32, iterations: u32) -> Vec<Mode> {
    if iterations == SSPR_ITERATIONS {
        vec![Mode::Hashcat(mode)]
    } else {
        Vec::new()
    }
}

impl Parse for Sspr {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let number = fields.text("algorithm")?;
        let algorithm = SsprAlgorithm::ALL
            .into_iter()
            .find(|algorithm| algorithm.number() == number)
            .ok_or_else(|| {
                fields.error(
                    ParseErrorKind::InvalidCharacter,
                    "SSPR algorithm must be 0 to 4",
                )
            })?;
        let iterations = fields.iterations()?;
        let salt = if algorithm.is_salted() {
            Some(fields.text("salt")?.to_owned())
        } else {
            fields.expect(NO_SALT, "salt")?;
            None
        };
        let digest = fields.text("digest")?;
        parse::check_hex_length(
            digest,
            fields.offset(),
            2 * algorithm.digest_len(),
            "digest",
        )?;
        let digest = parse::decode_hex(digest, fields.offset())?;
        fields.finish()?;
        Ok(Self {
            algorithm,
            iterations,
            salt,
            digest,
        })
    }
}

impl Render for Sspr {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}",
            self.algorithm.number(),
            self.iterations,
            self.salt.as_deref().unwrap_or(NO_SALT),
            crate::format::hex(&self.digest)
        )
    }
}
