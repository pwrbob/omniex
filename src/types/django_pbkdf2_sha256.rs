//! Django PBKDF2 SHA2-256, rendered as `pbkdf2_sha256$<iterations>$<salt>$<digest>`,
//! behind `$django$*1*` for John.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Django PBKDF2 SHA2-256 hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Django (PBKDF2-SHA256)",
    slug = "django-pbkdf2-sha256",
    hashcat = [40022],
    john = ["Django"],
    modes_fn = django_pbkdf2_sha256_modes,
)]
pub struct DjangoPbkdf2Sha256 {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// Digest
    #[field(role = digest, encoding = base64)]
    pub digest: Vec<u8>,
}

const JOHN_TAG: &str = "$django$*1*";
/// hashcat reads at most eight digits of iterations.
const HASHCAT_MAX_ITERATIONS: u32 = 99_999_999;
/// hashcat reads at most 255 bytes of salt, John fewer.
const HASHCAT_MAX_SALT: usize = 255;
/// John keeps the salt in 32 bytes with a terminator.
const JOHN_MAX_SALT: usize = 31;

pub fn django_pbkdf2_sha256_modes(value: &DjangoPbkdf2Sha256) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if value.iterations <= HASHCAT_MAX_ITERATIONS {
        modes.push(crate::Mode::Hashcat(40022));
    }
    if value.salt.len() <= JOHN_MAX_SALT {
        modes.push(crate::Mode::John("Django"));
    }
    modes
}

impl Parse for DjangoPbkdf2Sha256 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }

        let base = if input.starts_with(JOHN_TAG) {
            JOHN_TAG.len()
        } else {
            0
        };
        let rest = parse::strip_prefix(&input[base..], "pbkdf2_sha256$", base)?;
        let fields = parse::split_fields(rest, '$', 3)?;
        let (iterations, iterations_offset) = fields[0];
        let (salt, salt_offset) = fields[1];
        let (digest, digest_offset) = fields[2];

        let iterations = Some(iterations)
            .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|text| text.parse::<u32>().ok())
            .filter(|iterations| *iterations > 0)
            .ok_or_else(|| {
                parse::error(
                    ParseErrorKind::InvalidCharacter,
                    base + 14 + iterations_offset,
                    "invalid Django iteration count",
                )
            })?;
        if salt.is_empty() || salt.len() > HASHCAT_MAX_SALT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base + 14 + salt_offset,
                "Django salts are 1 to 255 bytes",
            ));
        }
        let digest = parse::decode_base64(digest, base + 14 + digest_offset)?;
        if digest.len() != 32 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base + 14 + digest_offset,
                "Django digest must be 32 bytes",
            ));
        }

        Ok(Self {
            iterations,
            salt: salt.to_owned(),
            digest,
        })
    }
}

impl Render for DjangoPbkdf2Sha256 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let tag = if opts.tool == crate::Tool::John {
            JOHN_TAG
        } else {
            ""
        };
        format!(
            "{tag}pbkdf2_sha256${}${}${}",
            self.iterations,
            self.salt,
            crate::format::base64(&self.digest)
        )
    }
}
