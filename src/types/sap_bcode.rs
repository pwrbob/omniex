//! SAP CODVN B hashes, rendered as `<user>$<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// SAP CODVN B (BCODE) hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SAP CODVN B",
    slug = "sap-bcode",
    hashcat = [7700, 7701], john = ["sapb"],
    modes_fn = sap_bcode_modes,
)]
pub struct SapBcode {
    /// SAP user name
    #[field(role = salt, encoding = ascii)]
    pub user: String,

    /// 8-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 8],
}

pub fn sap_bcode_modes(value: &SapBcode) -> Vec<crate::Mode> {
    let mut modes = if value.user.contains('$') {
        Vec::new()
    } else if value.digest[4..] == [0, 0, 0, 0] {
        vec![crate::Mode::Hashcat(7701)]
    } else {
        vec![crate::Mode::Hashcat(7700)]
    };
    modes.extend(SapBcode::DESCRIPTOR.john_modes());
    modes
}

/// Splits a SAP line at its last `$`. A user name may hold a `$`, which only
/// John reads. Such a name must be one John loads and must not start with the
/// `$`, because the line is then that of a tagged hash.
pub(crate) fn split_user(input: &str) -> Result<(&str, &str, usize), ParseError> {
    let Some((user, digest)) = input.rsplit_once('$') else {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            input.len(),
            "expected `$` between the SAP user name and the digest",
        ));
    };
    if user.is_empty() || user.len() > 40 {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            0,
            "SAP user names are between 1 and 40 characters",
        ));
    }
    let loads = !user.starts_with(['$', '!', '?'])
        && user.trim_end_matches(' ').len() <= 12
        && !user.bytes().any(|byte| byte.is_ascii_lowercase());
    if user.contains('$') && !loads {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            0,
            "a SAP user name with `$` has at most 12 characters and no lowercase letter",
        ));
    }
    Ok((user, digest, user.len() + 1))
}

impl Parse for SapBcode {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (user, rest, rest_offset) = split_user(input)?;
        Ok(Self {
            user: user.to_owned(),
            digest: parse::decode_hex_field::<8>(rest, rest_offset, "digest")?,
        })
    }
}

impl Render for SapBcode {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{}${}",
            self.user,
            crate::format::hex(self.digest).to_uppercase()
        )
    }
}
