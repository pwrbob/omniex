//! Mozilla 3DES password checks, rendered as
//! `$mozilla$*3DES*<global salt>*<entry salt>*<check>`, or for John as
//! `$mozilla$*3*<entry salt length>*1*<entry salt>*11*<PBE OID>*16*<check>*<global salt length>*<global salt>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Mozilla NSS password checks encrypted with PKCS#12 PBE SHA-1 and 3DES, as
/// `key3.db` and early `key4.db` files keep them.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Mozilla 3DES",
    slug = "mozilla-3des",
    hashcat = [26000],
    john = ["Mozilla"],
    modes_fn = mozilla_3des_modes,
)]
pub struct Mozilla3des {
    /// Global salt (at most 20 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Entry salt (at most 20 bytes)
    #[field(role = salt, encoding = hex)]
    pub entry_salt: Vec<u8>,

    /// 16-byte encrypted password check
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const HASHCAT_TAG: &str = "$mozilla$*3DES*";
const JOHN_TAG: &str = "$mozilla$*3*";
/// pbeWithSHAAnd3-KeyTripleDES-CBC, the only scheme John's format decrypts.
const PBE_OID: &str = "2a864886f70d010c050103";
const MAX_SALT: usize = 20;
const HASHCAT_SALT: usize = 20;

/// hashcat reads 20-byte salts only; John reads shorter ones too.
pub fn mozilla_3des_modes(value: &Mozilla3des) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if value.salt.len() == HASHCAT_SALT && value.entry_salt.len() == HASHCAT_SALT {
        modes.push(crate::Mode::Hashcat(26000));
    }
    modes.push(crate::Mode::John("Mozilla"));
    modes
}

fn salt(text: &str, offset: usize, name: &str) -> Result<Vec<u8>, ParseError> {
    let salt = parse::decode_hex(text, offset)?;
    if salt.is_empty() || salt.len() > MAX_SALT {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            format!("the {name} is 1 to 20 bytes"),
        ));
    }
    Ok(salt)
}

fn lower_hex(text: &str, offset: usize) -> Result<(), ParseError> {
    match text
        .bytes()
        .position(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Some(index) => Err(parse::error(
            ParseErrorKind::InvalidHex,
            offset + index,
            "John's Mozilla fields are lower-case hex",
        )),
        None => Ok(()),
    }
}

/// A length field that must agree with the hex field after it.
fn length(text: &str, offset: usize, value: &str) -> Result<(), ParseError> {
    let matches = text.bytes().all(|byte| byte.is_ascii_digit())
        && text.parse::<usize>().ok() == Some(value.len() / 2);
    if matches {
        Ok(())
    } else {
        Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            "length field does not match its value",
        ))
    }
}

fn parse_john(input: &str) -> Result<Mozilla3des, ParseError> {
    let fields = parse::split_fields(&input[JOHN_TAG.len()..], '*', 9)?;
    let field = |index: usize| (fields[index].0, JOHN_TAG.len() + fields[index].1);
    let (entry_length, nn, entry, oid_length, oid, check_length, check, global_length, global) = (
        field(0),
        field(1),
        field(2),
        field(3),
        field(4),
        field(5),
        field(6),
        field(7),
        field(8),
    );
    if !nn.0.bytes().all(|byte| byte.is_ascii_digit()) || nn.0.is_empty() {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            nn.1,
            "invalid Mozilla field",
        ));
    }
    if oid.0 != PBE_OID {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            oid.1,
            "not the PKCS#12 SHA-1 3DES scheme",
        ));
    }
    for (length_field, value) in [
        (entry_length, entry),
        (oid_length, oid),
        (check_length, check),
        (global_length, global),
    ] {
        lower_hex(value.0, value.1)?;
        length(length_field.0, length_field.1, value.0)?;
    }
    Ok(Mozilla3des {
        salt: salt(global.0, global.1, "global salt")?,
        entry_salt: salt(entry.0, entry.1, "entry salt")?,
        digest: parse::decode_hex_field::<16>(check.0, check.1, "password check")?,
    })
}

impl Parse for Mozilla3des {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if input.starts_with(JOHN_TAG) {
            return parse_john(input);
        }
        let rest = parse::strip_prefix(input, HASHCAT_TAG, 0)?;
        let fields = parse::split_fields(rest, '*', 3)?;
        let base = HASHCAT_TAG.len();
        Ok(Self {
            salt: parse::decode_hex_field::<HASHCAT_SALT>(
                fields[0].0,
                base + fields[0].1,
                "global salt",
            )?
            .to_vec(),
            entry_salt: parse::decode_hex_field::<HASHCAT_SALT>(
                fields[1].0,
                base + fields[1].1,
                "entry salt",
            )?
            .to_vec(),
            digest: parse::decode_hex_field::<16>(fields[2].0, base + fields[2].1, "digest")?,
        })
    }
}

impl Render for Mozilla3des {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let (global, entry, check) = (
            crate::format::hex(&self.salt),
            crate::format::hex(&self.entry_salt),
            crate::format::hex(self.digest),
        );
        if opts.tool == crate::Tool::John {
            return format!(
                "{JOHN_TAG}{}*1*{entry}*{}*{PBE_OID}*{}*{check}*{}*{global}",
                self.entry_salt.len(),
                PBE_OID.len() / 2,
                self.digest.len(),
                self.salt.len()
            );
        }
        format!("{HASHCAT_TAG}{global}*{entry}*{check}")
    }
}
