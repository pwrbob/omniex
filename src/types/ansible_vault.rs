//! Ansible Vault, rendered as `$ansible$<version>*<cipher>*<salt>*<ciphertext>*<hmac>`.

use crate::parse;
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Ansible Vault encrypted values.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Ansible Vault",
    slug = "ansible-vault",
    hashcat = [16900], john = ["ansible"],
    modes_fn = ansible_modes,
)]
pub struct AnsibleVault {
    /// Vault format version
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// Vault cipher identifier
    #[field(role = other, encoding = decimal)]
    pub cipher: u8,

    /// 32-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 32],

    /// Ciphertext
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,

    /// 32-byte HMAC
    #[field(role = digest, encoding = hex)]
    pub hmac: [u8; 32],
}

const HASHCAT_CIPHERTEXT: std::ops::RangeInclusive<usize> = 16..=16384;
const JOHN_MAX_CIPHERTEXT: usize = 8191;

/// Each tool reads ciphertexts of limited size.
pub fn ansible_modes(value: &AnsibleVault) -> Vec<Mode> {
    let length = value.ciphertext.len();
    let mut modes = Vec::new();
    if HASHCAT_CIPHERTEXT.contains(&length) {
        modes.push(Mode::Hashcat(16900));
    }
    if length <= JOHN_MAX_CIPHERTEXT {
        modes.push(Mode::John("ansible"));
    }
    modes
}

impl Parse for AnsibleVault {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$ansible$", 0)?;
        let fields = parse::split_fields_at(rest, input.len() - rest.len(), '*', 5)?;
        Ok(Self {
            version: parse::decimal(fields[0].0, fields[0].1, "Ansible Vault version")?,
            cipher: parse::decimal(fields[1].0, fields[1].1, "Ansible Vault cipher")?,
            salt: parse::decode_hex_field::<32>(fields[2].0, fields[2].1, "salt")?,
            ciphertext: parse::decode_hex(fields[3].0, fields[3].1)?,
            hmac: parse::decode_hex_field::<32>(fields[4].0, fields[4].1, "hmac")?,
        })
    }
}

impl Render for AnsibleVault {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$ansible${}*{}*{}*{}*{}",
            self.version,
            self.cipher,
            crate::format::hex(self.salt),
            crate::format::hex(&self.ciphertext),
            crate::format::hex(self.hmac)
        )
    }
}
