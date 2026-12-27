//! VMware encrypted machine configurations, rendered as
//! `$vmx$0$<iterations>$<salt>$<start of the data>` for hashcat and
//! `$vmx$1$0$0$<iterations>$<salt>$<data>` for John.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Key safe of an encrypted VMware configuration (PBKDF2-HMAC-SHA1, AES-256-CBC).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "VMware VMX",
    slug = "vmware-vmx",
    hashcat = [27400],
    john = ["vmx"],
    modes_fn = vmware_vmx_modes,
)]
pub struct VmwareVmx {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// 16-byte IV
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 16],

    /// Encrypted dictionary and MAC (100 bytes, or the first 16 in hashcat's form)
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,
}

const HASHCAT_TAG: &str = "$vmx$0$";
const JOHN_TAG: &str = "$vmx$1$0$0$";
const IV_LEN: usize = 16;
const BLOCK: usize = 16;
const DATA_LEN: usize = 116;
const HASHCAT_MAX_ITERATIONS: u32 = 999_999_999;

fn vmware_vmx_modes(value: &VmwareVmx) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.iterations <= HASHCAT_MAX_ITERATIONS {
        modes.push(Mode::Hashcat(27400));
    }
    if IV_LEN + value.ciphertext.len() == DATA_LEN && value.iterations <= i32::MAX as u32 {
        modes.extend(VmwareVmx::DESCRIPTOR.john_modes());
    }
    modes
}

impl VmwareVmx {
    /// Splits the encrypted data of a key safe, whose size must be one of the
    /// two the tools read.
    pub fn from_data(iterations: u32, salt: [u8; 16], data: &[u8]) -> Option<Self> {
        let (iv, ciphertext) = data.split_first_chunk()?;
        matches!(data.len(), DATA_LEN | 32).then(|| Self {
            iterations,
            salt,
            iv: *iv,
            ciphertext: ciphertext.to_vec(),
        })
    }
}

impl Parse for VmwareVmx {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let (tag, length) = if input.starts_with(JOHN_TAG) {
            (JOHN_TAG, DATA_LEN)
        } else {
            (HASHCAT_TAG, IV_LEN + BLOCK)
        };
        let mut fields = FieldReader::new(input, tag, '$')?;
        let iterations = fields.iterations()?;
        let salt = fields.hex_array("salt")?;
        let data = fields.hex_of_length("data", length, length)?;
        let value = Self::from_data(iterations, salt, &data)
            .ok_or_else(|| fields.error(ParseErrorKind::InvalidLength, "invalid data length"))?;
        fields.finish()?;
        Ok(value)
    }
}

impl Render for VmwareVmx {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let salt = crate::format::hex(self.salt);
        let iv = crate::format::hex(self.iv);
        let ciphertext = crate::format::hex(&self.ciphertext);
        match opts.tool {
            Tool::John => format!("{JOHN_TAG}{}${salt}${iv}{ciphertext}", self.iterations),
            _ => format!(
                "{HASHCAT_TAG}{}${salt}${iv}{}",
                self.iterations,
                &ciphertext[..ciphertext.len().min(BLOCK * 2)]
            ),
        }
    }
}
