//! IKEv1 aggressive-mode pre-shared keys, rendered as psk-crack's
//! `<g_xr>:<g_xi>:<cky_r>:<cky_i>:<sai_b>:<idir_b>:<ni_b>:<nr_b>:<hash_r>`, or
//! for John as `$ike$*<Nortel>*` followed by the same fields joined with `*`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// IKEv1 aggressive-mode PSK responses: HMAC of the exchange under a key
/// derived from the pre-shared key and the nonces, with MD5 or SHA-1 as the
/// exchange negotiated. The digest length tells which.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "IKE-PSK",
    slug = "ike-psk",
    hashcat = [5300, 5400],
    john = ["IKE"],
    modes_fn = ike_psk_modes,
)]
pub struct IkePsk {
    /// Responder's Diffie-Hellman public value
    #[field(role = other, encoding = hex)]
    pub g_xr: Vec<u8>,

    /// Initiator's Diffie-Hellman public value
    #[field(role = other, encoding = hex)]
    pub g_xi: Vec<u8>,

    /// Responder cookie
    #[field(role = other, encoding = hex)]
    pub cky_r: Vec<u8>,

    /// Initiator cookie
    #[field(role = other, encoding = hex)]
    pub cky_i: Vec<u8>,

    /// Initiator's SA payload body
    #[field(role = other, encoding = hex)]
    pub sai_b: Vec<u8>,

    /// Responder's ID payload body
    #[field(role = other, encoding = hex)]
    pub idir_b: Vec<u8>,

    /// Initiator nonce
    #[field(role = salt, encoding = hex)]
    pub ni_b: Vec<u8>,

    /// Responder nonce
    #[field(role = salt, encoding = hex)]
    pub nr_b: Vec<u8>,

    /// HASH_R (16-byte MD5 or 20-byte SHA-1)
    #[field(role = digest, encoding = hex)]
    pub hash_r: Vec<u8>,

    /// Nortel Contivity group-name variant
    #[field(role = other, encoding = raw)]
    pub nortel: bool,
}

const JOHN_TAG: &str = "$ike$*";
/// hashcat reads 512 bytes of each exchange field and of all six together,
/// and 64 bytes of each nonce and of both.
const HASHCAT_MAX_FIELD: usize = 512;
const HASHCAT_MAX_FIELDS: usize = 511;
const HASHCAT_MAX_NONCE: usize = 64;
const HASHCAT_MAX_NONCES: usize = 63;
/// John reads 2048 bytes of each field.
const JOHN_MAX_FIELD: usize = 2048;

impl IkePsk {
    fn fields(&self) -> [&[u8]; 8] {
        [
            &self.g_xr,
            &self.g_xi,
            &self.cky_r,
            &self.cky_i,
            &self.sai_b,
            &self.idir_b,
            &self.ni_b,
            &self.nr_b,
        ]
    }

    fn hashcat_reads(&self) -> bool {
        let fields = self.fields();
        let (exchange, nonces) = fields.split_at(6);
        !self.nortel
            && exchange
                .iter()
                .all(|field| field.len() <= HASHCAT_MAX_FIELD)
            && exchange.iter().map(|field| field.len()).sum::<usize>() <= HASHCAT_MAX_FIELDS
            && nonces.iter().all(|field| field.len() <= HASHCAT_MAX_NONCE)
            && nonces.iter().map(|field| field.len()).sum::<usize>() <= HASHCAT_MAX_NONCES
    }
}

/// The digest length selects hashcat's MD5 or SHA-1 mode; hashcat has no
/// Nortel variant.
pub fn ike_psk_modes(value: &IkePsk) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if value.hashcat_reads() {
        modes.push(crate::Mode::Hashcat(if value.hash_r.len() == 16 {
            5300
        } else {
            5400
        }));
    }
    if value
        .fields()
        .iter()
        .all(|field| field.len() <= JOHN_MAX_FIELD)
    {
        modes.push(crate::Mode::John("IKE"));
    }
    modes
}

fn lower_hex(text: &str, offset: usize) -> Result<(), ParseError> {
    match text
        .bytes()
        .position(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Some(index) => Err(parse::error(
            ParseErrorKind::InvalidHex,
            offset + index,
            "John's IKE fields are lower-case hex",
        )),
        None => Ok(()),
    }
}

fn values(fields: &[(&str, usize)], nortel: bool, john: bool) -> Result<IkePsk, ParseError> {
    let mut decoded = Vec::with_capacity(9);
    for (index, (text, offset)) in fields.iter().enumerate() {
        if john {
            lower_hex(text, *offset)?;
        }
        let value = parse::decode_hex(text, *offset)?;
        if index < 8 && value.len() > JOHN_MAX_FIELD {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                *offset,
                "IKE fields are at most 2048 bytes",
            ));
        }
        decoded.push(value);
    }
    let hash_r = decoded.pop().expect("nine fields");
    if !matches!(hash_r.len(), 16 | 20) {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            fields[8].1,
            "HASH_R is a 16-byte MD5 or 20-byte SHA-1 digest",
        ));
    }
    let mut decoded = decoded.into_iter();
    let mut next = || decoded.next().expect("eight fields");
    let value = IkePsk {
        g_xr: next(),
        g_xi: next(),
        cky_r: next(),
        cky_i: next(),
        sai_b: next(),
        idir_b: next(),
        ni_b: next(),
        nr_b: next(),
        hash_r,
        nortel,
    };
    if !john && !value.hashcat_reads() {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            0,
            "hashcat reads exchange fields of 511 bytes together and nonces of 63",
        ));
    }
    Ok(value)
}

impl Parse for IkePsk {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some(rest) = input.strip_prefix(JOHN_TAG) {
            let nortel = match rest.get(..2) {
                Some("0*") => false,
                Some("1*") => true,
                _ => {
                    return Err(parse::error(
                        ParseErrorKind::InvalidCharacter,
                        JOHN_TAG.len(),
                        "expected `0*` or `1*` after `$ike$*`",
                    ));
                }
            };
            let base = JOHN_TAG.len() + 2;
            let fields = parse::split_fields(&rest[2..], '*', 9)?;
            let fields = fields
                .into_iter()
                .map(|(text, offset)| (text, base + offset))
                .collect::<Vec<_>>();
            return values(&fields, nortel, true);
        }
        let fields = parse::split_fields(input, ':', 9)?;
        values(&fields, false, false)
    }
}

impl Render for IkePsk {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let mut fields = self.fields().map(crate::format::hex).to_vec();
        fields.push(crate::format::hex(&self.hash_r));
        if opts.tool == crate::Tool::John {
            return format!("{JOHN_TAG}{}*{}", u8::from(self.nortel), fields.join("*"));
        }
        fields.join(":")
    }
}
