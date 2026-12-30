//! Kerberos 5, etype 23, TGS-REP, rendered as
//! `$krb5tgs$23$*<user>$<realm>$<spn>*$<checksum>$<ciphertext>`, with only the
//! SPN as `$krb5tgs$23$*<spn>*$<checksum>$<ciphertext>`, or without the account
//! as `$krb5tgs$23$<checksum>$<ciphertext>`. hashcat and John read all three.

use std::borrow::Cow;

use crate::parse;
use crate::{
    HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Kerberos 5, etype 23, TGS-REP hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Kerberos 5, etype 23, TGS-REP",
    slug = "krb5tgs23",
    hashcat = [13100, 35300],
    john = ["krb5tgs"],
    modes_fn = krb5tgs23_modes,
)]
pub struct Krb5Tgs23 {
    /// Kerberos username (if recorded)
    #[field(role = username, encoding = ascii)]
    pub username: Option<String>,

    /// Kerberos realm (if recorded)
    #[field(role = other, encoding = ascii)]
    pub realm: Option<String>,

    /// Service principal name (if recorded)
    #[field(role = other, encoding = ascii)]
    pub spn: Option<String>,

    /// 16-byte checksum
    #[field(role = digest, encoding = hex)]
    pub checksum: [u8; 16],

    /// Ciphertext
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,
}

const TAG: &str = "$krb5tgs$23$";
/// hashcat reads at least 32 bytes of ciphertext, John at least 40.
const HASHCAT_MIN_CIPHERTEXT: usize = 32;
const JOHN_MIN_CIPHERTEXT: usize = 40;
const HASHCAT_MAX_CIPHERTEXT: usize = 20479;
/// hashcat keeps the account, with its `*` and `*$`, in 512 bytes.
const HASHCAT_MAX_ACCOUNT: usize = 511;

/// Both tools read the line with or without the account.
pub fn krb5tgs23_modes(value: &Krb5Tgs23) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if value.ciphertext.len() <= HASHCAT_MAX_CIPHERTEXT
        && value.account(Tool::Hashcat).len() <= HASHCAT_MAX_ACCOUNT
    {
        modes.extend([crate::Mode::Hashcat(13100), crate::Mode::Hashcat(35300)]);
    }
    if value.ciphertext.len() >= JOHN_MIN_CIPHERTEXT {
        modes.push(crate::Mode::John("krb5tgs"));
    }
    modes
}

/// The SPN as a tool reads it. John ends a line's hash at a `:`, so the port
/// goes after a `~`, as impacket's GetUserSPNs writes it.
pub(super) fn spn_for(spn: &str, tool: Tool) -> Cow<'_, str> {
    match tool {
        Tool::John => Cow::Owned(spn.replace(':', "~")),
        Tool::Hashcat => Cow::Borrowed(spn),
    }
}

impl Krb5Tgs23 {
    /// The account part as written, `*<user>$<realm>$<spn>*$` or `*<spn>*$`, or empty.
    fn account(&self, tool: Tool) -> String {
        let spn = self.spn.as_deref().map(|spn| spn_for(spn, tool));
        match (&self.username, &self.realm, &spn) {
            (Some(username), Some(realm), Some(spn)) => format!("*{username}${realm}${spn}*$"),
            (None, None, Some(spn)) => format!("*{spn}*$"),
            _ => String::new(),
        }
    }
}

/// Splits `<user>$<realm>$<spn>`; an account without these three parts is an
/// SPN alone. The name of a computer account ends with `$`, so with more
/// separators than two the user name keeps every `$` before the realm.
fn split_account(account: &str) -> [Option<String>; 3] {
    let own = |text: &str| Some(text.to_owned());
    let mut fields = account.split('$');
    let (Some(username), Some(realm), Some(spn)) = (fields.next(), fields.next(), fields.next())
    else {
        return [None, None, own(account)];
    };
    if fields.next().is_none() {
        return [own(username), own(realm), own(spn)];
    }
    let name = username.len();
    let dollars = account[name..].bytes().take_while(|&b| b == b'$').count();
    let (username, rest) = (&account[..name + dollars - 1], &account[name + dollars..]);
    match rest.split_once('$') {
        Some((realm, spn)) => [own(username), own(realm), own(spn)],
        None => [None, None, own(account)],
    }
}

impl Parse for Krb5Tgs23 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let ([username, realm, spn], rest, base) = match rest.strip_prefix('*') {
            Some(account) => {
                let (account, rest, base) = parse::split_once(account, '*', TAG.len() + 1)?;
                let rest = parse::strip_prefix(rest, "$", base)?;
                (split_account(account), rest, base + 1)
            }
            None => ([None, None, None], rest, TAG.len()),
        };
        let (checksum, ciphertext, ciphertext_offset) = parse::split_once(rest, '$', base)?;
        let ciphertext = parse::decode_hex(ciphertext, ciphertext_offset)?;
        if ciphertext.len() < HASHCAT_MIN_CIPHERTEXT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                ciphertext_offset,
                "Kerberos TGS-REP ciphertexts are at least 32 bytes",
            ));
        }
        Ok(Self {
            username,
            realm,
            spn,
            checksum: parse::decode_hex_field::<16>(checksum, base, "checksum")?,
            ciphertext,
        })
    }
}

impl Render for Krb5Tgs23 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}{}${}",
            self.account(opts.tool),
            crate::format::hex(self.checksum),
            crate::format::hex(&self.ciphertext)
        )
    }
}
