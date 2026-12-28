//! Parsing helpers shared by concrete hash types.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};

use crate::{ParseError, ParseErrorKind};

/// Builds an error for empty input.
#[must_use]
pub fn empty() -> ParseError {
    ParseError {
        kind: ParseErrorKind::Empty,
        offset: 0,
        message: "input is empty".to_owned(),
    }
}

/// Builds a parse error.
#[must_use]
pub fn error(kind: ParseErrorKind, offset: usize, message: impl Into<String>) -> ParseError {
    ParseError {
        kind,
        offset,
        message: message.into(),
    }
}

/// Strips a required prefix.
pub fn strip_prefix<'a>(input: &'a str, prefix: &str, base: usize) -> Result<&'a str, ParseError> {
    input.strip_prefix(prefix).ok_or_else(|| {
        error(
            ParseErrorKind::InvalidCharacter,
            base,
            format!("expected prefix `{prefix}`"),
        )
    })
}

/// Splits once on `separator`, returning the parts and the offset of the
/// second part.
pub fn split_once(
    input: &str,
    separator: char,
    base: usize,
) -> Result<(&str, &str, usize), ParseError> {
    let Some(index) = input.find(separator) else {
        return Err(error(
            ParseErrorKind::InvalidCharacter,
            base + input.len(),
            format!("expected `{separator}`"),
        ));
    };

    let next = index + separator.len_utf8();
    Ok((&input[..index], &input[next..], base + next))
}

/// Decodes a string of hexadecimal bytes.
///
/// `base` is the byte offset of `input` in the original hash string.
pub fn decode_hex(input: &str, base: usize) -> Result<Vec<u8>, ParseError> {
    if !input.len().is_multiple_of(2) {
        return Err(error(
            ParseErrorKind::InvalidLength,
            base + input.len(),
            "hexadecimal value must have an even number of digits",
        ));
    }

    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);

    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        let high = hex_digit(pair[0]).ok_or_else(|| {
            error(
                ParseErrorKind::InvalidHex,
                base + index * 2,
                "invalid hexadecimal digit",
            )
        })?;
        let low = hex_digit(pair[1]).ok_or_else(|| {
            error(
                ParseErrorKind::InvalidHex,
                base + index * 2 + 1,
                "invalid hexadecimal digit",
            )
        })?;
        out.push((high << 4) | low);
    }

    Ok(out)
}

/// Decodes a standard base64 value with padding.
///
/// `base` is the byte offset of `input` in the original hash string.
pub fn decode_base64(input: &str, base: usize) -> Result<Vec<u8>, ParseError> {
    if input.is_empty() {
        return Err(error(
            ParseErrorKind::InvalidBase64,
            base,
            "base64 value is empty",
        ));
    }

    STANDARD
        .decode(input)
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .map_err(|failure| {
            let offset = match failure {
                base64::DecodeError::InvalidByte(index, _)
                | base64::DecodeError::InvalidLastSymbol(index, _)
                | base64::DecodeError::InvalidLength(index) => base + index,
                _ => base,
            };

            error(ParseErrorKind::InvalidBase64, offset, "invalid base64")
        })
}

/// Decodes a base64url value without padding.
pub fn decode_base64url(input: &str, base: usize) -> Result<Vec<u8>, ParseError> {
    if input.is_empty() {
        return Err(error(
            ParseErrorKind::InvalidBase64,
            base,
            "base64url value is empty",
        ));
    }
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| error(ParseErrorKind::InvalidBase64, base, "invalid base64url"))
}

/// Decodes a base64 field of exactly `N` bytes, with a field name in the error
/// message.
pub fn decode_base64_field<const N: usize>(
    input: &str,
    base: usize,
    field: &str,
) -> Result<[u8; N], ParseError> {
    let bytes = decode_base64(input, base)?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        error(
            ParseErrorKind::InvalidLength,
            base,
            format!("{field} must be {N} bytes, found {}", bytes.len()),
        )
    })
}

/// Parses an unsigned decimal field: digits only, without a sign.
pub fn decimal<T: std::str::FromStr>(
    input: &str,
    base: usize,
    field: &str,
) -> Result<T, ParseError> {
    if input.is_empty() || !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(error(
            ParseErrorKind::InvalidCharacter,
            base,
            format!("{field} must be a decimal number"),
        ));
    }
    input.parse().map_err(|_| {
        error(
            ParseErrorKind::InvalidLength,
            base,
            format!("{field} is out of range"),
        )
    })
}

/// Parses a decimal field that may be negative: digits only, after an optional
/// `-`.
pub fn signed_decimal<T: std::str::FromStr>(
    input: &str,
    base: usize,
    field: &str,
) -> Result<T, ParseError> {
    let digits = input.strip_prefix('-').unwrap_or(input);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(error(
            ParseErrorKind::InvalidCharacter,
            base,
            format!("{field} must be a decimal number"),
        ));
    }
    input.parse().map_err(|_| {
        error(
            ParseErrorKind::InvalidLength,
            base,
            format!("{field} is out of range"),
        )
    })
}

/// Parses an iteration count, which must be at least 1.
pub fn iterations(input: &str, base: usize) -> Result<u32, ParseError> {
    match decimal(input, base, "iteration count")? {
        0 => Err(error(
            ParseErrorKind::InvalidLength,
            base,
            "iteration count must be at least 1",
        )),
        count => Ok(count),
    }
}

/// Decodes passlib's adapted base64, which writes `.` for `+` and drops the
/// padding. Standard base64 is accepted too.
///
/// `base` is the byte offset of `input` in the original hash string.
pub fn decode_adapted_base64(input: &str, base: usize) -> Result<Vec<u8>, ParseError> {
    decode_base64(&input.replace('.', "+"), base)
}

/// Decodes exactly `N` hexadecimal bytes.
pub fn decode_hex_array<const N: usize>(input: &str, base: usize) -> Result<[u8; N], ParseError> {
    let bytes = decode_hex(input, base)?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        error(
            ParseErrorKind::InvalidLength,
            base,
            format!("expected {N} bytes, found {}", bytes.len()),
        )
    })
}

/// Decodes a hexadecimal field of exactly `N` bytes, with a field name in the
/// error message.
pub fn decode_hex_field<const N: usize>(
    input: &str,
    base: usize,
    field: &str,
) -> Result<[u8; N], ParseError> {
    if input.len() != N * 2 {
        return Err(error(
            ParseErrorKind::InvalidLength,
            base,
            format!("{field} must be {} hexadecimal digits", N * 2),
        ));
    }
    decode_hex_array::<N>(input, base)
}

/// Decodes a hexadecimal digest of `N` bytes, bare or after one of the `tags`
/// that John writes before it, such as `$MD4$`. A tag names the algorithm, so
/// only the type it belongs to may list it.
pub fn tagged_digest<const N: usize>(input: &str, tags: &[&str]) -> Result<[u8; N], ParseError> {
    if input.is_empty() {
        return Err(empty());
    }
    let (digest, base) = strip_tag(input, tags);
    decode_hex_field(digest, base, "digest")
}

/// Decodes a hexadecimal digest of a type with several output sizes. `forms`
/// lists each tag with the digest sizes it may precede; the empty tag stands
/// for a bare digest and comes last.
pub fn sized_digest(input: &str, forms: &[(&str, &[usize])]) -> Result<Vec<u8>, ParseError> {
    if input.is_empty() {
        return Err(empty());
    }
    let (tag, sizes) = forms
        .iter()
        .copied()
        .find(|(tag, _)| input.starts_with(tag))
        .unwrap_or_default();
    let digest = decode_hex(&input[tag.len()..], tag.len())?;
    if !sizes.contains(&digest.len()) {
        return Err(error(
            ParseErrorKind::InvalidLength,
            tag.len(),
            format!("a digest of {} bytes is not one of {sizes:?}", digest.len()),
        ));
    }
    Ok(digest)
}

/// Strips the first of `tags` that starts `input`, if any, and returns the
/// rest with its offset.
#[must_use]
pub fn strip_tag<'a>(input: &'a str, tags: &[&str]) -> (&'a str, usize) {
    tags.iter()
        .find_map(|tag| Some((input.strip_prefix(tag)?, tag.len())))
        .unwrap_or((input, 0))
}

/// Fields of John's `$dynamic_<n>$<digest>$<salt>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicLine<'a> {
    /// Digest text
    pub digest: &'a str,
    /// Offset of the digest
    pub digest_offset: usize,
    /// Salt bytes
    pub salt: Vec<u8>,
    /// Offset of the salt
    pub salt_offset: usize,
}

impl DynamicLine<'_> {
    /// The salt as text.
    pub fn salt_text(&self) -> Result<String, ParseError> {
        String::from_utf8(self.salt.clone()).map_err(|_| {
            error(
                ParseErrorKind::InvalidCharacter,
                self.salt_offset,
                "salt must be UTF-8",
            )
        })
    }
}

/// Reads the `$dynamic_<number>$` spelling that John writes to its pot file
/// for a format built on that dynamic script. The salt may be `HEX$` and
/// hexadecimal digits. Returns `None` for a line without this tag.
pub fn dynamic_line(input: &str, number: u32) -> Result<Option<DynamicLine<'_>>, ParseError> {
    let tag = format!("$dynamic_{number}$");
    let Some(rest) = input.strip_prefix(&tag) else {
        return Ok(None);
    };
    let (digest, salt, salt_offset) = split_once(rest, '$', tag.len())?;
    let (salt, salt_offset) = match salt.strip_prefix("HEX$") {
        Some(hex) => (decode_hex(hex, salt_offset + 4)?, salt_offset + 4),
        None => (salt.as_bytes().to_vec(), salt_offset),
    };
    Ok(Some(DynamicLine {
        digest,
        digest_offset: tag.len(),
        salt,
        salt_offset,
    }))
}

/// Splits `input` into exactly `count` fields separated by `separator`.
///
/// Each returned field carries its byte offset in `input`. When `input` is
/// part of a longer line, use [`split_fields_at`].
pub fn split_fields(
    input: &str,
    separator: char,
    count: usize,
) -> Result<Vec<(&str, usize)>, ParseError> {
    split_fields_at(input, 0, separator, count)
}

/// Splits `input`, which starts at the byte offset `base` of the original hash
/// string, into exactly `count` fields separated by `separator`.
///
/// Each returned field carries its byte offset in the original hash string.
pub fn split_fields_at(
    input: &str,
    base: usize,
    separator: char,
    count: usize,
) -> Result<Vec<(&str, usize)>, ParseError> {
    let mut fields = Vec::with_capacity(count);
    let mut offset = base;

    for (index, field) in input.split(separator).enumerate() {
        if index >= count {
            return Err(error(
                ParseErrorKind::InvalidLength,
                offset,
                format!("expected {count} fields separated by `{separator}`"),
            ));
        }
        fields.push((field, offset));
        offset += field.len() + separator.len_utf8();
    }

    if fields.len() != count {
        return Err(error(
            ParseErrorKind::InvalidLength,
            base + input.len(),
            format!("expected {count} fields separated by `{separator}`"),
        ));
    }

    Ok(fields)
}

/// Reads the separated fields of a hash line in order, keeping track of the
/// offsets that parse errors report.
#[derive(Debug, Clone)]
pub struct FieldReader<'a> {
    rest: Option<&'a str>,
    separator: char,
    next: usize,
    offset: usize,
}

impl<'a> FieldReader<'a> {
    /// Starts after the required `tag`, which may be empty.
    pub fn new(input: &'a str, tag: &str, separator: char) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(empty());
        }
        let rest = strip_prefix(input, tag, 0)?;
        Ok(Self {
            rest: Some(rest),
            separator,
            next: tag.len(),
            offset: tag.len(),
        })
    }

    /// Whether every field has been read.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.rest.is_none()
    }

    /// Offset of the field read last.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Builds an error at the field read last.
    #[must_use]
    pub fn error(&self, kind: ParseErrorKind, message: impl Into<String>) -> ParseError {
        error(kind, self.offset, message)
    }

    /// Reads one field as text.
    pub fn text(&mut self, field: &str) -> Result<&'a str, ParseError> {
        let Some(rest) = self.rest else {
            return Err(error(
                ParseErrorKind::InvalidLength,
                self.next,
                format!("missing {field}"),
            ));
        };
        self.offset = self.next;
        let (text, rest) = match rest.split_once(self.separator) {
            Some((text, rest)) => (text, Some(rest)),
            None => (rest, None),
        };
        self.rest = rest;
        self.next += text.len() + rest.map_or(0, |_| self.separator.len_utf8());
        Ok(text)
    }

    /// Reads everything that is left, separators included.
    pub fn remainder(&mut self, field: &str) -> Result<&'a str, ParseError> {
        let Some(rest) = self.rest.take() else {
            return Err(error(
                ParseErrorKind::InvalidLength,
                self.next,
                format!("missing {field}"),
            ));
        };
        self.offset = self.next;
        self.next += rest.len();
        Ok(rest)
    }

    /// Reads a field that must equal `value`.
    pub fn expect(&mut self, value: &str, field: &str) -> Result<(), ParseError> {
        if self.text(field)? == value {
            return Ok(());
        }
        Err(self.error(
            ParseErrorKind::InvalidCharacter,
            format!("{field} must be `{value}`"),
        ))
    }

    /// Reads an unsigned decimal field.
    pub fn decimal<T: std::str::FromStr>(&mut self, field: &str) -> Result<T, ParseError> {
        let text = self.text(field)?;
        decimal(text, self.offset, field)
    }

    /// Reads a decimal field that may be negative.
    pub fn signed_decimal<T: std::str::FromStr>(&mut self, field: &str) -> Result<T, ParseError> {
        let text = self.text(field)?;
        signed_decimal(text, self.offset, field)
    }

    /// Reads a decimal field that must be at most `max`.
    pub fn decimal_max(&mut self, field: &str, max: u32) -> Result<u32, ParseError> {
        let value = self.decimal(field)?;
        if value > max {
            return Err(self.error(
                ParseErrorKind::InvalidLength,
                format!("{field} must be at most {max}"),
            ));
        }
        Ok(value)
    }

    /// Reads an iteration count, which must be at least 1.
    pub fn iterations(&mut self) -> Result<u32, ParseError> {
        let text = self.text("iteration count")?;
        iterations(text, self.offset)
    }

    /// Reads a hexadecimal field of at most `max` bytes.
    pub fn hex(&mut self, field: &str, max: usize) -> Result<Vec<u8>, ParseError> {
        let bytes = decode_hex(self.text(field)?, self.offset)?;
        if bytes.len() > max {
            return Err(self.error(
                ParseErrorKind::InvalidLength,
                format!("{field} must be at most {max} bytes"),
            ));
        }
        Ok(bytes)
    }

    /// Reads a hexadecimal field of exactly `N` bytes.
    pub fn hex_array<const N: usize>(&mut self, field: &str) -> Result<[u8; N], ParseError> {
        let text = self.text(field)?;
        decode_hex_field(text, self.offset, field)
    }

    /// Reads a byte count followed by a hexadecimal field of that length.
    pub fn sized_hex(&mut self, field: &str, max: usize) -> Result<Vec<u8>, ParseError> {
        let length: usize = self.decimal(&format!("{field} length"))?;
        self.hex_of_length(field, length, max)
    }

    /// Reads a hexadecimal field whose length an earlier field gave.
    pub fn hex_of_length(
        &mut self,
        field: &str,
        length: usize,
        max: usize,
    ) -> Result<Vec<u8>, ParseError> {
        let bytes = self.hex(field, max)?;
        if bytes.len() != length {
            return Err(self.error(
                ParseErrorKind::InvalidLength,
                format!("{field} is {} bytes, not {length}", bytes.len()),
            ));
        }
        Ok(bytes)
    }

    /// Reads a byte count of `N` followed by a hexadecimal field of `N` bytes.
    pub fn sized_hex_array<const N: usize>(&mut self, field: &str) -> Result<[u8; N], ParseError> {
        self.expect(&N.to_string(), &format!("{field} length"))?;
        self.hex_array(field)
    }

    /// Rejects fields after the last one that was read.
    pub fn finish(self) -> Result<(), ParseError> {
        match self.rest {
            None => Ok(()),
            Some(_) => Err(error(
                ParseErrorKind::InvalidLength,
                self.next,
                "unexpected field at the end",
            )),
        }
    }
}

/// Validates the byte length of a text field.
pub fn check_text_length(
    value: &str,
    base: usize,
    max: usize,
    field: &str,
) -> Result<(), ParseError> {
    if value.len() > max {
        return Err(error(
            ParseErrorKind::InvalidLength,
            base,
            format!("{field} must be at most {max} bytes"),
        ));
    }
    Ok(())
}

/// Rejects non-ASCII text before it is sliced at fixed byte offsets.
pub fn check_ascii(value: &str, base: usize, field: &str) -> Result<(), ParseError> {
    match value.bytes().position(|byte| !byte.is_ascii()) {
        Some(index) => Err(error(
            ParseErrorKind::InvalidCharacter,
            base + index,
            format!("{field} must be ASCII"),
        )),
        None => Ok(()),
    }
}

/// Validates that a field is hexadecimal and has an even number of digits.
pub fn check_hex(value: &str, base: usize, field: &str) -> Result<(), ParseError> {
    if !value.len().is_multiple_of(2) {
        return Err(error(
            ParseErrorKind::InvalidLength,
            base + value.len(),
            format!("{field} must have an even number of hexadecimal digits"),
        ));
    }
    decode_hex(value, base).map(|_| ())
}

/// Validates that a field is hexadecimal and exactly `len` digits long.
pub fn check_hex_length(
    value: &str,
    base: usize,
    len: usize,
    field: &str,
) -> Result<(), ParseError> {
    if value.len() != len {
        return Err(error(
            ParseErrorKind::InvalidLength,
            base,
            format!("{field} must be {len} hexadecimal digits"),
        ));
    }
    check_hex(value, base, field)
}

/// Validates that a field is exactly `len` characters of crypt(3) base64
/// (`./0-9A-Za-z`).
pub fn check_crypt64(value: &str, base: usize, len: usize, field: &str) -> Result<(), ParseError> {
    if value.len() != len {
        return Err(error(
            ParseErrorKind::InvalidLength,
            base,
            format!("{field} must be {len} characters"),
        ));
    }
    match value
        .bytes()
        .position(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'/')))
    {
        Some(index) => Err(error(
            ParseErrorKind::InvalidCharacter,
            base + index,
            format!("{field} contains a character outside `./0-9A-Za-z`"),
        )),
        None => Ok(()),
    }
}

/// Fields of a crypt(3) line in the format of SHA-crypt.
pub struct RoundsCrypt<'a> {
    /// Explicit round count, if any
    pub rounds: Option<u32>,
    /// Salt
    pub salt: &'a str,
    /// Digest in crypt(3) base64
    pub digest: &'a str,
}

/// Parses `<tag>[rounds=<n>$]<salt>$<digest>`, with a salt of at most
/// `max_salt` characters and a digest of exactly `digest_len`.
pub fn rounds_crypt<'a>(
    input: &'a str,
    tag: &str,
    max_salt: usize,
    digest_len: usize,
) -> Result<RoundsCrypt<'a>, ParseError> {
    let mut fields = FieldReader::new(input, tag, '$')?;
    let mut salt = fields.text("salt")?;
    let mut rounds = None;
    if let Some(count) = salt.strip_prefix("rounds=") {
        rounds = Some(iterations(count, fields.offset() + "rounds=".len())?);
        salt = fields.text("salt")?;
    }
    check_text_length(salt, fields.offset(), max_salt, "salt")?;
    let digest = fields.text("digest")?;
    check_crypt64(digest, fields.offset(), digest_len, "digest")?;
    fields.finish()?;
    Ok(RoundsCrypt {
        rounds,
        salt,
        digest,
    })
}

/// Validates a canonical `8-4-4-4-12` UUID and, when given, its version.
pub fn check_uuid(
    value: &str,
    base: usize,
    field: &str,
    version: Option<u8>,
) -> Result<(), ParseError> {
    let bytes = value.as_bytes();
    let shaped = bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        });
    if !shaped {
        return Err(error(
            ParseErrorKind::InvalidLength,
            base,
            format!("{field} must be a canonical UUID"),
        ));
    }
    if let Some(version) = version
        && bytes[14] != b'0' + version
    {
        return Err(error(
            ParseErrorKind::InvalidCharacter,
            base + 14,
            format!("{field} must be version {version}"),
        ));
    }
    Ok(())
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals_are_digits_with_a_sign_only_where_allowed() {
        assert_eq!(decimal::<u8>("007", 0, "count").unwrap(), 7);
        assert_eq!(signed_decimal::<i32>("-4", 0, "flags").unwrap(), -4);
        assert_eq!(signed_decimal::<i32>("4", 0, "flags").unwrap(), 4);
        for text in ["", "+4", "-", "--4", "-+4", "4-", " 4", "4 ", "0x4"] {
            let error = signed_decimal::<i32>(text, 9, "flags").unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::InvalidCharacter, "{text}");
            assert_eq!(error.offset, 9);
        }
        for text in ["", "+4", "-4"] {
            let error = decimal::<i32>(text, 9, "count").unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::InvalidCharacter, "{text}");
        }
        for error in [
            decimal::<u8>("256", 9, "count").unwrap_err(),
            signed_decimal::<i8>("-129", 9, "count").unwrap_err(),
        ] {
            assert_eq!(
                (error.kind, error.offset),
                (ParseErrorKind::InvalidLength, 9)
            );
        }
    }

    #[test]
    fn split_fields_at_reports_offsets_in_the_whole_line() {
        let fields = split_fields_at("a*bc*d", 5, '*', 3).unwrap();
        assert_eq!(fields, [("a", 5), ("bc", 7), ("d", 10)]);
        assert_eq!(split_fields_at("a*b", 5, '*', 3).unwrap_err().offset, 8);
        assert_eq!(split_fields_at("a*b*c", 5, '*', 2).unwrap_err().offset, 9);
    }

    #[test]
    fn decodes_lower_and_upper_hex() {
        assert_eq!(decode_hex("00aF", 0).unwrap(), vec![0x00, 0xaf]);
    }

    #[test]
    fn rejects_odd_length() {
        let error = decode_hex("abc", 4).unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::InvalidLength);
        assert_eq!(error.offset, 7);
    }

    #[test]
    fn reports_absolute_offset_for_bad_digit() {
        let error = decode_hex("zz", 10).unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::InvalidHex);
        assert_eq!(error.offset, 10);
    }
}
