//! Password hashes embedded in SQL dumps and table exports.

use super::{
    Artifact, ExtractError, Extracted, Extractor, Probe, for_each_list_part, probe_text, read_list,
    text_start,
};
use crate::types::{
    Mssql2000, Mssql2005, Mssql2012, Mssql2025, Mysql323, MysqlA, MysqlSha1, OracleH, OracleSha1,
    OracleT, ScramSha256,
};
use crate::{HashType, HashValue, Parse, ParseOptions};

fn separates(character: char) -> bool {
    character.is_whitespace() || matches!(character, '\'' | '"' | ',' | '(' | ')' | ';')
}

fn found<T>(hashes: Vec<T>) -> Result<Vec<T>, ExtractError> {
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no matching password hashes found".to_owned(),
        ));
    }
    Ok(hashes)
}

fn extract<T>(artifact: &Artifact, prefix: Option<&str>) -> Result<Vec<T>, ExtractError>
where
    T: Parse + HashType + HashValue + 'static,
{
    words(artifact, prefix, true)
}

/// Parses each word, and with `named` also what follows a `user:` in it.
fn words<T>(artifact: &Artifact, prefix: Option<&str>, named: bool) -> Result<Vec<T>, ExtractError>
where
    T: Parse + HashType + HashValue + 'static,
{
    let opts = ParseOptions::default();
    let parse = |token: &str| {
        let candidate = prefix
            .and_then(|prefix| token.strip_prefix(prefix))
            .unwrap_or(token);
        // hashcat's form without the star is any SHA-1 digest.
        if T::SLUG == MysqlSha1::SLUG && !candidate.starts_with('*') {
            return None;
        }
        T::parse(candidate, &opts).ok()
    };
    let mut hashes = Vec::new();
    for_each_list_part(artifact, "SQL dump", |text| {
        hashes.extend(
            text.split(separates)
                .filter(|token| !token.is_empty())
                .filter_map(|token| {
                    parse(token).or_else(|| parse(token.split_once(':').filter(|_| named)?.1))
                }),
        );
    })?;
    found(hashes)
}

/// The value that MySQL stores for `caching_sha2_password`: `$A$`, the cost in
/// three hex digits, `$`, a salt of 20 bytes and a digest of 43 characters.
fn stored_mysql_a(value: &[u8]) -> Option<MysqlA> {
    let rest = value.strip_prefix(STORED_TAG)?;
    let (cost, rest) = rest.split_at_checked(3)?;
    let cost = u16::from_str_radix(std::str::from_utf8(cost).ok()?, 16).ok()?;
    let (salt, digest) = rest.strip_prefix(b"$")?.split_first_chunk()?;
    let digest = std::str::from_utf8(digest.get(..STORED_DIGEST)?).ok()?;
    let crypt64 = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'/');
    (cost > 0 && salt.is_ascii() && digest.bytes().all(crypt64)).then(|| MysqlA {
        cost,
        salt: *salt,
        digest: digest.to_owned(),
    })
}

const STORED_TAG: &[u8] = b"$A$";
const STORED_TAG_HEX: &str = "244124";
const STORED_DIGEST: usize = 43;
const STORED_LENGTH: usize = 3 + 3 + 1 + 20 + STORED_DIGEST;

/// Undoes the escapes of a MySQL string literal, for one stored value.
fn unescape(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(STORED_LENGTH);
    let mut bytes = text.iter().copied();
    while out.len() < STORED_LENGTH
        && let Some(byte) = bytes.next()
    {
        out.push(match byte {
            b'\\' => match bytes.next() {
                Some(b'0') => 0,
                Some(b'b') => 8,
                Some(b'n') => b'\n',
                Some(b'r') => b'\r',
                Some(b't') => b'\t',
                Some(b'Z') => 0x1a,
                Some(other) => other,
                None => break,
            },
            other => other,
        });
    }
    out
}

/// Reads hashcat's lines and the values in dumps of the `user` table, as
/// strings and as hex literals.
fn extract_mysql_a(artifact: &Artifact) -> Result<Vec<MysqlA>, ExtractError> {
    // The longest form of a value, as hex or with every byte escaped.
    const LONGEST: usize = 2 * STORED_LENGTH;
    let mut hashes = extract::<MysqlA>(artifact, None).unwrap_or_default();
    let (mut strings, mut literals) = (Vec::new(), Vec::new());
    // A salt can hold a line break, so a value can go on in the next part.
    let mut text = String::new();
    let mut scan = |text: &str, end: usize| {
        let starts = |tag| text.match_indices(tag).map(|(at, _)| at);
        for at in starts("$A$").take_while(|at| *at < end) {
            let value = &text.as_bytes()[at..];
            // A salt can hold a backslash that a plain export does not escape.
            strings.extend(stored_mysql_a(&unescape(value)).or_else(|| stored_mysql_a(value)));
        }
        for at in starts(STORED_TAG_HEX).take_while(|at| *at < end) {
            let value = text
                .get(at..at + LONGEST)
                .and_then(|digits| hex::decode(digits).ok());
            literals.extend(value.and_then(|value| stored_mysql_a(&value)));
        }
    };
    for_each_list_part(artifact, "SQL dump", |part| {
        text.push_str(part);
        let mut end = text.len().saturating_sub(LONGEST);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        scan(&text, end);
        text.drain(..end);
    })?;
    scan(&text, text.len());
    hashes.extend(strings);
    hashes.extend(literals);
    found(hashes)
}

/// Whether a text is SQL, or a list of nothing but MySQL 3 hashes. In others,
/// 16 hex digits are as likely an identifier or an initialization vector.
fn holds_hashes(artifact: &Artifact) -> bool {
    let Some(text) = text_start(artifact).and_then(|start| read_list(&start, "SQL dump").ok())
    else {
        return false;
    };
    let lower = text.to_ascii_lowercase();
    let sql = [
        "insert into",
        "create table",
        "create user",
        "identified by",
        "set password",
        "mysql",
    ];
    let options = ParseOptions::default();
    sql.iter().any(|words| lower.contains(words))
        || text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .all(|line| Mysql323::parse(line, &options).is_ok())
}

const EVIDENCE: &str = "SQL password hash value";

macro_rules! sql_extractor {
    ($name:ident, $ty:ty, $prefix:expr) => {
        pub struct $name;
        impl Extractor for $name {
            fn slug(&self) -> &'static str {
                <$ty>::SLUG
            }
            fn probe(&self, artifact: &Artifact) -> Probe {
                // A MySQL 3 hash is 16 hex digits, as half an LM hash is, so a
                // `user:hash` line does not tell what it holds.
                let short = <$ty>::SLUG == Mysql323::SLUG;
                match probe_text(artifact, EVIDENCE, |text| {
                    words::<$ty>(text, $prefix, !short)
                }) {
                    Probe::Yes(_) if short && !holds_hashes(artifact) => {
                        Probe::maybe("16 hex digits, which can be a MySQL 3 hash")
                    }
                    probe => probe,
                }
            }
            fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
                Ok(extract::<$ty>(artifact, $prefix)?
                    .into_iter()
                    .map(|hash| Box::new(hash) as Box<dyn HashValue>)
                    .collect())
            }
        }
    };
}

sql_extractor!(Mysql323Extractor, Mysql323, None);
sql_extractor!(MysqlSha1Extractor, MysqlSha1, None);
sql_extractor!(Mssql2000Extractor, Mssql2000, None);
sql_extractor!(Mssql2005Extractor, Mssql2005, None);
sql_extractor!(Mssql2012Extractor, Mssql2012, None);
sql_extractor!(Mssql2025Extractor, Mssql2025, None);
sql_extractor!(ScramSha256Extractor, ScramSha256, None);
sql_extractor!(OracleHExtractor, OracleH, Some("H:"));
sql_extractor!(OracleSha1Extractor, OracleSha1, Some("S:"));
sql_extractor!(OracleTExtractor, OracleT, Some("T:"));

pub struct MysqlAExtractor;

impl Extractor for MysqlAExtractor {
    fn slug(&self) -> &'static str {
        MysqlA::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        probe_text(artifact, EVIDENCE, extract_mysql_a)
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(extract_mysql_a(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
