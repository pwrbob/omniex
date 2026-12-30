//! Apple Secure Notes extraction from `NoteStore.sqlite` databases.

use std::str;

use super::sqlite::{Database, parse_record};
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::AppleSecureNotes;
use crate::{HashType, HashValue};

pub struct AppleSecureNotesExtractor;

const NOTES_TABLE: &str = "ZICCLOUDSYNCINGOBJECT";
const SALT_LENGTH: usize = 16;
const DIGEST_LENGTH: usize = 24;

fn push_column(segment: &str, columns: &mut Vec<String>) {
    let Some(token) = segment.split_whitespace().next() else {
        return;
    };
    let token = token.trim_matches(|character| {
        matches!(character, '"' | '\'' | '`' | '[' | ']') || character.is_whitespace()
    });
    if token.is_empty() {
        return;
    }
    let keyword = token.to_ascii_uppercase();
    if matches!(
        keyword.as_str(),
        "CONSTRAINT" | "PRIMARY" | "UNIQUE" | "CHECK" | "FOREIGN"
    ) {
        return;
    }
    columns.push(token.to_owned());
}

fn column_names(sql: &[u8]) -> Result<Vec<String>, ExtractError> {
    let text = str::from_utf8(sql)
        .map_err(|_| ExtractError::Invalid("notes schema is not UTF-8".to_owned()))?;
    let start = text
        .find('(')
        .ok_or_else(|| ExtractError::Invalid("notes schema has no column list".to_owned()))?;
    let end = text
        .rfind(')')
        .ok_or_else(|| ExtractError::Invalid("notes schema has no column list".to_owned()))?;
    if end <= start {
        return Err(ExtractError::Invalid(
            "notes schema has an invalid column list".to_owned(),
        ));
    }
    let body = &text[start + 1..end];
    let mut columns = Vec::new();
    let mut segment = String::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    for character in body.chars() {
        if let Some(closing) = quote {
            segment.push(character);
            if character == closing {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' | '`' => {
                quote = Some(character);
                segment.push(character);
            }
            '[' => {
                quote = Some(']');
                segment.push(character);
            }
            '(' => {
                depth += 1;
                segment.push(character);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                segment.push(character);
            }
            ',' if depth == 0 => {
                push_column(&segment, &mut columns);
                segment.clear();
            }
            _ => segment.push(character),
        }
    }
    push_column(&segment, &mut columns);
    Ok(columns)
}

fn table_root(db: &Database<'_>, name: &str) -> Result<Option<(u32, Vec<String>)>, ExtractError> {
    let mut found = None;
    db.walk_table(1, &mut |payload, _| {
        let values = parse_record(payload)?;
        if values.len() < 5
            || values[0].text() != Some(b"table")
            || values[1].text() != Some(name.as_bytes())
        {
            return Ok(());
        }
        let Some(root) = values[3].int().and_then(|page| u32::try_from(page).ok()) else {
            return Ok(());
        };
        let Some(sql) = values[4].text() else {
            return Ok(());
        };
        found = Some((root, column_names(sql)?));
        Ok(())
    })?;
    Ok(found)
}

fn parse(artifact: &Artifact) -> Result<Vec<AppleSecureNotes>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if data.is_empty() {
        return Err(ExtractError::Invalid(
            "Apple Notes database is empty".to_owned(),
        ));
    }
    let db = Database::new(&data)?;
    let (root, columns) = table_root(&db, NOTES_TABLE)?
        .ok_or_else(|| ExtractError::Unsupported("no Apple Notes crypto table".to_owned()))?;
    let index = |name: &str| {
        columns
            .iter()
            .position(|column| column.eq_ignore_ascii_case(name))
    };
    let pk = index("Z_PK")
        .ok_or_else(|| ExtractError::Unsupported("notes table has no Z_PK".to_owned()))?;
    let iterations = index("ZCRYPTOITERATIONCOUNT").ok_or_else(|| {
        ExtractError::Unsupported("notes table has no ZCRYPTOITERATIONCOUNT".to_owned())
    })?;
    let salt = index("ZCRYPTOSALT")
        .ok_or_else(|| ExtractError::Unsupported("notes table has no ZCRYPTOSALT".to_owned()))?;
    let wrapped = index("ZCRYPTOWRAPPEDKEY").ok_or_else(|| {
        ExtractError::Unsupported("notes table has no ZCRYPTOWRAPPEDKEY".to_owned())
    })?;
    let verifier = index("ZCRYPTOVERIFIER").ok_or_else(|| {
        ExtractError::Unsupported("notes table has no ZCRYPTOVERIFIER".to_owned())
    })?;

    let mut hashes = Vec::new();
    db.walk_table(root, &mut |payload, rowid| {
        let values = parse_record(payload)?;
        let Some(iterations) = values
            .get(iterations)
            .and_then(|value| value.int())
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| *value > 0)
        else {
            return Ok(());
        };
        let Some(salt) = values.get(salt).and_then(|value| value.blob()) else {
            return Ok(());
        };
        let digest = values
            .get(wrapped)
            .and_then(|value| value.blob())
            .or_else(|| values.get(verifier).and_then(|value| value.blob()));
        let Some(digest) = digest else {
            return Ok(());
        };
        let version = values
            .get(pk)
            .and_then(|value| value.int())
            .unwrap_or(rowid);
        let version = u32::try_from(version)
            .map_err(|_| ExtractError::Invalid("invalid Apple Notes Z_PK".to_owned()))?;
        if salt.len() != SALT_LENGTH {
            return Err(ExtractError::Invalid(
                "Apple Notes salt must be 16 bytes".to_owned(),
            ));
        }
        if digest.len() != DIGEST_LENGTH {
            return Err(ExtractError::Invalid(
                "Apple Notes digest must be 24 bytes".to_owned(),
            ));
        }
        hashes.push(AppleSecureNotes {
            version,
            iterations,
            salt: crate::format::hex(salt),
            digest: digest.try_into().expect("twenty-four-byte digest"),
        });
        Ok(())
    })?;
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no protected Apple Notes records".to_owned(),
        ));
    }
    Ok(hashes)
}

impl Extractor for AppleSecureNotesExtractor {
    fn slug(&self) -> &'static str {
        AppleSecureNotes::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Apple Notes crypto records"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
