//! Outlook PST and OST mail-store password checksum extraction.

use std::collections::HashSet;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, budget_exceeded};
use crate::types::Pst;
use crate::{HashType, HashValue};

pub struct PstExtractor;

const SIGNATURE: &[u8] = b"!BDN";
const HEADER_SIZE: usize = 564;
const PASSWORD_PROPERTY: &[u8] = &[0xff, 0x67, 0x03, 0x00];

/// Offset of `bCryptMethod` in the two header forms, by [MS-PST] 2.2.2.6.
const ANSI_METHOD: usize = 0x1cd;
const UNICODE_METHOD: usize = 0x201;

const ENCRYPTION_NONE: u8 = 0;
const ENCRYPTION_COMPRESSIBLE: u8 = 1;
const ENCRYPTION_HIGH: u8 = 2;

const COMPRESSIBLE: [u8; 256] = [
    0x47, 0xf1, 0xb4, 0xe6, 0x0b, 0x6a, 0x72, 0x48, 0x85, 0x4e, 0x9e, 0xeb, 0xe2, 0xf8, 0x94, 0x53,
    0xe0, 0xbb, 0xa0, 0x02, 0xe8, 0x5a, 0x09, 0xab, 0xdb, 0xe3, 0xba, 0xc6, 0x7c, 0xc3, 0x10, 0xdd,
    0x39, 0x05, 0x96, 0x30, 0xf5, 0x37, 0x60, 0x82, 0x8c, 0xc9, 0x13, 0x4a, 0x6b, 0x1d, 0xf3, 0xfb,
    0x8f, 0x26, 0x97, 0xca, 0x91, 0x17, 0x01, 0xc4, 0x32, 0x2d, 0x6e, 0x31, 0x95, 0xff, 0xd9, 0x23,
    0xd1, 0x00, 0x5e, 0x79, 0xdc, 0x44, 0x3b, 0x1a, 0x28, 0xc5, 0x61, 0x57, 0x20, 0x90, 0x3d, 0x83,
    0xb9, 0x43, 0xbe, 0x67, 0xd2, 0x46, 0x42, 0x76, 0xc0, 0x6d, 0x5b, 0x7e, 0xb2, 0x0f, 0x16, 0x29,
    0x3c, 0xa9, 0x03, 0x54, 0x0d, 0xda, 0x5d, 0xdf, 0xf6, 0xb7, 0xc7, 0x62, 0xcd, 0x8d, 0x06, 0xd3,
    0x69, 0x5c, 0x86, 0xd6, 0x14, 0xf7, 0xa5, 0x66, 0x75, 0xac, 0xb1, 0xe9, 0x45, 0x21, 0x70, 0x0c,
    0x87, 0x9f, 0x74, 0xa4, 0x22, 0x4c, 0x6f, 0xbf, 0x1f, 0x56, 0xaa, 0x2e, 0xb3, 0x78, 0x33, 0x50,
    0xb0, 0xa3, 0x92, 0xbc, 0xcf, 0x19, 0x1c, 0xa7, 0x63, 0xcb, 0x1e, 0x4d, 0x3e, 0x4b, 0x1b, 0x9b,
    0x4f, 0xe7, 0xf0, 0xee, 0xad, 0x3a, 0xb5, 0x59, 0x04, 0xea, 0x40, 0x55, 0x25, 0x51, 0xe5, 0x7a,
    0x89, 0x38, 0x68, 0x52, 0x7b, 0xfc, 0x27, 0xae, 0xd7, 0xbd, 0xfa, 0x07, 0xf4, 0xcc, 0x8e, 0x5f,
    0xef, 0x35, 0x9c, 0x84, 0x2b, 0x15, 0xd5, 0x77, 0x34, 0x49, 0xb6, 0x12, 0x0a, 0x7f, 0x71, 0x88,
    0xfd, 0x9d, 0x18, 0x41, 0x7d, 0x93, 0xd8, 0x58, 0x2c, 0xce, 0xfe, 0x24, 0xaf, 0xde, 0xb8, 0x36,
    0xc8, 0xa1, 0x80, 0xa6, 0x99, 0x98, 0xa8, 0x2f, 0x0e, 0x81, 0x65, 0x73, 0xe4, 0xc2, 0xa2, 0x8a,
    0xd4, 0xe1, 0x11, 0xd0, 0x08, 0x8b, 0x2a, 0xf2, 0xed, 0x9a, 0x64, 0x3f, 0xc1, 0x6c, 0xf9, 0xec,
];

struct Header {
    is_64_bit: bool,
    encryption: u8,
}

fn header(data: &[u8]) -> Result<Header, ExtractError> {
    if data.len() < SIGNATURE.len() || &data[..4] != SIGNATURE {
        return Err(ExtractError::Unsupported("not a PST file".to_owned()));
    }
    if data.len() < HEADER_SIZE {
        return Err(ExtractError::Invalid(
            "truncated PST file header".to_owned(),
        ));
    }
    let content_type = u16::from_le_bytes([data[8], data[9]]);
    if !matches!(content_type, 0x4d53 | 0x4f53) {
        return Err(ExtractError::Unsupported(
            "not a PST or OST message store".to_owned(),
        ));
    }
    let version = u16::from_le_bytes([data[10], data[11]]);
    let is_64_bit = match version {
        14 | 15 => false,
        21 | 23.. => true,
        other => {
            return Err(ExtractError::Unsupported(format!(
                "unsupported PST data version 0x{other:04x}"
            )));
        }
    };
    let encryption = data[if is_64_bit {
        UNICODE_METHOD
    } else {
        ANSI_METHOD
    }];
    if !matches!(
        encryption,
        ENCRYPTION_NONE | ENCRYPTION_COMPRESSIBLE | ENCRYPTION_HIGH
    ) {
        return Err(ExtractError::Unsupported(format!(
            "unsupported PST encryption type {encryption}"
        )));
    }
    Ok(Header {
        is_64_bit,
        encryption,
    })
}

fn collect(data: &[u8], values: &mut Vec<[u8; 4]>, seen: &mut HashSet<[u8; 4]>) {
    for offset in memchr::memmem::find_iter(data, PASSWORD_PROPERTY) {
        let Some(bytes) = data.get(offset + 4..offset + 8) else {
            continue;
        };
        let value = u32::from_le_bytes(bytes.try_into().expect("four bytes"));
        let digest = value.to_be_bytes();
        if value != 0 && value != u32::MAX && seen.insert(digest) {
            values.push(digest);
        }
    }
}

fn read_header(source: &dyn ReadAt) -> Result<Header, ExtractError> {
    let len = source.len().min(HEADER_SIZE as u64);
    let data = source
        .read_vec(0, len)
        .map_err(|error| ExtractError::Invalid(format!("cannot read PST header: {error}")))?;
    header(&data)
}

/// Scans the whole store for the password property in 1 MiB chunks that
/// overlap by a record, decoding each chunk as well when the store uses
/// compressible encryption, a byte-for-byte substitution.
fn parse(artifact: &Artifact) -> Result<Vec<Pst>, ExtractError> {
    const CHUNK: u64 = 1 << 20;
    const OVERLAP: u64 = 7;
    let source = artifact.primary();
    let header = read_header(source)?;
    if header.encryption == ENCRYPTION_HIGH {
        return Err(ExtractError::Unsupported(
            "PST high encryption requires a per-block key".to_owned(),
        ));
    }
    let mut values = Vec::new();
    let mut seen = HashSet::new();
    let mut offset = 0;
    while offset < source.len() {
        let chunk = source
            .read_vec(offset, (source.len() - offset).min(CHUNK))
            .map_err(|error| {
                ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
            })?;
        collect(&chunk, &mut values, &mut seen);
        if header.encryption == ENCRYPTION_COMPRESSIBLE {
            let decoded: Vec<u8> = chunk
                .iter()
                .map(|byte| COMPRESSIBLE[*byte as usize])
                .collect();
            collect(&decoded, &mut values, &mut seen);
        }
        if (chunk.len() as u64) <= OVERLAP {
            break;
        }
        offset += chunk.len() as u64 - OVERLAP;
    }
    if values.is_empty() {
        return Err(ExtractError::Unsupported(
            "no PST password checksum found".to_owned(),
        ));
    }

    Ok(values.into_iter().map(|digest| Pst { digest }).collect())
}

impl Extractor for PstExtractor {
    fn slug(&self) -> &'static str {
        Pst::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        if artifact.primary().is_empty() {
            return Probe::No;
        }
        match read_header(artifact.primary()) {
            Ok(header) if header.encryption == ENCRYPTION_HIGH => {
                Probe::unsupported("PST high encryption requires a per-block key")
            }
            Ok(header) => {
                match parse(artifact) {
                    Err(error) if !budget_exceeded(&error) => {
                        return Probe::unsupported("PST message store without a password");
                    }
                    _ => {}
                }
                let kind = if header.is_64_bit { "64-bit" } else { "32-bit" };
                Probe::yes(format!("PST message store header ({kind})"))
            }
            Err(ExtractError::Unsupported(reason)) if reason == "not a PST file" => Probe::No,
            Err(error) => Probe::maybe(error.to_string()),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
