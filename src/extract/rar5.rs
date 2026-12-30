//! RAR5 archive header and file encryption extraction.

use sha2::{Digest, Sha256};

use super::{
    Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, ReadAt, bounded, budget_exceeded,
    read_failed,
};
use crate::types::Rar5;
use crate::{HashType, HashValue};

pub struct Rar5Extractor;

const SIGNATURE: &[u8] = b"Rar!\x1a\x07\x01\x00";

const HEAD_MAIN: u8 = 0x01;
const HEAD_FILE: u8 = 0x02;
const HEAD_SERVICE: u8 = 0x03;
const HEAD_CRYPT: u8 = 0x04;
const HEAD_END: u8 = 0x05;

const HFL_EXTRA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;

const FHFL_UTIME: u64 = 0x0002;
const FHFL_CRC32: u64 = 0x0004;

const FHEXTRA_CRYPT: u64 = 0x01;
const FHEXTRA_CRYPT_PSWCHECK: u64 = 0x01;

const SIZE_SALT: usize = 16;
const SIZE_IV: usize = 16;
const SIZE_PSWCHECK: usize = 8;
const SIZE_CHECKSUM: usize = 4;

struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn at(data: &'a [u8], position: usize) -> Self {
        Self { data, position }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    fn byte(&mut self) -> Result<u8, ExtractError> {
        let byte = *self
            .data
            .get(self.position)
            .ok_or_else(|| ExtractError::Invalid("truncated RAR5 header".to_owned()))?;
        self.position += 1;
        Ok(byte)
    }

    fn uint32(&mut self) -> Result<u32, ExtractError> {
        let bytes = self.bytes(4)?;
        Ok(u32::from_le_bytes(
            bytes.try_into().expect("four-byte slice"),
        ))
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], ExtractError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| ExtractError::Invalid("RAR5 header length overflow".to_owned()))?;
        let bytes = self
            .data
            .get(self.position..end)
            .ok_or_else(|| ExtractError::Invalid("truncated RAR5 header".to_owned()))?;
        self.position = end;
        Ok(bytes)
    }

    fn vint(&mut self) -> Result<u64, ExtractError> {
        let mut value = 0u64;
        for index in 0..10 {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << (index * 7);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(ExtractError::Invalid(
            "RAR5 variable integer is too long".to_owned(),
        ))
    }

    fn skip(&mut self, len: usize) -> Result<(), ExtractError> {
        self.bytes(len).map(|_| ())
    }
}

/// Reads an encryption record. The inner error is why no line can be written.
fn crypt_record(
    cursor: &mut Cursor<'_>,
    has_iv: bool,
) -> Result<Result<Rar5, &'static str>, ExtractError> {
    if cursor.vint()? != 0 {
        return Ok(Err("RAR5 records with an unknown encryption version"));
    }
    let flags = cursor.vint()?;
    let iterations = cursor.byte()?;
    if iterations > 24 {
        return Ok(Err("RAR5 records with more iterations than RAR allows"));
    }
    let salt = cursor.bytes(SIZE_SALT)?.try_into().expect("salt size");
    let iv = if has_iv {
        cursor.bytes(SIZE_IV)?.try_into().expect("IV size")
    } else {
        [0; SIZE_IV]
    };
    if flags & FHEXTRA_CRYPT_PSWCHECK == 0 {
        return Ok(Err("RAR5 records without a password check value"));
    }
    let password_check: [u8; SIZE_PSWCHECK] = cursor
        .bytes(SIZE_PSWCHECK)?
        .try_into()
        .expect("password check size");
    // Old versions of RAR wrote zeros into service records.
    let checksum = cursor.bytes(SIZE_CHECKSUM)?;
    if Sha256::digest(password_check)[..SIZE_CHECKSUM] != *checksum {
        return Ok(Err("RAR5 records with a damaged password check value"));
    }
    Ok(Ok(Rar5 {
        salt,
        iterations,
        iv,
        password_check,
    }))
}

fn extra_record(extra: &[u8]) -> Result<Option<Result<Rar5, &'static str>>, ExtractError> {
    let mut cursor = Cursor::new(extra);
    while cursor.remaining() > 0 {
        let field_size = cursor.vint()?;
        let field_start = cursor.position;
        let field_type = cursor.vint()?;
        let consumed = cursor.position - field_start;
        let field_size = usize::try_from(field_size)
            .map_err(|_| ExtractError::Invalid("RAR5 extra field is too large".to_owned()))?;
        if field_size < consumed {
            return Err(ExtractError::Invalid(
                "RAR5 extra field is shorter than its type".to_owned(),
            ));
        }
        let payload_len = field_size - consumed;
        let payload = cursor.bytes(payload_len)?;
        if field_type == FHEXTRA_CRYPT {
            let mut field = Cursor::new(payload);
            return crypt_record(&mut field, true).map(Some);
        }
    }
    Ok(None)
}

/// The probe looks for an archive in the first MiB, which also covers most
/// self-extracting stubs; extraction searches the whole file.
const PROBE_WINDOW: u64 = 1 << 20;
/// RAR5 limits a block header to 2 MiB.
const MAX_HEADER: u64 = 2 * 1024 * 1024;

fn read(source: &dyn ReadAt, offset: usize, len: usize) -> Result<Vec<u8>, ExtractError> {
    source
        .read_vec(offset as u64, len as u64)
        .map_err(|error| read_failed(&error, "truncated RAR5 header"))
}

/// Reads every archive whose signature lies in the first `window` bytes. A
/// self-extracting stub can hold the signature in its own code, so one that no
/// archive follows is passed over.
fn hashes(
    source: &dyn ReadAt,
    window: u64,
    first_only: bool,
) -> Result<(Vec<Rar5>, LeftOut), ExtractError> {
    let search = bounded::Prefix::new(source, window.saturating_add(SIGNATURE.len() as u64));
    let mut hashes = Vec::new();
    let mut left_out = LeftOut::default();
    let mut failure = None;
    let mut position = 0;
    let mut archives = 0;
    while let Some(signature) = bounded::find_next(&search, position, SIGNATURE, "RAR5 archive")? {
        position = signature + 1;
        match archive_hashes(source, signature, first_only, &mut hashes, &mut left_out) {
            Ok(end) => {
                archives += 1;
                if first_only && !hashes.is_empty() {
                    break;
                }
                position = position.max(end);
            }
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    match failure {
        Some(error) if hashes.is_empty() => Err(error),
        None if archives == 0 => Err(ExtractError::Unsupported(
            "no RAR5 signature found".to_owned(),
        )),
        _ => Ok((hashes, left_out)),
    }
}

/// Walks the block headers after a signature, reading each header on its own
/// so file data is skipped rather than read. Returns where the walk ended too.
fn archive_hashes(
    source: &dyn ReadAt,
    signature: u64,
    first_only: bool,
    hashes: &mut Vec<Rar5>,
    left_out: &mut LeftOut,
) -> Result<u64, ExtractError> {
    let len = usize::try_from(source.len())
        .map_err(|_| ExtractError::Unsupported("RAR5 archive is too large".to_owned()))?;
    let mut position =
        usize::try_from(signature).expect("signature within the file") + SIGNATURE.len();
    let mut header_crypt = None;

    while position < len {
        let block_start = position;
        let start = read(source, position, (len - position).min(4 + 10))?;
        let mut cursor = Cursor::new(&start);
        let _header_crc = cursor.uint32()?;
        let header_size = cursor.vint()?;
        let size_bytes = cursor.position - 4;
        if header_size > MAX_HEADER {
            return Err(ExtractError::Invalid("RAR5 header is too large".to_owned()));
        }
        let header = read(source, block_start, 4 + size_bytes + header_size as usize)?;
        let mut cursor = Cursor::at(&header, 4 + size_bytes);

        let header_type = cursor.byte()?;
        let flags = cursor.vint()?;
        let mut extra_size = 0u64;
        let mut data_size = 0u64;
        if flags & HFL_EXTRA != 0 {
            extra_size = cursor.vint()?;
        }
        if flags & HFL_DATA != 0 {
            data_size = cursor.vint()?;
        }

        if header_type == HEAD_END {
            break;
        }
        match header_type {
            HEAD_CRYPT => match crypt_record(&mut cursor, false)? {
                Ok(hash) => header_crypt = Some(hash),
                Err(reason) => left_out.add(reason),
            },
            HEAD_MAIN => {
                let _archive_flags = cursor.vint()?;
            }
            HEAD_FILE | HEAD_SERVICE => {
                let file_flags = cursor.vint()?;
                let _unpacked_size = cursor.vint()?;
                let _attributes = cursor.vint()?;
                if file_flags & FHFL_UTIME != 0 {
                    cursor.uint32()?;
                }
                if file_flags & FHFL_CRC32 != 0 {
                    cursor.uint32()?;
                }
                let _compression = cursor.vint()?;
                let _host_os = cursor.vint()?;
                let name_size = cursor.vint()?;
                let name_size = usize::try_from(name_size)
                    .map_err(|_| ExtractError::Invalid("RAR5 name is too large".to_owned()))?;
                cursor.skip(name_size)?;
                if extra_size > 0 {
                    let extra_len = usize::try_from(extra_size).map_err(|_| {
                        ExtractError::Invalid("RAR5 extra area is too large".to_owned())
                    })?;
                    let extra = cursor.bytes(extra_len)?;
                    match extra_record(extra)? {
                        Some(Ok(hash)) => {
                            hashes.push(hash);
                            if first_only {
                                break;
                            }
                        }
                        Some(Err(reason)) => left_out.add(reason),
                        None => {}
                    }
                }
            }
            _ => {}
        }

        let next = header_start_next(block_start, header_size, size_bytes, data_size)?;
        if header_type == HEAD_CRYPT {
            if let Some(mut hash) = header_crypt.take() {
                let iv_start = next;
                let iv_end = iv_start
                    .checked_add(SIZE_IV)
                    .ok_or_else(|| ExtractError::Invalid("RAR5 header IV overflow".to_owned()))?;
                let iv = source
                    .read_vec(iv_start as u64, (iv_end - iv_start) as u64)
                    .map_err(|_| {
                        ExtractError::Invalid("truncated encrypted RAR5 header".to_owned())
                    })?;
                hash.iv.copy_from_slice(&iv);
                hashes.push(hash);
            }
            break;
        }
        position = next;
    }
    Ok(position as u64)
}

fn header_start_next(
    block_start: usize,
    header_size: u64,
    size_bytes: usize,
    data_size: u64,
) -> Result<usize, ExtractError> {
    let header_size = usize::try_from(header_size)
        .map_err(|_| ExtractError::Invalid("RAR5 header is too large".to_owned()))?;
    let data_size = usize::try_from(data_size)
        .map_err(|_| ExtractError::Invalid("RAR5 data is too large".to_owned()))?;
    block_start
        .checked_add(4)
        .and_then(|value| value.checked_add(size_bytes))
        .and_then(|value| value.checked_add(header_size))
        .and_then(|value| value.checked_add(data_size))
        .ok_or_else(|| ExtractError::Invalid("RAR5 block overflow".to_owned()))
}

impl Extractor for Rar5Extractor {
    fn slug(&self) -> &'static str {
        Rar5::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match hashes(artifact.primary(), PROBE_WINDOW, true) {
            Ok((hashes, _)) if !hashes.is_empty() => Probe::yes("RAR5 encrypted header or file"),
            Err(error) if budget_exceeded(&error) => Probe::maybe(error.to_string()),
            Ok((_, left_out)) => match left_out.report(artifact, false) {
                Err(reason) => Probe::unsupported(reason.to_string()),
                Ok(()) => Probe::No,
            },
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (hashes, left_out) = hashes(artifact.primary(), u64::MAX, false)?;
        left_out.report(artifact, !hashes.is_empty())?;
        if hashes.is_empty() {
            return Err(ExtractError::Unsupported(
                "no encrypted RAR5 records found".to_owned(),
            ));
        }
        Ok(hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
