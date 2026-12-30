//! Bitcoin Core `wallet.dat` extraction from Berkeley DB and SQLite files.

use std::collections::HashSet;

use super::{
    Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, ReadAt, budget_exceeded,
};
use crate::types::BitcoinWallet;
use crate::{HashType, HashValue};

pub struct BitcoinWalletExtractor;

const PAGE_HEADER: usize = 26;
const BTREE_MAGIC: u32 = 0x0005_3162;
const P_LBTREE: u8 = 5;
const B_KEYDATA: u8 = 1;
const B_OVERFLOW: u8 = 3;

/// Byte order of a Berkeley DB file, which is that of the machine that wrote
/// it. Bitcoin's own records inside are always little-endian.
#[derive(Clone, Copy)]
struct Order {
    big: bool,
}

impl Order {
    fn u16(self, data: &[u8], offset: usize) -> Option<u16> {
        let bytes = data.get(offset..offset + 2)?.try_into().ok()?;
        Some(if self.big {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        })
    }

    fn u32(self, data: &[u8], offset: usize) -> Option<u32> {
        let value = u32_at(data, offset)?;
        Some(if self.big { value.swap_bytes() } else { value })
    }
}

fn u16_be_at(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn compact_size(data: &[u8], offset: &mut usize) -> Result<u64, ExtractError> {
    let first = *data
        .get(*offset)
        .ok_or_else(|| ExtractError::Invalid("truncated Bitcoin wallet record".to_owned()))?;
    *offset += 1;
    let (value, width) = match first {
        0..=252 => (u64::from(first), 0),
        253 => (0, 2),
        254 => (0, 4),
        255 => (0, 8),
    };
    if width == 0 {
        return Ok(value);
    }
    let bytes = data
        .get(*offset..*offset + width)
        .ok_or_else(|| ExtractError::Invalid("truncated Bitcoin wallet record".to_owned()))?;
    *offset += width;
    let value = match width {
        2 => u64::from(u16::from_le_bytes([bytes[0], bytes[1]])),
        4 => u64::from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
        8 => u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        _ => unreachable!(),
    };
    Ok(value)
}

fn compact_bytes<'a>(data: &'a [u8], offset: &mut usize) -> Result<&'a [u8], ExtractError> {
    let length = usize::try_from(compact_size(data, offset)?)
        .map_err(|_| ExtractError::Invalid("Bitcoin wallet record is too large".to_owned()))?;
    let end = (*offset)
        .checked_add(length)
        .ok_or_else(|| ExtractError::Invalid("Bitcoin wallet record overflow".to_owned()))?;
    let bytes = data
        .get(*offset..end)
        .ok_or_else(|| ExtractError::Invalid("truncated Bitcoin wallet record".to_owned()))?;
    *offset = end;
    Ok(bytes)
}

fn item(page: &[u8], order: Order, index: usize) -> Option<Result<Vec<u8>, ExtractError>> {
    let offset = usize::from(order.u16(page, PAGE_HEADER + index * 2)?);
    let entry = page.get(offset..)?;
    let kind = *entry.get(2)?;
    match kind & 0x7f {
        B_KEYDATA => {
            let length = usize::from(order.u16(entry, 0)?);
            Some(
                entry.get(3..3 + length).map(<[u8]>::to_vec).ok_or_else(|| {
                    ExtractError::Invalid("truncated Bitcoin wallet item".to_owned())
                }),
            )
        }
        B_OVERFLOW => Some(Err(ExtractError::Unsupported(
            "Bitcoin wallet record is stored on an overflow page".to_owned(),
        ))),
        _ => None,
    }
}

fn parse_record(value: &[u8]) -> Result<BitcoinWallet, ExtractError> {
    let mut offset = 0;
    let master = compact_bytes(value, &mut offset)?.to_vec();
    let salt = compact_bytes(value, &mut offset)?.to_vec();
    let method = u32_at(value, offset)
        .ok_or_else(|| ExtractError::Invalid("truncated Bitcoin derivation method".to_owned()))?;
    offset += 4;
    let rounds = u32_at(value, offset)
        .ok_or_else(|| ExtractError::Invalid("truncated Bitcoin round count".to_owned()))?;
    if method != 0 {
        return Err(ExtractError::Unsupported(
            "Bitcoin wallet uses an unknown key derivation method".to_owned(),
        ));
    }
    let expected = match salt.len() {
        8 => 48,
        18 => 80,
        _ => {
            return Err(ExtractError::Unsupported(
                "Bitcoin wallet uses an unsupported salt size".to_owned(),
            ));
        }
    };
    if master.len() != expected {
        return Err(ExtractError::Unsupported(
            "Bitcoin wallet uses an unsupported master key size".to_owned(),
        ));
    }
    Ok(BitcoinWallet {
        master,
        salt,
        rounds: u64::from(rounds),
        ckey: Vec::new(),
        public_key: Vec::new(),
    })
}

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";

fn sqlite_page_size(source: &dyn ReadAt) -> Result<Option<usize>, ExtractError> {
    let mut header = [0u8; 18];
    if source.read_exact_at(0, &mut header).is_err() || &header[..16] != SQLITE_MAGIC {
        return Ok(None);
    }
    let raw = u16::from_be_bytes([header[16], header[17]]);
    let size = if raw == 1 { 65536 } else { usize::from(raw) };
    if !(512..=65536).contains(&size) || !size.is_power_of_two() {
        return Err(ExtractError::Invalid(
            "Bitcoin wallet SQLite page size is invalid".to_owned(),
        ));
    }
    Ok(Some(size))
}

fn sqlite_varint(data: &[u8], offset: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for index in 0..9 {
        let byte = *data.get(*offset)?;
        *offset += 1;
        // The ninth byte holds eight bits.
        if index == 8 {
            return Some((value << 8) | u64::from(byte));
        }
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn sqlite_value<'a>(data: &'a [u8], offset: &mut usize, serial: u64) -> Option<&'a [u8]> {
    let length = match serial {
        0 | 8 | 9 | 10 | 11 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        5 => 6,
        6 | 7 => 8,
        value if value >= 12 => usize::try_from((value - 12) / 2).ok()?,
        _ => return None,
    };
    let end = offset.checked_add(length)?;
    let value = data.get(*offset..end)?;
    *offset = end;
    Some(value)
}

fn sqlite_row(page: &[u8], offset: usize) -> Option<(&[u8], &[u8])> {
    let mut cursor = offset;
    let payload = usize::try_from(sqlite_varint(page, &mut cursor)?).ok()?;
    let _rowid = sqlite_varint(page, &mut cursor)?;
    let payload = page.get(cursor..cursor.checked_add(payload)?)?;
    let mut header = 0usize;
    let header_size = usize::try_from(sqlite_varint(payload, &mut header)?).ok()?;
    if header_size > payload.len() || header_size < header {
        return None;
    }
    let key = sqlite_varint(payload, &mut header)?;
    let value = sqlite_varint(payload, &mut header)?;
    if header > header_size {
        return None;
    }
    let mut body = header_size;
    let key = sqlite_value(payload, &mut body, key)?;
    let value = sqlite_value(payload, &mut body, value)?;
    Some((key, value))
}

/// Record names only Bitcoin Core wallets have, encrypted or not.
const WALLET_RECORDS: [&[u8]; 6] = [
    b"minversion",
    b"bestblock_nomerkle",
    b"orderposnext",
    b"keymeta",
    b"walletdescriptor",
    b"mkey",
];

/// What a wallet file holds, as far as it was read.
#[derive(Default)]
struct Found {
    values: Vec<BitcoinWallet>,
    left_out: LeftOut,
    /// Whether a record of a Bitcoin Core wallet was seen.
    wallet: bool,
}

impl Found {
    fn record(&mut self, key: &[u8], value: Result<&[u8], ExtractError>) {
        let Ok(name) = compact_bytes(key, &mut 0) else {
            return;
        };
        self.wallet |= WALLET_RECORDS.contains(&name);
        if name != b"mkey" {
            return;
        }
        match value.and_then(parse_record) {
            Ok(value) if !self.values.contains(&value) => self.values.push(value),
            Ok(_) => {}
            Err(error) => self.left_out.add(format!(
                "Bitcoin master key records that cannot be used: {error}"
            )),
        }
    }
}

/// Reads one page after the other until `found` has what the caller wants.
fn pages(
    source: &dyn ReadAt,
    page_size: usize,
    first_only: bool,
    found: &mut Found,
    read_page: fn(&[u8], Order, &mut Found),
    order: Order,
) -> Result<(), ExtractError> {
    let mut data = vec![0; page_size];
    for page in 0..source.len() / page_size as u64 {
        source
            .read_exact_at(page * page_size as u64, &mut data)
            .map_err(|error| {
                ExtractError::Invalid(format!("cannot read Bitcoin wallet: {error}"))
            })?;
        read_page(&data, order, found);
        if first_only && !found.values.is_empty() {
            break;
        }
    }
    Ok(())
}

fn sqlite_page(data: &[u8], _: Order, found: &mut Found) {
    if data[0] != 0x0d {
        return;
    }
    let cells = usize::from(u16_be_at(data, 3).unwrap_or(0));
    if cells > (data.len() - 8) / 2 {
        return;
    }
    let mut seen = HashSet::new();
    for index in 0..cells {
        let Some(cell) = u16_be_at(data, 8 + index * 2).map(usize::from) else {
            continue;
        };
        if seen.insert(cell)
            && let Some((key, value)) = sqlite_row(data, cell)
        {
            found.record(key, Ok(value));
        }
    }
}

fn btree_page(data: &[u8], order: Order, found: &mut Found) {
    if data[25] != P_LBTREE {
        return;
    }
    let entries = usize::from(order.u16(data, 20).unwrap_or(0));
    if !entries.is_multiple_of(2) || entries > (data.len() - PAGE_HEADER) / 2 {
        return;
    }
    for pair in 0..entries / 2 {
        let (Some(Ok(key)), Some(value)) =
            (item(data, order, pair * 2), item(data, order, pair * 2 + 1))
        else {
            continue;
        };
        found.record(
            &key,
            match &value {
                Ok(value) => Ok(value),
                Err(error) => Err(error.clone()),
            },
        );
    }
}

fn btree_page_size(source: &dyn ReadAt) -> Result<(usize, Order), ExtractError> {
    let mut header = [0; PAGE_HEADER];
    source
        .read_exact_at(0, &mut header)
        .map_err(|_| ExtractError::Invalid("Bitcoin wallet is too short".to_owned()))?;
    let order = [false, true]
        .map(|big| Order { big })
        .into_iter()
        .find(|order| order.u32(&header, 12) == Some(BTREE_MAGIC))
        .ok_or_else(|| {
            ExtractError::Unsupported("not a Berkeley DB btree or SQLite wallet".to_owned())
        })?;
    order
        .u32(&header, 20)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (512..=65536).contains(size) && size.is_power_of_two())
        .map(|size| (size, order))
        .ok_or_else(|| ExtractError::Invalid("Bitcoin wallet page size is invalid".to_owned()))
}

fn scan(source: &dyn ReadAt, first_only: bool, found: &mut Found) -> Result<(), ExtractError> {
    if source.is_empty() {
        return Err(ExtractError::Invalid("Bitcoin wallet is empty".to_owned()));
    }
    if let Some(page_size) = sqlite_page_size(source)? {
        let order = Order { big: true };
        return pages(source, page_size, first_only, found, sqlite_page, order);
    }
    let (page_size, order) = btree_page_size(source)?;
    pages(source, page_size, first_only, found, btree_page, order)
}

const NOT_ENCRYPTED: &str = "Bitcoin wallet has no encrypted master key";

impl Extractor for BitcoinWalletExtractor {
    fn slug(&self) -> &'static str {
        BitcoinWallet::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let mut found = Found::default();
        let result = scan(artifact.primary(), true, &mut found);
        if !found.values.is_empty() {
            return Probe::yes("Bitcoin Core wallet.dat mkey record");
        }
        match result {
            Err(error) if found.wallet && budget_exceeded(&error) => {
                Probe::maybe("a Bitcoin Core wallet too large to look for its master key")
            }
            Ok(()) if found.wallet => Probe::unsupported(
                found
                    .left_out
                    .report(artifact, false)
                    .err()
                    .map_or_else(|| NOT_ENCRYPTED.to_owned(), |error| error.to_string()),
            ),
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let mut found = Found::default();
        scan(artifact.primary(), false, &mut found)?;
        found.left_out.report(artifact, !found.values.is_empty())?;
        if found.values.is_empty() {
            return Err(ExtractError::Unsupported(NOT_ENCRYPTED.to_owned()));
        }
        Ok(found
            .values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
