//! 7-Zip archive AES encryption extraction.

use lzma_rs::decompress::raw::LzmaProperties;

use super::{
    Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded, budget_exceeded,
    read_failed,
};
use crate::types::{SEVENZIP_TRUNCATED, SevenZip};
use crate::{HashType, HashValue};

pub struct SevenZipExtractor;

const SIGNATURE: &[u8] = b"7z\xbc\xaf\x27\x1c";

const END: u8 = 0x00;
const HEADER: u8 = 0x01;
const ARCHIVE_PROPERTIES: u8 = 0x02;
const ADD_STREAMS_INFO: u8 = 0x03;
const MAIN_STREAMS_INFO: u8 = 0x04;
const PACK_INFO: u8 = 0x06;
const UNPACK_INFO: u8 = 0x07;
const SUBSTREAMS_INFO: u8 = 0x08;
const SIZE: u8 = 0x09;
const CRC: u8 = 0x0a;
const FOLDER: u8 = 0x0b;
const UNPACK_SIZE: u8 = 0x0c;
const NUM_UNPACK_STREAM: u8 = 0x0d;
const ENCODED_HEADER: u8 = 0x17;

const LZMA1: u8 = 1;
const LZMA2: u8 = 2;

const AES: &[u8] = &[0x06, 0xf1, 0x07, 0x01];

/// Largest decoded header accepted from an encoded 7-Zip header.
///
/// The header lists names, sizes, attributes, and CRCs, so even archives
/// with hundreds of thousands of entries stay well below this.
const ENCODED_HEADER_LIMIT: u64 = 64 * 1024 * 1024;
/// The probe looks for an archive in the first MiB, which also covers most
/// self-extracting stubs; extraction searches the whole file.
const PROBE_WINDOW: u64 = 1 << 20;
/// Encrypted folders larger than this are emitted in 7z2john's truncated
/// form when AES padding allows John's padding check.
const MAX_INLINE: u64 = 64 * 1024 * 1024;

fn read(
    source: &dyn ReadAt,
    offset: usize,
    len: usize,
    what: &str,
) -> Result<Vec<u8>, ExtractError> {
    source
        .read_vec(offset as u64, len as u64)
        .map_err(|error| read_failed(&error, &format!("truncated 7-Zip {what}")))
}

struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn byte(&mut self) -> Result<u8, ExtractError> {
        let byte = *self
            .data
            .get(self.position)
            .ok_or_else(|| ExtractError::Invalid("truncated 7-Zip header".to_owned()))?;
        self.position += 1;
        Ok(byte)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], ExtractError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| ExtractError::Invalid("7-Zip length overflow".to_owned()))?;
        let bytes = self
            .data
            .get(self.position..end)
            .ok_or_else(|| ExtractError::Invalid("truncated 7-Zip header".to_owned()))?;
        self.position = end;
        Ok(bytes)
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    fn uint32(&mut self) -> Result<u32, ExtractError> {
        let bytes = self.bytes(4)?;
        Ok(u32::from_le_bytes(
            bytes.try_into().expect("four-byte slice"),
        ))
    }

    fn uint64(&mut self) -> Result<u64, ExtractError> {
        let bytes = self.bytes(8)?;
        Ok(u64::from_le_bytes(
            bytes.try_into().expect("eight-byte slice"),
        ))
    }

    fn number(&mut self) -> Result<u64, ExtractError> {
        let first = self.byte()?;
        if first & 0x80 == 0 {
            return Ok(u64::from(first));
        }
        let mut value = u64::from(self.byte()?);
        let mut mask = 0x80u8;
        for index in 1..8 {
            mask >>= 1;
            if first & mask == 0 {
                let high = u64::from(first & (mask - 1));
                value |= high << (index * 8);
                return Ok(value);
            }
            value |= u64::from(self.byte()?) << (index * 8);
        }
        Ok(value)
    }

    fn id(&mut self) -> Result<Vec<u8>, ExtractError> {
        let number = self.number()?;
        Ok(number_to_id(number))
    }

    fn skip_data(&mut self) -> Result<(), ExtractError> {
        let len = self.byte()? as usize;
        self.bytes(len).map(|_| ())
    }
}

fn number_to_id(number: u64) -> Vec<u8> {
    if number == 0 {
        return vec![0];
    }
    let mut id = Vec::new();
    let mut value = number;
    while value > 0 {
        id.push((value & 0xff) as u8);
        value >>= 8;
    }
    id.reverse();
    id
}

fn wait_for_id(cursor: &mut Cursor<'_>, wanted: u8) -> Result<bool, ExtractError> {
    loop {
        let id = cursor.id()?;
        if id == [wanted] {
            return Ok(true);
        }
        if id == [END] {
            return Ok(false);
        }
        cursor.skip_data()?;
    }
}

fn boolean_vector(cursor: &mut Cursor<'_>, count: usize) -> Result<Vec<bool>, ExtractError> {
    if count.div_ceil(8) > cursor.remaining() {
        return Err(ExtractError::Invalid("truncated 7-Zip header".to_owned()));
    }
    let mut values = Vec::with_capacity(count);
    let mut byte = 0u8;
    let mut mask = 0u8;
    for _ in 0..count {
        if mask == 0 {
            byte = cursor.byte()?;
            mask = 0x80;
        }
        values.push(byte & mask != 0);
        mask >>= 1;
    }
    Ok(values)
}

fn boolean_vector_check_all(
    cursor: &mut Cursor<'_>,
    count: usize,
) -> Result<Vec<bool>, ExtractError> {
    let all = cursor.byte()?;
    if all == 1 {
        // Each item has a four-byte value.
        if count.saturating_mul(4) > cursor.remaining() {
            return Err(ExtractError::Invalid("truncated 7-Zip header".to_owned()));
        }
        Ok(vec![true; count])
    } else {
        boolean_vector(cursor, count)
    }
}

/// CRCs of the items whose bit is set; only those have a value.
fn digests(cursor: &mut Cursor<'_>, count: usize) -> Result<Vec<Option<u32>>, ExtractError> {
    boolean_vector_check_all(cursor, count)?
        .into_iter()
        .map(|is_defined| is_defined.then(|| cursor.uint32()).transpose())
        .collect()
}

struct Coder {
    /// Index of its first input stream in the folder.
    first_input: usize,
    codec_id: Vec<u8>,
    attributes: Vec<u8>,
}

struct Folder {
    coders: Vec<Coder>,
    main_stream: usize,
    output_streams: usize,
    /// Input streams that read a pack stream, in the order of those: one unless
    /// coders such as BCJ2 take more. Coders number their inputs in turn.
    packed_inputs: Vec<usize>,
}

struct PackInfo {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
}

struct UnpackInfo {
    folders: Vec<Folder>,
    digests: Vec<Option<u32>>,
    unpack_sizes: Vec<u64>,
    main_unpack_size_index: Vec<usize>,
    coder_unpack_sizes: Vec<usize>,
}

struct SubstreamsInfo {
    unpack_sizes: Vec<u64>,
    digests: Vec<Option<u32>>,
    /// Per folder, the index of its first file in `unpack_sizes`.
    first_file: Vec<Option<usize>>,
    /// Per folder, the index of its first file's CRC in `digests`, when the
    /// CRC is listed there rather than in the folder.
    first_digest: Vec<Option<usize>>,
}

struct StreamsInfo {
    pack: Option<PackInfo>,
    unpack: Option<UnpackInfo>,
    substreams: Option<SubstreamsInfo>,
}

fn read_pack_info(cursor: &mut Cursor<'_>) -> Result<PackInfo, ExtractError> {
    let pack_pos = cursor.number()?;
    let count = usize::try_from(cursor.number()?)
        .map_err(|_| ExtractError::Invalid("7-Zip pack count is too large".to_owned()))?;
    if !wait_for_id(cursor, SIZE)? {
        return Err(ExtractError::Invalid(
            "7-Zip pack info has no sizes".to_owned(),
        ));
    }
    let mut pack_sizes = Vec::with_capacity(count.min(cursor.remaining()));
    for _ in 0..count {
        pack_sizes.push(cursor.number()?);
    }
    loop {
        let id = cursor.id()?;
        if id == [END] {
            return Ok(PackInfo {
                pack_pos,
                pack_sizes,
            });
        }
        if id == [CRC] {
            digests(cursor, count)?;
        } else {
            cursor.skip_data()?;
        }
    }
}

fn read_folder(cursor: &mut Cursor<'_>) -> Result<Folder, ExtractError> {
    let count = usize::try_from(cursor.number()?)
        .map_err(|_| ExtractError::Invalid("7-Zip coder count is too large".to_owned()))?;
    let mut coders = Vec::with_capacity(count.min(cursor.remaining()));
    let mut input_streams = 0usize;
    let mut output_streams = 0usize;
    for _ in 0..count {
        let main = cursor.byte()?;
        if main & 0xc0 != 0 {
            return Err(ExtractError::Invalid(
                "7-Zip coder has unsupported flags".to_owned(),
            ));
        }
        let codec_len = usize::from(main & 0x0f);
        if codec_len > 8 {
            return Err(ExtractError::Invalid(
                "7-Zip coder id is too long".to_owned(),
            ));
        }
        let codec_id = cursor.bytes(codec_len)?.to_vec();
        let mut inputs = 1usize;
        let mut outputs = 1usize;
        if main & 0x10 != 0 {
            inputs = usize::try_from(cursor.number()?)
                .map_err(|_| ExtractError::Invalid("7-Zip stream count".to_owned()))?;
            outputs = usize::try_from(cursor.number()?)
                .map_err(|_| ExtractError::Invalid("7-Zip stream count".to_owned()))?;
        }
        let first_input = input_streams;
        input_streams = input_streams.saturating_add(inputs);
        output_streams = output_streams.saturating_add(outputs);
        let attributes = if main & 0x20 != 0 {
            let len = usize::try_from(cursor.number()?)
                .map_err(|_| ExtractError::Invalid("7-Zip attributes too large".to_owned()))?;
            cursor.bytes(len)?.to_vec()
        } else {
            Vec::new()
        };
        coders.push(Coder {
            first_input,
            codec_id,
            attributes,
        });
    }

    let mut main_stream = 0;
    let mut packed_inputs = vec![0];
    if input_streams != 1 || output_streams != 1 {
        let limit = cursor.remaining().saturating_add(1);
        if output_streams == 0 || input_streams > limit || output_streams > limit {
            return Err(ExtractError::Invalid(
                "7-Zip folder has invalid stream counts".to_owned(),
            ));
        }
        let mut input_used = vec![false; input_streams];
        let mut output_used = vec![false; output_streams];
        let bind_pairs = output_streams - 1;
        for _ in 0..bind_pairs {
            let input = usize::try_from(cursor.number()?)
                .map_err(|_| ExtractError::Invalid("7-Zip bind pair".to_owned()))?;
            let output = usize::try_from(cursor.number()?)
                .map_err(|_| ExtractError::Invalid("7-Zip bind pair".to_owned()))?;
            if input_used.get(input) != Some(&false) || output_used.get(output) != Some(&false) {
                return Err(ExtractError::Invalid(
                    "7-Zip folder has duplicate bind pairs".to_owned(),
                ));
            }
            input_used[input] = true;
            output_used[output] = true;
        }
        let packed = input_streams.checked_sub(bind_pairs).ok_or_else(|| {
            ExtractError::Invalid("7-Zip folder has too few input streams".to_owned())
        })?;
        if packed == 1 {
            packed_inputs = input_used
                .iter()
                .position(|used| !used)
                .into_iter()
                .collect();
        } else {
            packed_inputs = (0..packed)
                .map(|_| {
                    usize::try_from(cursor.number()?)
                        .map_err(|_| ExtractError::Invalid("7-Zip packed stream".to_owned()))
                })
                .collect::<Result<_, _>>()?;
        }
        main_stream = output_used
            .iter()
            .position(|used| !used)
            .ok_or_else(|| ExtractError::Invalid("7-Zip folder has no main stream".to_owned()))?;
    }

    Ok(Folder {
        coders,
        main_stream,
        output_streams,
        packed_inputs,
    })
}

fn read_unpack_info(cursor: &mut Cursor<'_>) -> Result<UnpackInfo, ExtractError> {
    if !wait_for_id(cursor, FOLDER)? {
        return Err(ExtractError::Invalid("7-Zip unpack info".to_owned()));
    }
    let number_folders = usize::try_from(cursor.number()?)
        .map_err(|_| ExtractError::Invalid("7-Zip folder count".to_owned()))?;
    let external = cursor.byte()?;
    let mut folders = Vec::new();
    let mut main_unpack_size_index = Vec::new();
    let mut coder_unpack_sizes = Vec::new();
    let mut output_total = 0usize;
    for _ in 0..number_folders {
        match external {
            0 => {
                let folder = read_folder(cursor)?;
                main_unpack_size_index.push(folder.main_stream);
                coder_unpack_sizes.push(output_total);
                output_total += folder.output_streams;
                folders.push(folder);
            }
            1 => {
                cursor.number()?;
            }
            _ => {
                return Err(ExtractError::Invalid(
                    "7-Zip unpack info has an invalid external flag".to_owned(),
                ));
            }
        }
    }
    if !wait_for_id(cursor, UNPACK_SIZE)? {
        return Err(ExtractError::Invalid(
            "7-Zip unpack info has no sizes".to_owned(),
        ));
    }
    let mut unpack_sizes = Vec::with_capacity(output_total.min(cursor.remaining()));
    for _ in 0..output_total {
        unpack_sizes.push(cursor.number()?);
    }
    let mut digests_vec = Vec::new();
    loop {
        let id = cursor.id()?;
        if id == [END] {
            break;
        }
        if id == [CRC] {
            digests_vec = digests(cursor, folders.len())?;
        } else {
            cursor.skip_data()?;
        }
    }
    Ok(UnpackInfo {
        folders,
        digests: digests_vec,
        unpack_sizes,
        main_unpack_size_index,
        coder_unpack_sizes,
    })
}

/// A malformed header can leave the stream tables inconsistent; a size that
/// does not exist reads as zero instead of indexing out of bounds.
fn folder_unpack_size(unpack: &UnpackInfo, index: usize) -> u64 {
    unpack
        .coder_unpack_sizes
        .get(index)
        .zip(unpack.main_unpack_size_index.get(index))
        .and_then(|(first, main)| first.checked_add(*main))
        .and_then(|stream| unpack.unpack_sizes.get(stream))
        .copied()
        .unwrap_or(0)
}

fn coder_output_size(unpack: &UnpackInfo, folder: usize, coder: usize) -> u64 {
    let stream = unpack.coder_unpack_sizes[folder] + coder;
    unpack
        .unpack_sizes
        .get(stream)
        .copied()
        .unwrap_or_else(|| folder_unpack_size(unpack, folder))
}

fn read_substreams_info(
    cursor: &mut Cursor<'_>,
    unpack: &UnpackInfo,
) -> Result<SubstreamsInfo, ExtractError> {
    let number_folders = unpack.folders.len();
    let mut unpack_stream_numbers = vec![1usize; number_folders];
    let mut id;
    loop {
        id = cursor.id()?;
        if id == [NUM_UNPACK_STREAM] {
            for slot in &mut unpack_stream_numbers {
                *slot = usize::try_from(cursor.number()?)
                    .map_err(|_| ExtractError::Invalid("7-Zip substream count".to_owned()))?;
            }
        } else if id == [CRC] || id == [SIZE] || id == [END] {
            break;
        } else {
            cursor.skip_data()?;
        }
    }

    let mut unpack_sizes = Vec::new();
    if id == [SIZE] {
        for (folder, count) in unpack_stream_numbers.iter().copied().enumerate() {
            if count == 0 {
                continue;
            }
            let mut total = 0u64;
            for _ in 1..count {
                let size = cursor.number()?;
                unpack_sizes.push(size);
                total = total.checked_add(size).ok_or_else(|| {
                    ExtractError::Invalid("7-Zip substream sizes overflow".to_owned())
                })?;
            }
            let folder_size = folder_unpack_size(unpack, folder);
            let last = folder_size.checked_sub(total).ok_or_else(|| {
                ExtractError::Invalid("7-Zip substream sizes exceed the folder size".to_owned())
            })?;
            unpack_sizes.push(last);
        }
        id = cursor.id()?;
    } else {
        for (folder, count) in unpack_stream_numbers.iter().copied().enumerate() {
            if count > 1 {
                return Err(ExtractError::Invalid(
                    "7-Zip substreams are missing sizes".to_owned(),
                ));
            }
            if count == 1 {
                unpack_sizes.push(folder_unpack_size(unpack, folder));
            }
        }
    }

    let mut number_digests = 0usize;
    let mut first_file = Vec::with_capacity(number_folders);
    let mut first_digest = Vec::with_capacity(number_folders);
    let mut files = 0usize;
    for (folder, count) in unpack_stream_numbers.iter().copied().enumerate() {
        first_file.push((count > 0).then_some(files));
        files = files.saturating_add(count);
        if count != 1 || unpack.digests.get(folder).copied().flatten().is_none() {
            first_digest.push((count > 0).then_some(number_digests));
            number_digests = number_digests.saturating_add(count);
        } else {
            first_digest.push(None);
        }
    }

    let mut digests_vec = Vec::new();
    loop {
        if id == [END] {
            break;
        }
        if id == [CRC] {
            digests_vec.extend(digests(cursor, number_digests)?);
        } else {
            cursor.skip_data()?;
        }
        id = cursor.id()?;
    }

    Ok(SubstreamsInfo {
        unpack_sizes,
        digests: digests_vec,
        first_file,
        first_digest,
    })
}

fn read_streams_info(cursor: &mut Cursor<'_>) -> Result<StreamsInfo, ExtractError> {
    let mut pack = None;
    let mut unpack = None;
    let mut substreams = None;
    let mut id = cursor.id()?;
    if id == [PACK_INFO] {
        pack = Some(read_pack_info(cursor)?);
        id = cursor.id()?;
    }
    if id == [UNPACK_INFO] {
        unpack = Some(read_unpack_info(cursor)?);
        id = cursor.id()?;
    }
    if id == [SUBSTREAMS_INFO] {
        let unpack_ref = unpack.as_ref().ok_or_else(|| {
            ExtractError::Invalid("7-Zip substreams without unpack info".to_owned())
        })?;
        substreams = Some(read_substreams_info(cursor, unpack_ref)?);
    }
    Ok(StreamsInfo {
        pack,
        unpack,
        substreams,
    })
}

fn read_header(cursor: &mut Cursor<'_>) -> Result<StreamsInfo, ExtractError> {
    let mut id = cursor.id()?;
    if id == [ARCHIVE_PROPERTIES] {
        loop {
            let property = cursor.id()?;
            if property == [END] {
                break;
            }
            cursor.skip_data()?;
        }
        id = cursor.id()?;
    }
    if id == [ADD_STREAMS_INFO] {
        return Err(ExtractError::Unsupported(
            "7-Zip additional streams info is not supported".to_owned(),
        ));
    }
    if id != [MAIN_STREAMS_INFO] {
        return Err(ExtractError::Unsupported(
            "7-Zip archive has no main streams info".to_owned(),
        ));
    }
    let streams = read_streams_info(cursor)?;
    Ok(streams)
}

fn decode_lzma(
    attributes: &[u8],
    input: &[u8],
    unpacked_size: u64,
) -> Result<Vec<u8>, ExtractError> {
    if attributes.len() < 5 {
        return Err(ExtractError::Invalid(
            "7-Zip LZMA coder has invalid properties".to_owned(),
        ));
    }
    let packed = u32::from(attributes[0]);
    if packed >= 225 {
        return Err(ExtractError::Invalid(
            "7-Zip LZMA properties are out of range".to_owned(),
        ));
    }
    let lc = packed % 9;
    let rest = packed / 9;
    let lp = rest % 5;
    let pb = rest / 5;
    let dict_size = u32::from_le_bytes(
        attributes[1..5]
            .try_into()
            .expect("four-byte dictionary size"),
    );
    bounded::lzma(
        LzmaProperties { lc, lp, pb },
        dict_size,
        input,
        unpacked_size,
        ENCODED_HEADER_LIMIT,
        "7-Zip LZMA header",
    )
}

fn decode_encoded_header(
    streams: &StreamsInfo,
    source: &dyn ReadAt,
    base: usize,
) -> Result<Vec<u8>, ExtractError> {
    let pack = streams.pack.as_ref().ok_or_else(|| {
        ExtractError::Unsupported("7-Zip encoded header has no pack info".to_owned())
    })?;
    let unpack = streams.unpack.as_ref().ok_or_else(|| {
        ExtractError::Unsupported("7-Zip encoded header has no unpack info".to_owned())
    })?;
    let folder = unpack.folders.first().ok_or_else(|| {
        ExtractError::Unsupported("7-Zip encoded header has no folder".to_owned())
    })?;
    let size = *pack.pack_sizes.first().ok_or_else(|| {
        ExtractError::Unsupported("7-Zip encoded header has no pack size".to_owned())
    })?;
    let start = u64::try_from(base)
        .ok()
        .and_then(|base| base.checked_add(pack.pack_pos))
        .ok_or_else(|| ExtractError::Invalid("7-Zip encoded header offset overflow".to_owned()))?;
    let start = usize::try_from(start).map_err(|_| {
        ExtractError::Unsupported("7-Zip encoded header offset is too large".to_owned())
    })?;
    let size = usize::try_from(size)
        .map_err(|_| ExtractError::Unsupported("7-Zip encoded header is too large".to_owned()))?;
    if size as u64 > ENCODED_HEADER_LIMIT {
        return Err(bounded::exceeds(
            "7-Zip encoded header",
            ENCODED_HEADER_LIMIT,
        ));
    }
    let input = &read(source, start, size, "encoded header")?;
    let unpacked_size = folder_unpack_size(unpack, 0);
    if unpacked_size > ENCODED_HEADER_LIMIT {
        return Err(bounded::exceeds(
            "7-Zip encoded header",
            ENCODED_HEADER_LIMIT,
        ));
    }

    match folder.coders.as_slice() {
        [coder] if coder.codec_id == [0x03, 0x01, 0x01] => {
            decode_lzma(&coder.attributes, input, unpacked_size)
        }
        [coder] if coder.codec_id == [0x21] => {
            bounded::lzma2(input, ENCODED_HEADER_LIMIT, "7-Zip LZMA2 header")
        }
        [coder] if coder.codec_id == [0x00] => Ok(input.to_vec()),
        _ => Err(ExtractError::Unsupported(
            "unsupported 7-Zip encoded header coder".to_owned(),
        )),
    }
}

fn archive_streams(
    source: &dyn ReadAt,
    signature: u64,
) -> Result<(StreamsInfo, usize, u64), ExtractError> {
    let outer = usize::try_from(signature).expect("signature within the file");
    if source.len() < outer as u64 + 32 {
        return Err(ExtractError::Unsupported(
            "truncated 7-Zip archive".to_owned(),
        ));
    }
    let start = read(source, outer, 32, "archive")?;
    // A stray signature is not followed by a header with the right CRC.
    let checksum = u32::from_le_bytes([start[8], start[9], start[10], start[11]]);
    if start[6] != 0 || crc32(&start[12..]) != checksum {
        return Err(ExtractError::Invalid(
            "7-Zip start header has a wrong checksum".to_owned(),
        ));
    }
    let mut cursor = Cursor::new(&start);
    cursor.position = 8;
    cursor.uint32()?;
    let next_header_offset = cursor.uint64()?;
    let next_header_size = cursor.uint64()?;
    cursor.uint32()?;

    let header_offset = next_header_offset
        .checked_add(32 + outer as u64)
        .and_then(|offset| usize::try_from(offset).ok())
        .ok_or_else(|| ExtractError::Invalid("7-Zip header offset".to_owned()))?;
    let header_size = usize::try_from(next_header_size)
        .ok()
        .filter(|size| *size as u64 <= ENCODED_HEADER_LIMIT)
        .ok_or_else(|| ExtractError::Invalid("7-Zip header size".to_owned()))?;
    let header = &read(source, header_offset, header_size, "header")?;
    let mut header_cursor = Cursor::new(header);
    let id = header_cursor.id()?;
    let streams = if id == [HEADER] {
        read_header(&mut header_cursor)?
    } else if id == [ENCODED_HEADER] {
        let encoded = read_streams_info(&mut header_cursor)?;
        let encrypted = encoded.unpack.as_ref().is_some_and(|unpack| {
            unpack
                .folders
                .iter()
                .any(|folder| folder.coders.iter().any(|coder| coder.codec_id == AES))
        });
        if encrypted {
            encoded
        } else {
            let decoded = decode_encoded_header(&encoded, source, outer + 32)?;
            let mut decoded_cursor = Cursor::new(&decoded);
            let decoded_id = decoded_cursor.id()?;
            if decoded_id != [HEADER] {
                return Err(ExtractError::Unsupported(
                    "7-Zip encoded header is not a header".to_owned(),
                ));
            }
            read_header(&mut decoded_cursor)?
        }
    } else {
        return Err(ExtractError::Invalid(
            "7-Zip header has an unknown type".to_owned(),
        ));
    };
    Ok((streams, outer + 32, (header_offset + header_size) as u64))
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 * (crc & 1))
        })
    })
}

struct AesAttributes {
    cycles: u8,
    salt: Vec<u8>,
    iv_size: u8,
    iv: [u8; 16],
}

fn aes_attributes(attributes: &[u8]) -> Result<AesAttributes, ExtractError> {
    let first = *attributes
        .first()
        .ok_or_else(|| ExtractError::Invalid("7-Zip AES coder has no properties".to_owned()))?;
    let cycles = first & 0x3f;
    if first & 0xc0 == 0 {
        return Ok(AesAttributes {
            cycles,
            salt: Vec::new(),
            iv_size: 16,
            iv: [0; 16],
        });
    }
    let second = *attributes
        .get(1)
        .ok_or_else(|| ExtractError::Invalid("7-Zip AES properties are truncated".to_owned()))?;
    let salt_len = usize::from((first >> 7) & 1) + usize::from(second >> 4);
    let iv_len = usize::from((first >> 6) & 1) + usize::from(second & 0x0f);
    let salt_start = 2;
    let salt = attributes
        .get(salt_start..salt_start + salt_len)
        .ok_or_else(|| ExtractError::Invalid("7-Zip AES salt is truncated".to_owned()))?
        .to_vec();
    let iv_start = salt_start + salt_len;
    let iv = attributes
        .get(iv_start..iv_start + iv_len)
        .ok_or_else(|| ExtractError::Invalid("7-Zip AES IV is truncated".to_owned()))?;
    let mut padded = [0u8; 16];
    padded[..iv.len()].copy_from_slice(iv);
    Ok(AesAttributes {
        cycles,
        salt,
        iv_size: iv_len as u8,
        iv: padded,
    })
}

/// What 7z2john makes of a coder that follows AES in a folder.
enum Step {
    Compressor(u8),
    Preprocessor(u8),
    Copy,
}

fn step(codec: &[u8]) -> Option<Step> {
    Some(match codec {
        [0x03, 0x01, 0x01] => Step::Compressor(1),
        [0x21] => Step::Compressor(2),
        [0x04, 0x02, 0x02] => Step::Compressor(6),
        [0x04, 0x01, 0x08] => Step::Compressor(7),
        // Zstandard of 7-Zip ZS and NanaZip.
        [0x04, 0xf7, 0x11, 0x01] => Step::Compressor(8),
        [0x03, 0x03, 0x01, 0x03] => Step::Preprocessor(1),
        [0x03, 0x03, 0x01, 0x1b] => Step::Preprocessor(2),
        [0x03, 0x03, 0x02, 0x05] => Step::Preprocessor(3),
        [0x03, 0x03, 0x04, 0x01] => Step::Preprocessor(4),
        [0x03, 0x03, 0x05, 0x01] => Step::Preprocessor(5),
        [0x03, 0x03, 0x07, 0x01] => Step::Preprocessor(6),
        [0x03, 0x03, 0x08, 0x05] => Step::Preprocessor(7),
        // 7z2john writes Delta as 9, which John's format does not load;
        // John decodes Delta as preprocessor 8.
        [0x03] => Step::Preprocessor(8),
        [0x00] => Step::Copy,
        _ => return None,
    })
}

/// Compression and filter of a folder. The type is `(filter << 4) |
/// compressor`, as 7z2john writes it.
struct CoderFields {
    data_type: u8,
    coder_attributes: Vec<u8>,
    filter_attributes: Option<Vec<u8>>,
}

/// Reads a chain of at most one compressor and then one filter, the only one
/// the tools can undo.
fn coder_fields(coders: &[Coder]) -> Option<CoderFields> {
    let mut compressor = None;
    let mut filter = None;
    for coder in coders {
        let attributes = coder.attributes.clone();
        match step(&coder.codec_id)? {
            Step::Copy => {}
            Step::Compressor(kind) if compressor.is_none() && filter.is_none() => {
                compressor = Some((kind, attributes));
            }
            Step::Preprocessor(kind) if filter.is_none() => filter = Some((kind, attributes)),
            Step::Compressor(_) | Step::Preprocessor(_) => return None,
        }
    }
    let (compressor, coder_attributes) = compressor.unwrap_or_default();
    let (filter, filter_attributes) = filter.unwrap_or_default();
    // Filter 8 alone would read as the truncation marker 0x80.
    if filter == 8 && compressor == 0 {
        return None;
    }
    Some(CoderFields {
        data_type: (filter << 4) | compressor,
        coder_attributes,
        filter_attributes: Some(filter_attributes).filter(|bytes| !bytes.is_empty()),
    })
}

/// Reads every archive whose signature lies in the first `window` bytes. A
/// self-extracting stub can hold the signature in its own code, so one that no
/// archive follows is passed over. The probe reads no ciphertext. Folders the
/// tools cannot read are skipped with a reason, which is the error if nothing
/// else is left.
fn hashes(
    source: &dyn ReadAt,
    window: u64,
    with_data: bool,
) -> Result<(Vec<SevenZip>, Vec<String>), ExtractError> {
    let search = bounded::Prefix::new(source, window.saturating_add(SIGNATURE.len() as u64));
    let mut hashes = Vec::new();
    let mut skipped = Vec::new();
    let mut failure = None;
    let mut position = 0;
    let mut archives = 0;
    while let Some(signature) = bounded::find_next(&search, position, SIGNATURE, "7-Zip archive")? {
        match archive_hashes(source, signature, with_data) {
            Ok((found, reasons, end)) => {
                hashes.extend(found);
                skipped.extend(reasons);
                archives += 1;
                position = end.max(signature + 1);
            }
            Err(error) => {
                failure.get_or_insert(error);
                position = signature + 1;
            }
        }
    }
    match failure {
        Some(error) if hashes.is_empty() => Err(error),
        None if archives == 0 => Err(ExtractError::Unsupported(
            "no 7-Zip signature found".to_owned(),
        )),
        _ if hashes.is_empty() && !skipped.is_empty() => {
            Err(ExtractError::Unsupported(skipped.swap_remove(0)))
        }
        _ => Ok((hashes, skipped)),
    }
}

/// One encrypted stream of a folder.
struct Stream {
    offset: u64,
    packed: u64,
    unpacked: u64,
    coder: usize,
}

impl Stream {
    /// AES pads with zeros, which John can check a password with; fewer than
    /// four bytes would let too many wrong ones pass.
    fn is_padded(&self) -> bool {
        self.packed >= 32
            && self.packed.is_multiple_of(16)
            && (4..16).contains(&self.packed.wrapping_sub(self.unpacked))
    }
}

/// John expects zeros behind the first file, where the next one starts.
const PADDING: &str =
    "the padding, which John only leaves unchecked with `TrustPadding = N` in john.conf";

/// The plain content of a folder.
struct Content {
    size: u64,
    first_file: u64,
    /// CRC of the first file.
    crc: Option<u32>,
}

/// Encrypted bytes that the check of the first file needs, as 7z2john.pl
/// computes them: its size, a twentieth more and room for headers.
fn needed(first_file: u64) -> u64 {
    (33 + first_file + first_file / 20 + 1).next_multiple_of(16)
}

/// Writes the hash of a folder, or says why no tool can test a password.
fn folder_hash(
    source: &dyn ReadAt,
    folder: &Folder,
    streams: &[Stream],
    content: &Content,
    with_data: bool,
) -> Result<Result<SevenZip, &'static str>, ExtractError> {
    /// Most data that hashcat reads in a line.
    const HASHCAT_DATA: u64 = 0x7f_ff00;
    let present = |stream: &&Stream| {
        stream.packed > 0 && stream.offset.saturating_add(stream.packed) <= source.len()
    };
    let streams: Vec<&Stream> = streams.iter().filter(present).collect();
    if streams.is_empty() {
        return Ok(Err("7-Zip folder whose data is missing"));
    }
    let single = <[&Stream; 1]>::try_from(streams.as_slice())
        .ok()
        .filter(|_| folder.packed_inputs.len() == 1);
    let several_files = content.first_file < content.size;
    // How the first file's CRC can be checked, if the tools undo the coders.
    let checked = single.and_then(|[stream]| {
        let coders = coder_fields(&folder.coders[stream.coder + 1..])?;
        let crc = content.crc?;
        let (mut size, mut unpacked) = (stream.packed, stream.unpacked);
        match coders.data_type & 0x0f {
            0 if several_files => {
                // John wants zeros behind the file that is checked.
                if !content.first_file.is_multiple_of(16) && stream.is_padded() {
                    return None;
                }
                (size, unpacked) = (content.first_file.next_multiple_of(16), content.first_file);
            }
            // LZMA decoders stop after the first file; the others go on to
            // the end of the stream.
            LZMA1 | LZMA2 if size > HASHCAT_DATA && needed(content.first_file) < size => {
                size = needed(content.first_file);
                unpacked = size;
            }
            6.. if several_files => return None,
            _ => {}
        }
        let fits = size > 0
            && size <= MAX_INLINE
            && u32::try_from(unpacked).is_ok()
            && u32::try_from(content.first_file).is_ok();
        fits.then_some((stream, coders, crc, size, unpacked))
    });
    let base = |stream: &Stream| -> Result<SevenZip, ExtractError> {
        let attributes = aes_attributes(&folder.coders[stream.coder].attributes)?;
        Ok(SevenZip {
            data_type: 0,
            cycles_power: attributes.cycles,
            salt: attributes.salt,
            iv_size: attributes.iv_size,
            iv: attributes.iv,
            crc: 0,
            data: Vec::new(),
            unpacked_size: 0,
            crc_length: None,
            coder_attributes: None,
            filter_attributes: None,
        })
    };
    let data = |offset: u64, size: u64| -> Result<Vec<u8>, ExtractError> {
        if !with_data {
            return Ok(Vec::new());
        }
        source
            .read_vec(offset, size)
            .map_err(|error| read_failed(&error, "truncated 7-Zip stream"))
    };
    if let Some((stream, coders, crc, size, unpacked)) = checked {
        let mut hash = base(stream)?;
        hash.data_type = coders.data_type;
        hash.crc = crc;
        hash.unpacked_size = unpacked as u32;
        hash.data = data(stream.offset, size)?;
        if coders.data_type != 0 {
            hash.crc_length = Some(content.first_file as u32);
            hash.coder_attributes = Some(coders.coder_attributes);
            hash.filter_attributes = coders.filter_attributes;
        }
        return Ok(Ok(hash));
    }
    // The last block and the one before it, which is its IV.
    let Some(stream) = streams.into_iter().find(|stream| stream.is_padded()) else {
        return Ok(Err(
            "7-Zip folder with coders the tools cannot undo, or too much data, and no padding \
             to test instead",
        ));
    };
    let mut hash = base(stream)?;
    hash.data_type = SEVENZIP_TRUNCATED;
    hash.crc = content.crc.unwrap_or_default();
    hash.unpacked_size = (stream.unpacked % 16) as u32;
    let tail = data(stream.offset + stream.packed - 32, 32)?;
    if let Some((iv, block)) = tail.split_first_chunk::<16>() {
        hash.iv = *iv;
        hash.iv_size = 16;
        hash.data = block.to_vec();
    }
    Ok(Ok(hash))
}

/// Reads the archive at a signature, and returns where it ends too.
fn archive_hashes(
    source: &dyn ReadAt,
    signature: u64,
    with_data: bool,
) -> Result<(Vec<SevenZip>, Vec<String>, u64), ExtractError> {
    let (streams, base, end) = archive_streams(source, signature)?;
    let pack = streams
        .pack
        .ok_or_else(|| ExtractError::Unsupported("7-Zip archive has no pack info".to_owned()))?;
    let unpack = streams
        .unpack
        .ok_or_else(|| ExtractError::Unsupported("7-Zip archive has no unpack info".to_owned()))?;
    let substreams = streams.substreams;
    let mut offsets = Vec::with_capacity(pack.pack_sizes.len());
    let mut offset = u64::try_from(base).expect("base fits");
    offset = offset
        .checked_add(pack.pack_pos)
        .ok_or_else(|| ExtractError::Invalid("7-Zip data offset overflow".to_owned()))?;
    for size in &pack.pack_sizes {
        offsets.push(offset);
        offset = offset
            .checked_add(*size)
            .ok_or_else(|| ExtractError::Invalid("7-Zip data offset overflow".to_owned()))?;
    }

    let mut hashes = Vec::new();
    let mut skipped = Vec::new();
    let mut pack_index = 0usize;
    for (index, folder) in unpack.folders.iter().enumerate() {
        let first_pack = pack_index;
        pack_index = pack_index.saturating_add(folder.packed_inputs.len());
        let first_file = substreams.as_ref().and_then(|substreams| {
            let file = substreams.first_file.get(index).copied().flatten()?;
            substreams.unpack_sizes.get(file).copied()
        });
        // The folder's own CRC covers its single file; otherwise the CRC and
        // length are those of the folder's first file.
        let first_digest = substreams.as_ref().and_then(|substreams| {
            let digest = substreams.first_digest.get(index).copied().flatten()?;
            substreams.digests.get(digest).copied().flatten()
        });
        let size = folder_unpack_size(&unpack, index);
        let streams: Vec<Stream> = folder
            .coders
            .iter()
            .enumerate()
            .filter(|(_, coder)| coder.codec_id == AES)
            .filter_map(|(coder, aes)| {
                let packed = folder
                    .packed_inputs
                    .iter()
                    .position(|input| *input == aes.first_input)?
                    .checked_add(first_pack)?;
                Some(Stream {
                    offset: *offsets.get(packed)?,
                    packed: *pack.pack_sizes.get(packed)?,
                    unpacked: coder_output_size(&unpack, index, coder),
                    coder,
                })
            })
            .collect();
        if !folder.coders.iter().any(|coder| coder.codec_id == AES) {
            continue;
        }
        let content = Content {
            size,
            first_file: first_file.unwrap_or(size),
            crc: unpack
                .digests
                .get(index)
                .copied()
                .flatten()
                .or(first_digest),
        };
        match folder_hash(source, folder, &streams, &content, with_data)? {
            Ok(hash) => {
                if hash.data_type == 0
                    && content.first_file < content.size
                    && !content.first_file.is_multiple_of(16)
                {
                    skipped.push(PADDING.to_owned());
                }
                hashes.push(hash);
            }
            Err(reason) => skipped.push(reason.to_owned()),
        }
    }
    Ok((hashes, skipped, end))
}

impl Extractor for SevenZipExtractor {
    fn slug(&self) -> &'static str {
        SevenZip::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match hashes(artifact.primary(), PROBE_WINDOW, false) {
            Ok((hashes, _)) if !hashes.is_empty() => Probe::yes("7-Zip AES coder"),
            Err(error) if budget_exceeded(&error) => Probe::maybe(error.to_string()),
            Err(ExtractError::Unsupported(reason)) if reason.starts_with("7-Zip folder") => {
                Probe::unsupported(reason)
            }
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (hashes, skipped) = hashes(artifact.primary(), u64::MAX, true)?;
        for reason in skipped {
            artifact.note_skipped(format!("a folder: {reason}"));
        }
        if hashes.is_empty() {
            return Err(ExtractError::Unsupported(
                "no AES-encrypted 7-Zip streams found".to_owned(),
            ));
        }
        Ok(hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_unpack_size_rejects_inconsistent_stream_tables() {
        let unpack = UnpackInfo {
            folders: Vec::new(),
            digests: Vec::new(),
            unpack_sizes: vec![7],
            main_unpack_size_index: vec![0, 5, usize::MAX],
            coder_unpack_sizes: vec![0, 0, 1],
        };
        assert_eq!(folder_unpack_size(&unpack, 0), 7);
        assert_eq!(folder_unpack_size(&unpack, 1), 0);
        assert_eq!(folder_unpack_size(&unpack, 2), 0);
        assert_eq!(folder_unpack_size(&unpack, 3), 0);
        assert_eq!(coder_output_size(&unpack, 1, 4), 0);
    }
}
