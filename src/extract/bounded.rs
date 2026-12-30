//! Decompression with hard output limits.
//!
//! Probes run on hostile input, and the probe read budget limits only the
//! bytes read from the artifact, not what a compressed stream expands to.

use std::io::{self, BufRead, Read, Write};

use lzma_rs::decompress::raw::{Lzma2Decoder, LzmaDecoder, LzmaParams, LzmaProperties};

use super::ExtractError;

/// Reads `reader` to the end, failing once it yields more than `limit` bytes.
pub(crate) fn read_limited(
    reader: impl Read,
    limit: u64,
    what: &str,
) -> Result<Vec<u8>, ExtractError> {
    let mut data = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|error| ExtractError::Invalid(format!("cannot read {what}: {error}")))?;
    if data.len() as u64 > limit {
        return Err(exceeds(what, limit));
    }
    Ok(data)
}

/// Like [`read_limited`], for UTF-8 text.
pub(crate) fn read_limited_string(
    reader: impl Read,
    limit: u64,
    what: &str,
) -> Result<String, ExtractError> {
    String::from_utf8(read_limited(reader, limit, what)?)
        .map_err(|_| ExtractError::Invalid(format!("{what} is not valid UTF-8")))
}

pub(crate) fn exceeds(what: &str, limit: u64) -> ExtractError {
    ExtractError::Invalid(format!("{what} exceeds {limit} bytes"))
}

struct LimitedWriter {
    data: Vec<u8>,
    limit: usize,
}

impl Write for LimitedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.limit - self.data.len() {
            return Err(io::Error::other(format!(
                "output exceeds {} bytes",
                self.limit
            )));
        }
        self.data.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn limit_usize(limit: u64) -> usize {
    usize::try_from(limit).unwrap_or(usize::MAX)
}

/// Decodes a raw LZMA stream of exactly `unpacked_size` bytes.
pub(crate) fn lzma(
    properties: LzmaProperties,
    dict_size: u32,
    input: &[u8],
    unpacked_size: u64,
    limit: u64,
    what: &str,
) -> Result<Vec<u8>, ExtractError> {
    if unpacked_size > limit {
        return Err(exceeds(what, limit));
    }
    let limit = limit_usize(limit);
    // Decoders treat a smaller dictionary as one of 4 KiB.
    let params = LzmaParams::new(properties, dict_size.max(1 << 12), Some(unpacked_size));
    let mut decoder = LzmaDecoder::new(params, Some(limit))
        .map_err(|error| ExtractError::Invalid(format!("{what}: {error}")))?;
    let mut output = LimitedWriter {
        data: Vec::new(),
        limit,
    };
    decoder
        .decompress(&mut io::Cursor::new(input), &mut output)
        .map_err(|error| ExtractError::Invalid(format!("{what}: {error}")))?;
    Ok(output.data)
}

/// Decodes a raw LZMA2 stream whose declared chunk sizes fit in `limit`.
///
/// `lzma_rs` buffers a whole dictionary span before writing it out and does
/// not check that a chunk consumed all of its packed bytes, so leftover bytes
/// would be decoded as further chunks that the size scan never saw. The
/// decoder therefore reads through [`FramedInput`], which rejects any
/// multi-byte read that does not start where the scan placed a header field.
pub(crate) fn lzma2(input: &[u8], limit: u64, what: &str) -> Result<Vec<u8>, ExtractError> {
    let framing = Lzma2Framing::scan(input, limit, what)?;
    let mut reader = FramedInput {
        data: input,
        position: 0,
        fields: &framing.fields,
    };
    let mut output = LimitedWriter {
        data: Vec::new(),
        limit: limit_usize(limit),
    };
    Lzma2Decoder::new()
        .decompress(&mut reader, &mut output)
        .map_err(|error| ExtractError::Invalid(format!("{what}: {error}")))?;
    if reader.position != framing.end {
        return Err(ExtractError::Invalid(format!(
            "{what}: LZMA2 chunk did not consume its packed data"
        )));
    }
    Ok(output.data)
}

struct Lzma2Framing {
    fields: Vec<usize>,
    end: usize,
}

impl Lzma2Framing {
    fn scan(input: &[u8], limit: u64, what: &str) -> Result<Self, ExtractError> {
        let truncated = || ExtractError::Invalid(format!("{what}: truncated LZMA2 stream"));
        let word = |position: usize| {
            input
                .get(position..position + 2)
                .map(|bytes| u64::from(u16::from_be_bytes([bytes[0], bytes[1]])))
                .ok_or_else(truncated)
        };
        let mut fields = Vec::new();
        let mut position = 0usize;
        let mut total = 0u64;
        loop {
            let control = *input.get(position).ok_or_else(truncated)?;
            let (unpacked, next) = match control {
                0 => {
                    return Ok(Self {
                        fields,
                        end: position + 1,
                    });
                }
                1 | 2 => {
                    let size = word(position + 1)? + 1;
                    fields.extend([position + 1, position + 3]);
                    (size, position + 3 + size as usize)
                }
                0x80.. => {
                    let unpacked = (u64::from(control & 0x1f) << 16 | word(position + 1)?) + 1;
                    let packed = word(position + 3)? + 1;
                    let header = if control >= 0xc0 { 6 } else { 5 };
                    let data = position + header;
                    fields.extend([position + 1, position + 3, data + 1]);
                    (unpacked, data + packed as usize)
                }
                _ => {
                    return Err(ExtractError::Invalid(format!(
                        "{what}: invalid LZMA2 control byte {control:#04x}"
                    )));
                }
            };
            total += unpacked;
            if total > limit {
                return Err(exceeds(what, limit));
            }
            if next > input.len() {
                return Err(truncated());
            }
            position = next;
        }
    }
}

struct FramedInput<'a> {
    data: &'a [u8],
    position: usize,
    fields: &'a [usize],
}

impl Read for FramedInput<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.len() > 1 && self.fields.binary_search(&self.position).is_err() {
            return Err(io::Error::other("LZMA2 chunk framing mismatch"));
        }
        let available = &self.data[self.position..];
        let count = buf.len().min(available.len());
        buf[..count].copy_from_slice(&available[..count]);
        self.position += count;
        Ok(count)
    }
}

impl BufRead for FramedInput<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        Ok(&self.data[self.position..])
    }

    fn consume(&mut self, amount: usize) {
        self.position = (self.position + amount).min(self.data.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROPERTIES: LzmaProperties = LzmaProperties {
        lc: 3,
        lp: 0,
        pb: 2,
    };

    fn uncompressed_chunk(control: u8, data: &[u8]) -> Vec<u8> {
        let size = u16::try_from(data.len() - 1).unwrap().to_be_bytes();
        let mut chunk = vec![control, size[0], size[1]];
        chunk.extend_from_slice(data);
        chunk
    }

    #[test]
    fn read_limited_accepts_an_exact_fit_and_rejects_one_more_byte() {
        assert_eq!(read_limited(&[7u8; 8][..], 8, "entry").unwrap(), [7u8; 8]);
        assert_eq!(
            read_limited(&[7u8; 9][..], 8, "entry"),
            Err(ExtractError::Invalid("entry exceeds 8 bytes".to_owned()))
        );
        assert!(read_limited_string(&[0xffu8][..], 8, "entry").is_err());
    }

    #[test]
    fn read_limited_stops_reading_an_endless_stream() {
        assert!(read_limited(io::repeat(0), 1024, "entry").is_err());
    }

    #[test]
    fn lzma_rejects_a_declared_size_above_the_limit() {
        assert_eq!(
            lzma(PROPERTIES, u32::MAX, &[0; 16], 1 << 40, 1024, "header"),
            Err(ExtractError::Invalid(
                "header exceeds 1024 bytes".to_owned()
            ))
        );
    }

    #[test]
    fn lzma2_decodes_chunks_within_the_limit() {
        let mut stream = uncompressed_chunk(1, b"hello ");
        stream.extend(uncompressed_chunk(2, b"world"));
        stream.push(0);
        assert_eq!(lzma2(&stream, 11, "header").unwrap(), b"hello world");
        assert_eq!(
            lzma2(&stream, 10, "header"),
            Err(ExtractError::Invalid("header exceeds 10 bytes".to_owned()))
        );
    }

    #[test]
    fn lzma2_rejects_a_chunk_that_claims_more_than_the_limit() {
        let stream = [0xe0, 0xff, 0xff, 0x00, 0x10, 0x5d, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            lzma2(&stream, 1024, "header"),
            Err(ExtractError::Invalid(
                "header exceeds 1024 bytes".to_owned()
            ))
        );
    }

    const COMPRESSED: [u8; 29] = [
        0xe0, 0x02, 0x57, 0x00, 0x16, 0x5d, 0x00, 0x34, 0x19, 0x49, 0xee, 0x8d, 0xe9, 0x17, 0x89,
        0x3a, 0x33, 0x5f, 0xfd, 0x82, 0x7c, 0x64, 0xd3, 0x9c, 0xa1, 0xcb, 0x89, 0xa0, 0x00,
    ];

    #[test]
    fn lzma2_decodes_a_compressed_chunk() {
        let mut stream = COMPRESSED.to_vec();
        stream.push(0);
        assert_eq!(
            lzma2(&stream, 600, "header").unwrap(),
            b"hello world ".repeat(50)
        );
    }

    #[test]
    fn lzma2_rejects_chunks_hidden_in_packed_data() {
        let hidden = uncompressed_chunk(2, b"hidden");
        let mut stream = COMPRESSED.to_vec();
        stream[4] = u8::try_from(0x16 + hidden.len() + 1).unwrap();
        stream.extend(hidden);
        stream.extend([0, 0]);
        let error = lzma2(&stream, 1024, "header").unwrap_err();
        assert!(error.to_string().contains("framing mismatch"), "{error:?}");
    }
}

/// A `Read + Seek` cursor over a source, for parsers such as `zip` that
/// need one; reads go through `ReadAt` and are charged to its budget.
pub(crate) struct SourceReader<'a> {
    source: &'a dyn super::ReadAt,
    position: u64,
}

impl<'a> SourceReader<'a> {
    pub(crate) fn new(source: &'a dyn super::ReadAt) -> Self {
        Self {
            source,
            position: 0,
        }
    }
}

impl Read for SourceReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let available = self.source.len().saturating_sub(self.position);
        let wanted = out
            .len()
            .min(usize::try_from(available).unwrap_or(usize::MAX));
        if wanted == 0 {
            return Ok(0);
        }
        let count = self.source.read_at(self.position, &mut out[..wanted])?;
        self.position += count as u64;
        Ok(count)
    }
}

impl io::Seek for SourceReader<'_> {
    fn seek(&mut self, position: io::SeekFrom) -> io::Result<u64> {
        let target = match position {
            io::SeekFrom::Start(offset) => Some(offset),
            io::SeekFrom::End(delta) => self.source.len().checked_add_signed(delta),
            io::SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
        };
        self.position = target.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before the start of the source",
            )
        })?;
        Ok(self.position)
    }
}

/// A view of at most the first `len` bytes of a source, for probes that
/// look for a structure near the start.
pub(crate) struct Prefix<'a> {
    source: &'a dyn super::ReadAt,
    len: u64,
}

impl<'a> Prefix<'a> {
    pub(crate) fn new(source: &'a dyn super::ReadAt, len: u64) -> Self {
        Self {
            source,
            len: source.len().min(len),
        }
    }
}

impl super::ReadAt for Prefix<'_> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let available = self.len.saturating_sub(offset);
        let wanted = out
            .len()
            .min(usize::try_from(available).unwrap_or(usize::MAX));
        self.source.read_at(offset, &mut out[..wanted])
    }
}

/// Offset of the first occurrence of `needle` at or after `from`, read in small
/// chunks so that a probe can go on after each match.
pub(crate) fn find_next(
    source: &dyn super::ReadAt,
    from: u64,
    needle: &[u8],
    what: &str,
) -> Result<Option<u64>, ExtractError> {
    const CHUNK: usize = 64 << 10;
    let overlap = needle.len().saturating_sub(1);
    let mut chunk = vec![0; usize::try_from(source.len()).map_or(CHUNK, |len| len.min(CHUNK))];
    let mut offset = from;
    while offset < source.len() {
        let wanted = usize::try_from(source.len() - offset).map_or(CHUNK, |left| left.min(CHUNK));
        let read = source
            .read_at(offset, &mut chunk[..wanted])
            .map_err(|error| ExtractError::Invalid(format!("cannot read {what}: {error}")))?;
        if let Some(position) = memchr::memmem::find(&chunk[..read], needle) {
            return Ok(Some(offset + position as u64));
        }
        if read <= overlap {
            break;
        }
        offset += (read - overlap) as u64;
    }
    Ok(None)
}

/// Offsets of every occurrence of `needle` in `source`, read in fixed-size
/// chunks so a whole disk image is never held in memory.
pub(crate) fn find_all(
    source: &dyn super::ReadAt,
    needle: &[u8],
    what: &str,
) -> Result<Vec<u64>, ExtractError> {
    const CHUNK: usize = 1 << 20;
    let overlap = needle.len().saturating_sub(1);
    let mut found = Vec::new();
    let mut chunk = vec![0; usize::try_from(source.len()).map_or(CHUNK, |len| len.min(CHUNK))];
    let mut offset = 0u64;
    while offset < source.len() {
        let wanted = usize::try_from(source.len() - offset).map_or(CHUNK, |left| left.min(CHUNK));
        let read = source
            .read_at(offset, &mut chunk[..wanted])
            .map_err(|error| ExtractError::Invalid(format!("cannot read {what}: {error}")))?;
        if read == 0 {
            break;
        }
        for position in memchr::memmem::find_iter(&chunk[..read], needle) {
            let at = offset + position as u64;
            if found.last() != Some(&at) {
                found.push(at);
            }
        }
        if read <= overlap {
            break;
        }
        offset += (read - overlap) as u64;
    }
    found.dedup();
    Ok(found)
}

#[cfg(test)]
mod find_all_tests {
    use super::{find_all, find_next};
    use crate::extract::MemorySource;

    #[test]
    fn finds_the_next_match_across_chunk_boundaries() {
        let mut data = vec![0u8; 200 << 10];
        let places = [0, (64 << 10) - 2, data.len() - 4];
        for place in places {
            data[place..place + 4].copy_from_slice(b"mark");
        }
        let source = MemorySource::new(data);
        let mut found = Vec::new();
        let mut from = 0;
        while let Some(at) = find_next(&source, from, b"mark", "data").unwrap() {
            found.push(usize::try_from(at).unwrap());
            from = at + 1;
        }
        assert_eq!(found, places);
    }

    #[test]
    fn finds_matches_across_chunk_boundaries_and_overlaps() {
        let mut data = vec![0u8; 3 << 20];
        let needle = b"SIGNATURE";
        for at in [0usize, (1 << 20) - 4, 2 << 20, data.len() - needle.len()] {
            data[at..at + needle.len()].copy_from_slice(needle);
        }
        let source = MemorySource::from(data.clone());
        assert_eq!(
            find_all(&source, needle, "test").unwrap(),
            vec![
                0,
                (1 << 20) - 4,
                2 << 20,
                (data.len() - needle.len()) as u64
            ]
        );
        let small = MemorySource::from(b"xxSIGNATURExx".to_vec());
        assert_eq!(find_all(&small, needle, "test").unwrap(), vec![2]);
    }
}
