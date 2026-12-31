//! Binary values that extraction can leave in the artifact.

use std::hash::{Hash, Hasher};
use std::io::{self, Write};
use std::ops::Range;
use std::sync::Arc;

use crate::extract::ReadAt;

/// The bytes of a field: in memory, or read from the artifact while the hash
/// is written, for encrypted data that can be as large as the artifact.
#[derive(Clone)]
pub enum ByteData {
    /// The bytes themselves.
    Owned(Vec<u8>),
    /// Bytes that stay in the artifact.
    Streamed(StreamedData),
}

/// Parts of an artifact that together form one value.
#[derive(Clone)]
pub struct StreamedData {
    ranges: Arc<[Range<u64>]>,
    source: Arc<dyn ReadAt>,
}

impl ByteData {
    /// Leaves the bytes of `ranges`, in this order, in `source`.
    #[must_use]
    pub fn streamed(ranges: Vec<Range<u64>>, source: Arc<dyn ReadAt>) -> Self {
        Self::Streamed(StreamedData {
            ranges: ranges.into(),
            source,
        })
    }

    /// Number of bytes.
    #[must_use]
    pub fn len(&self) -> u64 {
        match self {
            Self::Owned(data) => data.len() as u64,
            Self::Streamed(data) => data.ranges.iter().map(|part| part.end - part.start).sum(),
        }
    }

    /// Whether there are no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the bytes are read while the hash is written.
    #[must_use]
    pub fn is_streamed(&self) -> bool {
        matches!(self, Self::Streamed(_))
    }

    /// Writes the bytes as lowercase hexadecimal.
    pub(crate) fn write_hex(&self, out: &mut dyn Write) -> io::Result<()> {
        const CHUNK: usize = 16 * 1024;
        let data = match self {
            Self::Owned(data) => {
                return data
                    .chunks(CHUNK)
                    .try_for_each(|chunk| out.write_all(crate::format::hex(chunk).as_bytes()));
            }
            Self::Streamed(data) => data,
        };
        let mut chunk = vec![0; CHUNK];
        for part in data.ranges.iter() {
            let mut offset = part.start;
            while offset < part.end {
                let wanted =
                    usize::try_from(part.end - offset).map_or(CHUNK, |left| left.min(CHUNK));
                data.source.read_exact_at(offset, &mut chunk[..wanted])?;
                out.write_all(crate::format::hex(&chunk[..wanted]).as_bytes())?;
                offset += wanted as u64;
            }
        }
        Ok(())
    }
}

impl From<Vec<u8>> for ByteData {
    fn from(data: Vec<u8>) -> Self {
        Self::Owned(data)
    }
}

/// The bytes in memory, which streamed data has none of.
impl AsRef<[u8]> for ByteData {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Owned(data) => data,
            Self::Streamed(_) => &[],
        }
    }
}

impl std::fmt::Debug for ByteData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Owned(data) => formatter.write_str(&crate::format::hex(data)),
            Self::Streamed(_) => write!(formatter, "<{} bytes of the artifact>", self.len()),
        }
    }
}

/// Streamed data is equal when it is the same part of an artifact of the same
/// size; the bytes are not compared.
impl PartialEq for ByteData {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Owned(left), Self::Owned(right)) => left == right,
            (Self::Streamed(left), Self::Streamed(right)) => {
                left.ranges == right.ranges && left.source.len() == right.source.len()
            }
            _ => false,
        }
    }
}

impl Eq for ByteData {}

impl Hash for ByteData {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.is_streamed().hash(state);
        match self {
            Self::Owned(data) => data.hash(state),
            Self::Streamed(data) => data.ranges.hash(state),
        }
    }
}
