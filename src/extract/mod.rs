//! Artifact extraction into the same hash type instances used by parsing.

use std::fs::{self, File, Metadata};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::{HashValue, RenderError, RenderOptions, Tool};

/// Hashes produced by one extractor.
pub type Extracted = Vec<Box<dyn HashValue>>;

/// Random-access byte source used by extractors.
pub trait ReadAt: Send + Sync {
    /// Total number of bytes available.
    fn len(&self) -> u64;

    /// Returns whether the source has no bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads up to `out.len()` bytes starting at `offset`.
    ///
    /// A short read means the source ended. Reading at or past the end returns
    /// zero bytes.
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize>;

    /// Reads exactly `out.len()` bytes starting at `offset`.
    fn read_exact_at(&self, mut offset: u64, mut out: &mut [u8]) -> io::Result<()> {
        while !out.is_empty() {
            match self.read_at(offset, out)? {
                0 => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "artifact ended before the requested range",
                    ));
                }
                read => {
                    offset += read as u64;
                    out = &mut out[read..];
                }
            }
        }
        Ok(())
    }

    /// Reads the whole source into memory.
    fn read_all(&self) -> io::Result<Vec<u8>> {
        let len = usize::try_from(self.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "artifact is too large"))?;
        let mut data = vec![0; len];
        self.read_exact_at(0, &mut data)?;
        Ok(data)
    }

    /// Reads exactly `len` bytes starting at `offset` into a new buffer.
    ///
    /// The range is checked against [`ReadAt::len`] before anything is
    /// allocated, so a length taken from artifact data cannot request more
    /// memory than the artifact holds.
    fn read_vec(&self, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let len = checked_range(self.len(), offset, len)?;
        let mut data = vec![0; len];
        self.read_exact_at(offset, &mut data)?;
        Ok(data)
    }
}

/// Validates that `offset..offset + len` lies inside a source of `total` bytes.
fn checked_range(total: u64, offset: u64, len: u64) -> io::Result<usize> {
    offset
        .checked_add(len)
        .filter(|end| *end <= total)
        .and_then(|_| usize::try_from(len).ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "artifact ended before the requested range",
            )
        })
}

/// In-memory artifact source.
#[derive(Clone, Debug)]
pub struct MemorySource {
    data: Arc<[u8]>,
}

impl MemorySource {
    /// Creates a source from owned bytes.
    #[must_use]
    pub fn new(data: Vec<u8>) -> Self {
        Self { data: data.into() }
    }
}

impl From<Vec<u8>> for MemorySource {
    fn from(data: Vec<u8>) -> Self {
        Self::new(data)
    }
}

impl ReadAt for MemorySource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let Some(rest) = self.data.get(offset..) else {
            return Ok(0);
        };
        let read = rest.len().min(out.len());
        out[..read].copy_from_slice(&rest[..read]);
        Ok(read)
    }
}

/// File-backed artifact source with positioned reads.
pub struct FileSource {
    file: Mutex<File>,
    len: u64,
}

impl FileSource {
    /// Opens a regular file as a random-access source, following symlinks.
    ///
    /// FIFOs, sockets, devices, and directories are rejected before opening,
    /// so a hostile path cannot block on `open` or stream without end.
    pub fn open(path: &Path) -> io::Result<Self> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(not_regular());
        }
        Self::checked(File::open(path)?, &metadata)
    }

    fn open_unfollowed(path: &Path, metadata: &Metadata) -> io::Result<Self> {
        if !metadata.file_type().is_file() {
            return Err(not_regular());
        }
        Self::checked(File::open(path)?, metadata)
    }

    fn checked(file: File, expected: &Metadata) -> io::Result<Self> {
        let metadata = file.metadata()?;
        if !metadata.is_file() || !same_file(expected, &metadata) {
            return Err(not_regular());
        }
        Ok(Self {
            file: Mutex::new(file),
            len: metadata.len(),
        })
    }
}

fn not_regular() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "not a regular file")
}

#[cfg(unix)]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(not(unix))]
fn same_file(_: &Metadata, _: &Metadata) -> bool {
    true
}

/// Largest sibling `.salt`, `.keyfile`, or `.key` file attached automatically.
///
/// Salts and binary keyfiles are at most a few hundred bytes and KeePass XML
/// keyfiles a few kilobytes, so 1 MiB leaves ample room while bounding what a
/// hostile sibling can make an extractor read. Larger files need
/// `--companion`.
pub const IMPLICIT_COMPANION_LIMIT: u64 = 1 << 20;

const IMPLICIT_COMPANIONS: [(&str, &str); 3] =
    [("salt", "salt"), ("keyfile", "keyfile"), ("key", "keyfile")];

/// Files of an ENCDataVault that decide on the key derivation of the vault
/// next to them.
const VAULT_FILES: [&str; 2] = ["filesystem.dat", "index.dat"];
const VAULT_COMPANIONS: [(&str, &str); 2] =
    [("enckey.dat", "enckey"), ("keychain.dat", "keychain")];

/// Sibling file considered as an implicit companion while opening an artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionNotice {
    /// Companion role the sibling would fill.
    pub role: &'static str,
    /// Path of the sibling.
    pub path: PathBuf,
    /// Why the sibling was ignored, or `None` when it was attached.
    pub skipped: Option<String>,
}

impl ReadAt for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let mut file = self
            .file
            .lock()
            .map_err(|_| io::Error::other("artifact file lock is poisoned"))?;
        file.seek(SeekFrom::Start(offset))?;
        file.read(out)
    }
}

/// Role of a member inside a logical artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberRole {
    /// Main input, such as a key file or a disk image.
    Primary,
    /// Named companion, such as `SAM`, `SYSTEM`, or `login-data`.
    Named(String),
}

/// One byte source belonging to an artifact.
pub struct ArtifactMember {
    /// Role that identifies this member.
    pub role: MemberRole,
    /// Byte source for the member.
    pub source: Arc<dyn ReadAt>,
}

/// One named option an extractor accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OptionSpec {
    /// Name passed to `--opt`.
    pub name: &'static str,
    /// Whether the option requires a `NAME=VALUE` argument.
    pub takes_value: bool,
    /// One-line description shown by `omniex show`.
    pub help: &'static str,
}

impl OptionSpec {
    /// Declares a boolean option.
    #[must_use]
    pub const fn flag(name: &'static str, help: &'static str) -> Self {
        Self {
            name,
            takes_value: false,
            help,
        }
    }

    /// Declares an option that requires a value.
    #[must_use]
    pub const fn value(name: &'static str, help: &'static str) -> Self {
        Self {
            name,
            takes_value: true,
            help,
        }
    }
}

/// One companion input an extractor accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompanionSpec {
    /// Role passed to `--companion NAME=PATH`.
    pub name: &'static str,
    /// Whether extraction fails without this companion.
    pub required: bool,
    /// One-line description shown by `omniex show`.
    pub help: &'static str,
}

impl CompanionSpec {
    /// Declares a companion that extraction requires.
    #[must_use]
    pub const fn required(name: &'static str, help: &'static str) -> Self {
        Self {
            name,
            required: true,
            help,
        }
    }

    /// Declares a companion that only some artifacts need.
    #[must_use]
    pub const fn optional(name: &'static str, help: &'static str) -> Self {
        Self {
            name,
            required: false,
            help,
        }
    }
}

/// Extractor options supplied by the caller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractOptions {
    entries: Vec<(String, Option<String>)>,
}

impl ExtractOptions {
    /// Creates an empty option set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an option, returning `false` when the name is already present.
    pub fn set(&mut self, name: impl Into<String>, value: Option<String>) -> bool {
        let name = name.into();
        if self.flag(&name) {
            return false;
        }
        self.entries.push((name, value));
        true
    }

    /// Removes an option.
    pub fn remove(&mut self, name: &str) {
        self.entries.retain(|(entry, _)| entry != name);
    }

    /// Returns whether an option was supplied.
    #[must_use]
    pub fn flag(&self, name: &str) -> bool {
        self.entries.iter().any(|(entry, _)| entry == name)
    }

    /// Returns the value of an option that takes one.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(entry, _)| entry == name)
            .and_then(|(_, value)| value.as_deref())
    }

    /// Iterates over the supplied options in declaration order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, Option<&str>)> {
        self.entries
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_deref()))
    }

    /// Whether no options were supplied.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Logical input presented to extractors.
pub struct Artifact {
    label: String,
    members: Vec<ArtifactMember>,
    options: ExtractOptions,
    skipped: Mutex<Vec<String>>,
}

impl Artifact {
    /// Creates an artifact with one primary member.
    #[must_use]
    pub fn new(label: impl Into<String>, source: impl ReadAt + 'static) -> Self {
        Self {
            label: label.into(),
            members: vec![ArtifactMember {
                role: MemberRole::Primary,
                source: Arc::new(source),
            }],
            options: ExtractOptions::new(),
            skipped: Mutex::default(),
        }
    }

    /// Creates an artifact from an in-memory byte string.
    #[must_use]
    pub fn from_bytes(label: impl Into<String>, data: Vec<u8>) -> Self {
        Self::new(label, MemorySource::from(data))
    }

    /// Opens a file as an artifact, attaching implicit sibling companions.
    pub fn from_file(path: &Path) -> io::Result<Self> {
        Self::open_file(path).map(|(artifact, _)| artifact)
    }

    /// Opens a file as an artifact and reports the siblings it considered.
    ///
    /// `<artifact>.salt`, `<artifact>.keyfile`, and `<artifact>.key`, or
    /// without the first the artifact's name with that extension instead of
    /// its own, are attached, and next to the `filesystem.dat` or `index.dat` of
    /// an ENCDataVault also `enckey.dat` and `keychain.dat`, only when they are
    /// regular files, not symlinks, and no larger
    /// than [`IMPLICIT_COMPANION_LIMIT`]. Other siblings with those names are
    /// ignored and reported with a reason.
    pub fn open_file(path: &Path) -> io::Result<(Self, Vec<CompanionNotice>)> {
        let mut artifact = Self::new(path.display().to_string(), FileSource::open(path)?);
        let mut notices = Vec::new();
        // `db.kdbx.key` names its artifact; `db.key` can belong to another
        // file, so it counts only without the first.
        let mut companions: Vec<_> = IMPLICIT_COMPANIONS
            .iter()
            .map(|(extension, role)| {
                let mut appended = path.as_os_str().to_owned();
                appended.push(".");
                appended.push(extension);
                let appended = PathBuf::from(appended);
                let companion = if fs::symlink_metadata(&appended).is_ok() {
                    appended
                } else {
                    path.with_extension(extension)
                };
                (companion, *role)
            })
            .collect();
        let vault = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|name| {
                VAULT_FILES
                    .iter()
                    .any(|file| name.eq_ignore_ascii_case(file))
            });
        if vault {
            companions.extend(
                VAULT_COMPANIONS
                    .iter()
                    .map(|(file, role)| (path.with_file_name(file), *role)),
            );
        }
        for (companion, role) in companions {
            if artifact.member(role).is_some() {
                continue;
            }
            if companion == path {
                continue;
            }
            let skipped = match implicit_companion(&companion) {
                Ok(None) => continue,
                Ok(Some(source)) => {
                    artifact.members.push(ArtifactMember {
                        role: MemberRole::Named(role.to_owned()),
                        source: Arc::new(source),
                    });
                    None
                }
                Err(reason) => Some(reason),
            };
            notices.push(CompanionNotice {
                role,
                path: companion,
                skipped,
            });
        }
        Ok((artifact, notices))
    }

    /// Attaches extractor options.
    #[must_use]
    pub fn with_options(mut self, options: ExtractOptions) -> Self {
        self.options = options;
        self
    }

    /// Enables slower exhaustive extraction where an extractor supports it.
    #[must_use]
    pub fn with_deep(mut self, deep: bool) -> Self {
        if deep {
            self.options.set("deep", None);
        } else {
            self.options.remove("deep");
        }
        self
    }

    /// Whether the caller explicitly requested a slower exhaustive scan.
    #[must_use]
    pub fn deep(&self) -> bool {
        self.flag("deep")
    }

    /// Options supplied by the caller.
    #[must_use]
    pub fn options(&self) -> &ExtractOptions {
        &self.options
    }

    /// Whether a named option was supplied.
    #[must_use]
    pub fn flag(&self, name: &str) -> bool {
        self.options.flag(name)
    }

    /// Value of a named option.
    #[must_use]
    pub fn option(&self, name: &str) -> Option<&str> {
        self.options.value(name)
    }

    /// Adds a named companion member, replacing any member with that name.
    #[must_use]
    pub fn with_member(mut self, name: impl Into<String>, source: impl ReadAt + 'static) -> Self {
        let role = MemberRole::Named(name.into());
        self.members.retain(|member| member.role != role);
        self.members.push(ArtifactMember {
            role,
            source: Arc::new(source),
        });
        self
    }

    /// Human-readable artifact label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Primary member.
    #[must_use]
    pub fn primary(&self) -> &dyn ReadAt {
        &*self.members[0].source
    }

    /// Shared handle to the primary member, for values that outlive extraction.
    #[must_use]
    pub fn primary_shared(&self) -> Arc<dyn ReadAt> {
        Arc::clone(&self.members[0].source)
    }

    /// Looks up a named companion member.
    #[must_use]
    pub fn member(&self, name: &str) -> Option<&dyn ReadAt> {
        self.members.iter().find_map(|member| match &member.role {
            MemberRole::Named(role) if role == name => Some(&*member.source),
            _ => None,
        })
    }

    /// Records why an extractor left out a record it recognized, so that the
    /// caller can report it. Values that were extracted are still returned.
    pub fn note_skipped(&self, reason: impl Into<String>) {
        self.skipped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(reason.into());
    }

    /// Takes the reasons recorded since the last call.
    #[must_use]
    pub fn take_skipped(&self) -> Vec<String> {
        std::mem::take(
            &mut *self
                .skipped
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// All members in declaration order.
    #[must_use]
    pub fn members(&self) -> &[ArtifactMember] {
        &self.members
    }

    /// The artifact with its primary cut to at most `limit` bytes, for
    /// probes of line-oriented text formats: a cut file ends at its last
    /// complete line, so a parser sees whole records only. Companions and
    /// options are kept.
    pub fn text_prefix(&self, limit: u64) -> io::Result<Self> {
        let primary = self.primary();
        let len = primary.len().min(limit);
        let mut data = primary.read_vec(0, len)?;
        if len < primary.len()
            && let Some(end) = data.iter().rposition(|byte| *byte == b'\n')
        {
            data.truncate(end + 1);
        }
        let mut members: Vec<ArtifactMember> = self
            .members
            .iter()
            .filter(|member| member.role != MemberRole::Primary)
            .map(|member| ArtifactMember {
                role: member.role.clone(),
                source: Arc::clone(&member.source),
            })
            .collect();
        members.insert(
            0,
            ArtifactMember {
                role: MemberRole::Primary,
                source: Arc::new(MemorySource::from(data)),
            },
        );
        Ok(Self {
            label: self.label.clone(),
            members,
            options: self.options.clone(),
            skipped: Mutex::default(),
        })
    }

    fn bounded(&self, budget: u64) -> Self {
        Self {
            label: self.label.clone(),
            members: self
                .members
                .iter()
                .map(|member| ArtifactMember {
                    role: member.role.clone(),
                    source: Arc::new(ProbeSource::new(Arc::clone(&member.source), budget)),
                })
                .collect(),
            options: self.options.clone(),
            skipped: Mutex::default(),
        }
    }
}

fn implicit_companion(path: &Path) -> Result<Option<FileSource>, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    if metadata.file_type().is_symlink() {
        return Err("symbolic links are not attached automatically".to_owned());
    }
    if !metadata.is_file() {
        return Err(not_regular().to_string());
    }
    let too_large = || format!("larger than the {IMPLICIT_COMPANION_LIMIT}-byte implicit limit");
    if metadata.len() > IMPLICIT_COMPANION_LIMIT {
        return Err(too_large());
    }
    let source = FileSource::open_unfollowed(path, &metadata).map_err(|error| error.to_string())?;
    if source.len > IMPLICIT_COMPANION_LIMIT {
        return Err(too_large());
    }
    Ok(Some(source))
}

/// Bytes a single probe may read before it is treated as not recognized.
///
/// Auto-detection probes every registered extractor. A probe that needs more
/// than this is doing full-artifact analysis, which belongs behind `--type`,
/// and would otherwise make detection proportional to the artifact size.
const PROBE_BUDGET: u64 = 2 * 1024 * 1024;

/// How much of a text artifact a probe reads: within the probe budget, with
/// room left for companions.
pub const TEXT_PROBE_PREFIX: u64 = 1024 * 1024;

const BUDGET_EXCEEDED: &str = "probe read budget exceeded; use --type for a full scan";

/// Whether an error comes from a probe reading past its budget, for probes
/// that answer `Maybe` rather than `No` when the evidence lies further in.
pub(crate) fn budget_exceeded(error: &ExtractError) -> bool {
    match error {
        ExtractError::Invalid(message) | ExtractError::Unsupported(message) => {
            message.contains(BUDGET_EXCEEDED)
        }
    }
}

/// Read budget applied to one probe.
struct ProbeSource {
    inner: Arc<dyn ReadAt>,
    remaining: Mutex<u64>,
}

impl ProbeSource {
    fn new(inner: Arc<dyn ReadAt>, budget: u64) -> Self {
        Self {
            inner,
            remaining: Mutex::new(budget),
        }
    }

    fn charge(&self, bytes: u64) -> io::Result<()> {
        let mut remaining = self
            .remaining
            .lock()
            .map_err(|_| io::Error::other("probe read budget lock is poisoned"))?;
        if bytes > *remaining {
            return Err(io::Error::other(BUDGET_EXCEEDED));
        }
        *remaining -= bytes;
        Ok(())
    }
}

impl ReadAt for ProbeSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        self.charge(out.len() as u64)?;
        self.inner.read_at(offset, out)
    }

    fn read_all(&self) -> io::Result<Vec<u8>> {
        self.charge(self.inner.len())?;
        self.inner.read_all()
    }

    fn read_vec(&self, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        checked_range(self.inner.len(), offset, len)?;
        self.charge(len)?;
        self.inner.read_vec(offset, len)
    }
}

/// Result of asking an extractor whether it recognizes an artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// This is not the extractor's format.
    No,
    /// The format is possible but has no reliable signature.
    Maybe(String),
    /// The extractor is confident that it recognizes the artifact.
    Yes(String),
    /// The extractor recognizes the artifact but no extractable hash exists.
    Unsupported(String),
}

impl Probe {
    /// Builds a `Maybe` probe with a reason.
    #[must_use]
    pub fn maybe(reason: impl Into<String>) -> Self {
        Self::Maybe(reason.into())
    }

    /// Builds a `Yes` probe with evidence.
    #[must_use]
    pub fn yes(evidence: impl Into<String>) -> Self {
        Self::Yes(evidence.into())
    }

    /// Builds an `Unsupported` probe with the reason no hash exists.
    #[must_use]
    pub fn unsupported(reason: impl Into<String>) -> Self {
        Self::Unsupported(reason.into())
    }

    /// Returns the evidence or reason for a probe that is not `No`.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::No => None,
            Self::Maybe(reason) | Self::Yes(reason) | Self::Unsupported(reason) => Some(reason),
        }
    }
}

/// A failure while extracting an artifact.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExtractError {
    /// The artifact is not in a shape this extractor understands.
    #[error("{0}")]
    Unsupported(String),
    /// The artifact is in the expected shape but is malformed.
    #[error("{0}")]
    Invalid(String),
}

/// One extractor for a hash type.
pub trait Extractor: Sync {
    /// Hash type slug this extractor produces.
    fn slug(&self) -> &'static str;

    /// Options this extractor understands, for `--opt` validation.
    fn options(&self) -> &'static [OptionSpec] {
        &[]
    }

    /// Companion inputs this extractor accepts.
    fn companions(&self) -> &'static [CompanionSpec] {
        &[]
    }

    /// Whether this extractor can return `Probe::Yes` for a valid artifact.
    ///
    /// Extractors that can only produce `Probe::Maybe` override this to return
    /// `false`.
    fn exact(&self) -> bool {
        true
    }

    /// Reports whether this extractor recognizes an artifact.
    fn probe(&self, artifact: &Artifact) -> Probe;

    /// Extracts every matching hash from an artifact.
    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError>;
}

/// Candidate extractor with the reason it matched.
pub struct Candidate {
    /// Registered extractor.
    pub extractor: &'static dyn Extractor,
    /// Probe evidence or reason.
    pub reason: String,
}

/// Outcome of probing every registered extractor.
pub enum Selection {
    /// Exactly one extractor is confident.
    Unique(&'static dyn Extractor),
    /// Several extractors are confident.
    Ambiguous(Vec<Candidate>),
    /// No extractor is confident, but some consider the artifact possible.
    Unconfirmed(Vec<Candidate>),
    /// No extractor is confident, and one recognizes a format with no hash.
    Unsupported(Candidate),
    /// No extractor recognized the artifact.
    None,
}

/// Outcome of auto-detection, including probes that panicked.
pub struct Detection {
    /// Auto-selection result over the probes that completed.
    pub selection: Selection,
    /// Extractors whose probe panicked and were treated as `Probe::No`.
    pub panicked: Vec<&'static dyn Extractor>,
}

/// Probes extractors and applies the auto-selection policy.
///
/// `Unique` requires exactly one `Probe::Yes`. `Probe::Maybe` never selects an
/// extractor automatically. When nothing is confident, a recognized but
/// unreachable format takes precedence over unconfirmed candidates.
#[must_use]
pub fn select(extractors: &[&'static dyn Extractor], artifact: &Artifact) -> Selection {
    detect(extractors, artifact).selection
}

/// Like [`select`], but also reports extractors whose probe panicked.
///
/// A panicking probe is a bug in that extractor. It is treated as not
/// recognizing the artifact so that one faulty probe cannot stop detection for
/// every other format. The panic still reaches the installed panic hook.
#[must_use]
pub fn detect(extractors: &[&'static dyn Extractor], artifact: &Artifact) -> Detection {
    let mut confident = Vec::new();
    let mut possible = Vec::new();
    let mut unsupported = Vec::new();
    let mut panicked = Vec::new();

    for extractor in extractors {
        let artifact = artifact.bounded(PROBE_BUDGET);
        let probe =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| extractor.probe(&artifact)));
        let Ok(probe) = probe else {
            panicked.push(*extractor);
            continue;
        };
        match probe {
            Probe::No => {}
            Probe::Maybe(reason) => possible.push(Candidate {
                extractor: *extractor,
                reason,
            }),
            Probe::Yes(reason) => confident.push(Candidate {
                extractor: *extractor,
                reason,
            }),
            Probe::Unsupported(reason) => unsupported.push(Candidate {
                extractor: *extractor,
                reason,
            }),
        }
    }

    let selection = match confident.len() {
        1 => Selection::Unique(confident[0].extractor),
        _ if confident.len() > 1 => Selection::Ambiguous(confident),
        0 if !unsupported.is_empty() => Selection::Unsupported(unsupported.remove(0)),
        0 if possible.is_empty() => Selection::None,
        0 => Selection::Unconfirmed(possible),
        _ => unreachable!(),
    };
    Detection {
        selection,
        panicked,
    }
}

mod adxcrypt;
mod aix;
mod ansible;
mod apple_dmg_v2_3des;
mod bisq;
mod bitcoinj;
mod bitshares_v2;
mod bks;
mod blockchain;
mod bounded;
mod cardano_byron;
mod container;
mod dashlane;
mod ecryptfs;
mod electrum;
mod encfs;
mod enpass;
mod ethereum;
mod exodus;
mod fernet;
mod filezilla;
mod geli;
mod hashdump;
mod hashlist;
mod iwork;
mod json;
mod jwt;
mod known_hosts;
mod kwallet;
mod ldap;
mod leveldb;
mod lotus;
mod lotus85;
mod metamask;
mod monero;
mod multibit;
mod odf;
mod onepassword_agile;
mod openbsd_softraid;
mod partitions;
mod pgp;
mod pgpdisk;
mod pgpsda;
mod pgpwde;
mod plist;
mod pwsafe;
mod racf;
mod shadow;
mod sql;
mod sqlite;
mod virtualbox;
mod winzip;

mod armory;
mod bitcoin_wallet;
mod bitcoin_wif;
mod bitshares_wallet;
mod bitwarden_master_hash;
mod blockchain_second;
mod clipperz;
mod cryptosafe;
mod dogechain;
mod jks_private_key;
mod keepass;
mod keepass4;
mod keplr;
mod keyring;
mod krb5asrep23;
mod krb5asrep_aes;
mod krb5tgs23;
mod lastpass;
mod lpcli;
mod mozilla_3des;
mod mozilla_aes;
mod multibit_wallet;
pub(crate) mod net;
mod office;
mod office2016_sheetprotection;
mod oldoffice;
mod onepassword_cloud;
mod onepassword_mobile;
mod openssl_enc;
mod pdf;
mod pem_private_key;
mod pfx;
mod pkzip;
mod pst;
mod putty;
mod pwsafe_v2;
mod rar3hp;
mod rar3p;
mod rar5;
mod sappse;
mod securezip;
mod sevenzip;
mod sshng;
mod stellar;
mod terra;
mod tezos;
mod wpa_pmkid;
mod wpa_pmkid_legacy;
mod xca;

mod android_backup;
mod android_fde;
mod android_fde_samsung;
mod apfs;
mod apple_dmg_v1;
mod apple_dmg_v2_aes;
mod apple_keychain;
mod apple_secure_notes;
mod bitlocker;
mod chap;
mod dcc2;
mod diskcryptor;
mod dpapi;
mod eigrp;
mod filevault2;
mod flask_session;
mod fscrypt;
mod hsrp;
mod iphone_passcode;
mod iscsi_chap;
mod itunes_backup;
mod krb4;
mod krb5pa23;
mod krb5pa_aes;
mod krb5tgs_aes;
mod luks_v1;
mod luks_v2;
mod macos_pbkdf2_sha512;
mod macos_sha1;
mod macos_sha512;
mod mschapv2;
mod netntlmv1;
mod netntlmv2;
mod ntlm;
mod ospf_md5;
mod racf_kdfaes_passphrase;
mod radius;
mod signal;
mod sip_digest;
mod snmpv3;
mod sntp_ms;
mod sqlcipher;
mod tacacs_plus;
mod tcp_md5;
mod telegram;
mod truecrypt;
mod veeam;
mod veracrypt;
mod vmware_vmx;
mod vnc;
mod windows_hello;

mod ike_psk;
mod krb5db;
mod krb5db_aes;
mod krb5db_old;

mod bestcrypt_container;
mod encdatavault;
mod keystore;
mod o5logon;
mod oubliette;
mod pop3_apop;
mod streams;
mod strip;

pub static EXTRACTORS: &[&dyn Extractor] = &[
    &adxcrypt::AdxcryptExtractor,
    &aix::AixSmd5Extractor,
    &aix::AixSsha1Extractor,
    &aix::AixSsha256Extractor,
    &aix::AixSsha512Extractor,
    &ansible::AnsibleVaultExtractor,
    &bitshares_v2::BitsharesV2Extractor,
    &bks::BksExtractor,
    &bisq::BisqExtractor,
    &blockchain::BlockchainExtractor,
    &cardano_byron::CardanoByronExtractor,
    &dashlane::DashlaneExtractor,
    &apple_dmg_v1::AppleDmgV1Extractor,
    &apple_dmg_v2_3des::AppleDmgV2DesExtractor,
    &ecryptfs::EcryptfsExtractor,
    &electrum::ElectrumExtractor,
    &encfs::EncfsExtractor,
    &ethereum::EthereumPbkdf2Extractor,
    &ethereum::EthereumPresaleExtractor,
    &ethereum::EthereumScryptExtractor,
    &enpass::EnpassExtractor,
    &exodus::ExodusExtractor,
    &fernet::FernetExtractor,
    &filezilla::FileZillaServerExtractor,
    &geli::GeliExtractor,
    &pgp::PgpExtractor,
    &iwork::IworkExtractor,
    &jwt::JwtExtractor,
    &hashdump::As400DesExtractor,
    &hashdump::As400Ssha1Extractor,
    &hashdump::Lotus6Extractor,
    &hashdump::Lotus8Extractor,
    &hashdump::OpenvmsExtractor,
    &hashdump::OracleOtmExtractor,
    &hashdump::RacfKdfaesExtractor,
    &hashdump::RacfPassphraseExtractor,
    &hashdump::SybasePropExtractor,
    &hashlist::Blake2bExtractor,
    &hashlist::Blake2s256Extractor,
    &hashlist::EdonRExtractor,
    &hashlist::FugueExtractor,
    &hashlist::GroestlExtractor,
    &hashlist::HamsiExtractor,
    &hashlist::JhExtractor,
    &hashlist::LuffaExtractor,
    &hashlist::ShabalExtractor,
    &hashlist::Shavite3Extractor,
    &hashlist::SimdExtractor,
    &hashlist::GostExtractor,
    &hashlist::Has160Extractor,
    &hashlist::Mdc2Extractor,
    &hashlist::Md6Extractor,
    &hashlist::PanamaExtractor,
    &hashlist::RadioGatunExtractor,
    &hashlist::KeccakExtractor,
    &hashlist::LmExtractor,
    &hashlist::Md2Extractor,
    &hashlist::Md4Extractor,
    &hashlist::Md5Extractor,
    &ntlm::NtlmExtractor,
    &hashlist::RipemdExtractor,
    &hashlist::Sha0Extractor,
    &hashlist::Sha1Extractor,
    &hashlist::Sha224Extractor,
    &hashlist::Sha3Extractor,
    &hashlist::Sha256Extractor,
    &hashlist::Sha384Extractor,
    &hashlist::Sha512Extractor,
    &hashlist::Sm3Extractor,
    &hashlist::Skein512Extractor,
    &hashlist::SnefruExtractor,
    &hashlist::StreebogExtractor,
    &hashlist::TigerExtractor,
    &hashlist::WhirlpoolExtractor,
    &known_hosts::KnownHostsExtractor,
    &kwallet::KwalletExtractor,
    &lotus::Lotus5Extractor,
    &lotus85::Lotus85Extractor,
    &ldap::LdapSha1Extractor,
    &ldap::LdapSsha1Extractor,
    &ldap::LdapSsha256Extractor,
    &ldap::LdapSsha512Extractor,
    &virtualbox::VirtualboxExtractor,
    &winzip::WinZipExtractor,
    &monero::MoneroExtractor,
    &metamask::MetamaskExtractor,
    &metamask::MetamaskMobileExtractor,
    &multibit::MultibitHdExtractor,
    &multibit::MultibitKeyExtractor,
    &odf::OdfExtractor,
    &onepassword_agile::OnepasswordAgileExtractor,
    &openbsd_softraid::OpenbsdSoftraidExtractor,
    &pgpdisk::PgpdiskExtractor,
    &pgpsda::PgpsdaExtractor,
    &pgpwde::PgpwdeExtractor,
    &pwsafe::PwsafeExtractor,
    &pwsafe::PwsafeV3Extractor,
    &racf::RacfExtractor,
    &shadow::Apr1Extractor,
    &shadow::BcryptExtractor,
    &shadow::BsdiCryptExtractor,
    &shadow::DesCryptExtractor,
    &shadow::Md5CryptExtractor,
    &shadow::Sha1cryptExtractor,
    &shadow::Sha256CryptExtractor,
    &shadow::Sha512CryptExtractor,
    &shadow::SunMd5Extractor,
    &shadow::YescryptExtractor,
    &sql::Mssql2000Extractor,
    &sql::Mssql2005Extractor,
    &sql::Mssql2012Extractor,
    &sql::Mssql2025Extractor,
    &sql::Mysql323Extractor,
    &sql::MysqlAExtractor,
    &sql::MysqlSha1Extractor,
    &sql::OracleHExtractor,
    &sql::OracleSha1Extractor,
    &sql::OracleTExtractor,
    &sql::ScramSha256Extractor,
    &pkzip::PkzipExtractor,
    &securezip::SecurezipExtractor,
    &rar3p::Rar3pExtractor,
    &rar3hp::Rar3hpExtractor,
    &office::OfficeExtractor,
    &oubliette::OublietteBlowfishExtractor,
    &oubliette::OublietteIdeaExtractor,
    &office2016_sheetprotection::Office2016SheetprotectionExtractor,
    &oldoffice::OldOfficeExtractor,
    &rar5::Rar5Extractor,
    &sevenzip::SevenZipExtractor,
    &pdf::PdfExtractor,
    &pst::PstExtractor,
    &sappse::SappseExtractor,
    &openssl_enc::OpensslEncExtractor,
    &pfx::Pkcs12Extractor,
    &pem_private_key::PemPrivateKeyExtractor,
    &jks_private_key::JksPrivateKeyExtractor,
    &sshng::SshngExtractor,
    &putty::PuttyExtractor,
    &clipperz::ClipperzExtractor,
    &keepass::KeepassExtractor,
    &keepass4::Keepass4Extractor,
    &pwsafe_v2::PwsafeV2Extractor,
    &xca::XcaExtractor,
    &bitwarden_master_hash::BitwardenMasterHashExtractor,
    &lastpass::LastpassExtractor,
    &lpcli::LpcliExtractor,
    &onepassword_cloud::OnepasswordCloudExtractor,
    &onepassword_mobile::OnepasswordMobileExtractor,
    &armory::ArmoryExtractor,
    &cryptosafe::CryptosafeExtractor,
    &keyring::KeyringExtractor,
    &mozilla_3des::Mozilla3desExtractor,
    &mozilla_aes::MozillaAesExtractor,
    &blockchain_second::BlockchainSecondExtractor,
    &dogechain::DogechainExtractor,
    &tezos::TezosExtractor,
    &keplr::KeplrExtractor,
    &stellar::StellarExtractor,
    &terra::TerraExtractor,
    &bitcoin_wif::BitcoinWifExtractor,
    &bitcoin_wallet::BitcoinWalletExtractor,
    &multibit_wallet::MultibitWalletExtractor,
    &bitshares_wallet::BitsharesWalletExtractor,
    &krb5asrep23::Krb5AsRep23Extractor,
    &krb5asrep_aes::Krb5AsrepAesExtractor,
    &krb5tgs23::Krb5Tgs23Extractor,
    &wpa_pmkid::WpaPmkidExtractor,
    &wpa_pmkid_legacy::WpaPmkidLegacyExtractor,
    &bitlocker::BitlockerExtractor,
    &dcc2::Dcc2Extractor,
    &dpapi::DpapiExtractor,
    &veeam::VeeamExtractor,
    &windows_hello::WindowsHelloExtractor,
    &apple_keychain::AppleKeychainExtractor,
    &apple_secure_notes::AppleSecureNotesExtractor,
    &macos_pbkdf2_sha512::MacosPbkdf2Sha512Extractor,
    &macos_sha1::MacosSha1Extractor,
    &macos_sha512::MacosSha512Extractor,
    &iphone_passcode::IphonePasscodeExtractor,
    &itunes_backup::ItunesBackupExtractor,
    &apple_dmg_v2_aes::AppleDmgV2AesExtractor,
    &android_backup::AndroidBackupExtractor,
    &android_fde::AndroidFdeExtractor,
    &luks_v1::LuksV1Extractor,
    &luks_v2::LuksV2Extractor,
    &truecrypt::TrueCryptExtractor,
    &veracrypt::VeraCryptExtractor,
    &vnc::VncExtractor,
    &diskcryptor::DiskcryptorExtractor,
    &filevault2::FileVault2Extractor,
    &apfs::ApfsExtractor,
    &android_fde_samsung::AndroidFdeSamsungExtractor,
    &fscrypt::FscryptExtractor,
    &vmware_vmx::VmwareVmxExtractor,
    &signal::SignalExtractor,
    &telegram::TelegramExtractor,
    &sqlcipher::SqlcipherExtractor,
    &flask_session::FlaskSessionExtractor,
    &racf_kdfaes_passphrase::RacfKdfaesPassphraseExtractor,
    &krb5tgs_aes::Krb5TgsAesExtractor,
    &krb5pa23::Krb5Pa23Extractor,
    &krb5pa_aes::Krb5PaAesExtractor,
    &chap::ChapExtractor,
    &krb4::Krb4Extractor,
    &mschapv2::Mschapv2Extractor,
    &netntlmv1::NetNtlmV1Extractor,
    &netntlmv2::NetNtlmV2Extractor,
    &iscsi_chap::IscsiChapExtractor,
    &snmpv3::Snmpv3Extractor,
    &radius::RadiusExtractor,
    &tacacs_plus::TacacsPlusExtractor,
    &sip_digest::SipDigestExtractor,
    &ospf_md5::OspfMd5Extractor,
    &tcp_md5::TcpMd5Extractor,
    &hsrp::HsrpExtractor,
    &eigrp::EigrpExtractor,
    &sntp_ms::SntpMsExtractor,
    &krb5db_aes::Krb5DbAesExtractor,
    &krb5db_old::Krb5DbOldExtractor,
    &ike_psk::IkePskExtractor,
    &bestcrypt_container::BestcryptContainerExtractor,
    &encdatavault::EncDataVaultMd5Extractor,
    &encdatavault::EncDataVaultPbkdf2Extractor,
    &keystore::KeystoreExtractor,
    &o5logon::O5logonExtractor,
    &pop3_apop::Pop3ApopExtractor,
    &strip::StripExtractor,
];

/// Returns the extractor registered for a slug.
#[must_use]
pub fn by_slug(slug: &str) -> Option<&'static dyn Extractor> {
    EXTRACTORS
        .iter()
        .copied()
        .find(|extractor| extractor.slug() == slug)
}

/// Reports a failed read as `truncated`, unless the probe's read budget ended.
pub(crate) fn read_failed(error: &io::Error, truncated: &str) -> ExtractError {
    let message = error.to_string();
    ExtractError::Invalid(if message.contains(BUDGET_EXCEEDED) {
        message
    } else {
        truncated.to_owned()
    })
}

/// Reads a companion that holds one line of text, without a byte order mark
/// and the space around it. `None` means that it was not given or is empty.
pub(crate) fn companion_text(
    artifact: &Artifact,
    name: &str,
) -> Result<Option<String>, ExtractError> {
    let Some(source) = artifact.member(name) else {
        return Ok(None);
    };
    let data = source.read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read the companion `{name}`: {error}"))
    })?;
    let text = decode_text(data, name).map_err(|_| {
        ExtractError::Invalid(format!(
            "the companion `{name}` is neither UTF-8 nor UTF-16 text"
        ))
    })?;
    Ok(Some(text.trim().to_owned()).filter(|text| !text.is_empty()))
}

/// Whether bytes may be salt or ciphertext: random data has many different
/// byte values, and text, code and tables have few.
pub(crate) fn looks_random(data: &[u8]) -> bool {
    let mut seen = [false; 256];
    for byte in data {
        seen[usize::from(*byte)] = true;
    }
    let different = seen.iter().filter(|seen| **seen).count() as f64;
    let missed = (255.0f64 / 256.0).powf(data.len() as f64);
    different >= 0.75 * 256.0 * (1.0 - missed)
}

/// Records an extractor recognizes but leaves out, counted by reason.
#[derive(Debug, Default)]
pub(crate) struct LeftOut(std::collections::BTreeMap<String, usize>);

impl LeftOut {
    /// Counts one record; `reason` follows the number in the message.
    pub(crate) fn add(&mut self, reason: impl Into<String>) {
        *self.0.entry(reason.into()).or_default() += 1;
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Notes each reason on the artifact when hashes were found, and makes
    /// the reasons the error when only such records were.
    pub(crate) fn report(&self, artifact: &Artifact, found: bool) -> Result<(), ExtractError> {
        let mut reasons = self
            .0
            .iter()
            .map(|(reason, count)| format!("{count} {reason}"));
        if found {
            reasons.for_each(|reason| artifact.note_skipped(reason));
        } else if !self.0.is_empty() {
            let reasons = reasons.by_ref().collect::<Vec<_>>().join("; ");
            return Err(ExtractError::Unsupported(format!("found only {reasons}")));
        }
        Ok(())
    }
}

/// Returns the values found and notes the records left out, or fails with
/// `none` and the first reason if nothing was found.
pub(crate) fn found_or<T>(
    artifact: &Artifact,
    values: Vec<T>,
    left_out: Vec<String>,
    none: &str,
) -> Result<Vec<T>, ExtractError> {
    if values.is_empty() {
        return Err(ExtractError::Unsupported(match left_out.first() {
            Some(reason) => format!("{none}: {reason}"),
            None => none.to_owned(),
        }));
    }
    for reason in left_out {
        artifact.note_skipped(reason);
    }
    Ok(values)
}

/// The error of an extractor that found nothing, with the first record it left
/// out as the reason.
pub(crate) fn none_found(artifact: &Artifact, none: &str) -> ExtractError {
    ExtractError::Unsupported(match artifact.take_skipped().first() {
        Some(reason) => format!("{none}: {reason}"),
        None => none.to_owned(),
    })
}

/// Decodes a text artifact: UTF-8, or UTF-16 with a byte order mark, as Windows
/// programs save it.
pub(crate) fn decode_text(data: Vec<u8>, what: &str) -> Result<String, ExtractError> {
    let wide = |data: &[u8], unit: fn([u8; 2]) -> u16| {
        let units = data.chunks_exact(2).map(|pair| unit([pair[0], pair[1]]));
        char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .ok()
    };
    let text = match data.as_slice() {
        [0xff, 0xfe, rest @ ..] => wide(rest, u16::from_le_bytes),
        [0xfe, 0xff, rest @ ..] => wide(rest, u16::from_be_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => str::from_utf8(rest).ok().map(str::to_owned),
        _ => String::from_utf8(data).ok(),
    };
    text.ok_or_else(|| ExtractError::Invalid(format!("{what} is not UTF-8 or UTF-16")))
}

/// Reads a whole text artifact; see [`decode_text`].
pub(crate) fn read_text(artifact: &Artifact, what: &str) -> Result<String, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    decode_text(data, what)
}

/// Probes the first part of a text artifact, so that its size does not matter.
pub(crate) fn probe_text<T>(
    artifact: &Artifact,
    evidence: &str,
    extract: impl Fn(&Artifact) -> Result<Vec<T>, ExtractError>,
) -> Probe {
    match text_start(artifact) {
        Some(start) if extract(&start).is_ok_and(|found| !found.is_empty()) => Probe::yes(evidence),
        _ => Probe::No,
    }
}

/// The first part of an artifact that can be text, for a probe.
pub(crate) fn text_start(artifact: &Artifact) -> Option<Artifact> {
    let mut start = [0; 4096];
    let read = artifact.primary().read_at(0, &mut start).ok()?;
    let wide = start.starts_with(&[0xff, 0xfe]) || start.starts_with(&[0xfe, 0xff]);
    if read == 0 || (!wide && start[..read].contains(&0)) {
        return None;
    }
    artifact.text_prefix(TEXT_PROBE_PREFIX).ok()
}

/// Passes a list to `visit` in parts of whole lines, so that large dumps are
/// not held in memory. A part does not end before a line that starts with a
/// space, which continues the one before in LDIF. Text is decoded as
/// [`read_list`] does.
pub(crate) fn for_each_list_part(
    artifact: &Artifact,
    what: &str,
    mut visit: impl FnMut(&str),
) -> Result<(), ExtractError> {
    const CHUNK: usize = 1 << 20;
    let source = artifact.primary();
    let cannot_read =
        |error| ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()));
    let mut buffer = vec![0; CHUNK];
    let mut offset = 0;
    let mut pending = Vec::new();
    loop {
        let read = source.read_at(offset, &mut buffer).map_err(cannot_read)?;
        if offset == 0 && matches!(buffer[..read], [0xff, 0xfe, ..] | [0xfe, 0xff, ..]) {
            visit(&read_list(artifact, what)?);
            return Ok(());
        }
        if read == 0 {
            break;
        }
        offset += read as u64;
        let searched = pending.len().saturating_sub(1);
        pending.extend_from_slice(&buffer[..read]);
        let end = pending[searched..]
            .windows(2)
            .rposition(|pair| pair[0] == b'\n' && pair[1] != b' ');
        if let Some(end) = end {
            let rest = pending.split_off(searched + end + 1);
            visit(&String::from_utf8_lossy(without_mark(&pending)));
            pending = rest;
        }
    }
    visit(&String::from_utf8_lossy(without_mark(&pending)));
    Ok(())
}

fn without_mark(data: &[u8]) -> &[u8] {
    data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data)
}

/// Reads a list whose names and comments can have any 8-bit encoding. Bytes
/// that are not UTF-8 become U+FFFD, so callers must not take a hash or a
/// salt that holds one.
pub(crate) fn read_list(artifact: &Artifact, what: &str) -> Result<String, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xfe, 0xff]) {
        return decode_text(data, what);
    }
    Ok(String::from_utf8_lossy(without_mark(&data)).into_owned())
}

/// Deepest element nesting that is parsed. The formats read here stay far
/// below it, and the parser calls itself for each open element.
const XML_DEPTH: usize = 128;

/// Most attributes of one element, and namespace declarations of a document.
/// The parser's time grows with the square of the one and faster with the other.
const XML_ATTRIBUTES: usize = 128;
const XML_NAMESPACES: usize = 64;

/// Whether an XML text exceeds the limits above, or its document type declares
/// entities, which could hide elements.
fn xml_too_complex(text: &str) -> bool {
    let bytes = text.as_bytes();
    let namespaces = memchr::memmem::find_iter(bytes, b"xmlns");
    if namespaces.take(XML_NAMESPACES + 1).count() > XML_NAMESPACES {
        return true;
    }
    let mut depth = 0usize;
    let mut at = 0;
    while let Some(found) = memchr::memchr(b'<', &bytes[at..]) {
        at += found;
        let rest = &bytes[at..];
        let skip = |end: &[u8]| {
            memchr::memmem::find(rest, end).map_or(rest.len(), |found| found + end.len())
        };
        if rest.starts_with(b"<!--") {
            at += 4;
            at +=
                memchr::memmem::find(&bytes[at..], b"-->").map_or(bytes.len() - at, |end| end + 3);
        } else if rest.starts_with(b"<![CDATA[") {
            at += skip(b"]]>");
        } else if rest.starts_with(b"<?") {
            at += skip(b"?>");
        } else if rest.starts_with(b"<!") {
            let declaration = skip(b">");
            if rest[..declaration].contains(&b'[') {
                return true;
            }
            at += declaration;
        } else {
            let mut quote = None;
            let end = rest.iter().position(|byte| match quote {
                Some(open) => {
                    if *byte == open {
                        quote = None;
                    }
                    false
                }
                None if matches!(byte, b'"' | b'\'') => {
                    quote = Some(*byte);
                    false
                }
                None => *byte == b'>',
            });
            let Some(end) = end else {
                return false;
            };
            if memchr::memchr_iter(b'=', &rest[..end]).count() > XML_ATTRIBUTES
                && attributes(&rest[..end]) > XML_ATTRIBUTES
            {
                return true;
            }
            if rest[1] == b'/' {
                depth = depth.saturating_sub(1);
            } else if rest[end - 1] != b'/' {
                depth += 1;
                if depth > XML_DEPTH {
                    return true;
                }
            }
            at += end + 1;
        }
    }
    false
}

/// The number of quoted values in a tag.
fn attributes(tag: &[u8]) -> usize {
    let mut count = 0;
    let mut quote = None;
    for byte in tag {
        match quote {
            Some(open) if *byte == open => quote = None,
            Some(_) => {}
            None if matches!(byte, b'"' | b'\'') => {
                quote = Some(*byte);
                count += 1;
            }
            None => {}
        }
    }
    count
}

/// Parses XML that may carry a document type declaration, as Boost and old
/// OpenOffice versions write it.
pub(crate) fn parse_xml(text: &str) -> Result<roxmltree::Document<'_>, ExtractError> {
    if xml_too_complex(text) {
        return Err(ExtractError::Invalid(
            "XML that nests too deep, has too many attributes or declares entities".to_owned(),
        ));
    }
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..roxmltree::ParsingOptions::default()
    };
    roxmltree::Document::parse_with_options(text, options)
        .map_err(|error| ExtractError::Invalid(error.to_string()))
}

/// Runs an extractor, and leaves out values that no tool loads and values
/// whose serialization contains a control character.
///
/// Values left out are noted on the artifact; see [`Artifact::take_skipped`].
/// When nothing else was found, they are the error.
///
/// Usernames, comments, aliases, and similar text come from the artifact and
/// reach hash files and terminals. A newline there would inject extra hash
/// lines, and an escape sequence would control the terminal. Streamed values
/// are not checked because their payload is hex-encoded while it is written.
pub fn run(extractor: &dyn Extractor, artifact: &Artifact) -> Result<Extracted, ExtractError> {
    let mut left_out = LeftOut::default();
    let mut control = None;
    let mut values = extractor.extract(artifact)?;
    values.retain(|value| {
        if value.modes().is_empty() {
            left_out.add("hashes outside the limits of hashcat and John");
            return false;
        }
        let failure = [Tool::Hashcat, Tool::John]
            .into_iter()
            .filter(|_| !value.streams())
            .find_map(|tool| {
                let options = RenderOptions {
                    tool,
                    ..RenderOptions::default()
                };
                match value.render(&options) {
                    Err(error @ RenderError::ControlCharacter { .. }) => Some(error.to_string()),
                    _ => None,
                }
            });
        if let Some(failure) = failure {
            left_out.add("hashes with a control character in a name or other text");
            control.get_or_insert(failure);
            return false;
        }
        true
    });
    if let Some(control) = control
        && values.is_empty()
    {
        return Err(ExtractError::Invalid(control));
    }
    left_out.report(artifact, !values.is_empty() || left_out.is_empty())?;
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        slug: &'static str,
        probe: fn() -> Probe,
    }

    impl Extractor for Fake {
        fn slug(&self) -> &'static str {
            self.slug
        }

        fn probe(&self, _: &Artifact) -> Probe {
            (self.probe)()
        }

        fn extract(&self, _: &Artifact) -> Result<Extracted, ExtractError> {
            Err(ExtractError::Unsupported("fake extractor".to_owned()))
        }
    }

    static YES_A: Fake = Fake {
        slug: "yes-a",
        probe: || Probe::yes("signature A"),
    };
    static YES_B: Fake = Fake {
        slug: "yes-b",
        probe: || Probe::yes("signature B"),
    };
    static MAYBE: Fake = Fake {
        slug: "maybe",
        probe: || Probe::maybe("no signature"),
    };
    static NO: Fake = Fake {
        slug: "no",
        probe: || Probe::No,
    };
    static UNSUPPORTED: Fake = Fake {
        slug: "unsupported",
        probe: || Probe::unsupported("key is not in the file"),
    };

    fn artifact() -> Artifact {
        Artifact::from_bytes("test", (0..=9).collect::<Vec<u8>>())
    }

    #[test]
    fn memory_source_reads_ranges_and_stops_at_the_end() {
        let source = MemorySource::from((0..=9).collect::<Vec<u8>>());
        let mut out = [0xff; 4];

        assert_eq!(source.len(), 10);
        assert_eq!(source.read_at(3, &mut out).unwrap(), 4);
        assert_eq!(out, [3, 4, 5, 6]);

        out[2..].fill(0xff);
        assert_eq!(source.read_at(8, &mut out).unwrap(), 2);
        assert_eq!(out, [8, 9, 0xff, 0xff]);

        assert_eq!(source.read_at(10, &mut out).unwrap(), 0);
        assert_eq!(source.read_at(u64::MAX, &mut out).unwrap(), 0);
    }

    #[test]
    fn read_exact_at_rejects_short_sources() {
        let source = MemorySource::from(vec![1, 2, 3]);
        let mut out = [0; 3];
        assert!(source.read_exact_at(0, &mut out).is_ok());

        let error = source.read_exact_at(1, &mut out).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn artifact_exposes_label_members_and_companions() {
        let artifact = Artifact::from_bytes("main.bin", vec![1, 2, 3])
            .with_member("SYSTEM", MemorySource::from(vec![4, 5]));

        assert_eq!(artifact.label(), "main.bin");
        assert_eq!(artifact.primary().read_all().unwrap(), [1, 2, 3]);
        assert_eq!(
            artifact.member("SYSTEM").unwrap().read_all().unwrap(),
            [4, 5]
        );
        assert!(artifact.member("SAM").is_none());
        assert_eq!(artifact.members().len(), 2);
    }

    #[test]
    fn select_requires_exactly_one_confident_probe() {
        let artifact = artifact();

        assert!(matches!(
            select(&[&NO, &MAYBE], &artifact),
            Selection::Unconfirmed(candidates) if candidates.len() == 1
        ));
        assert!(matches!(select(&[&NO], &artifact), Selection::None));
        assert!(matches!(
            select(&[&MAYBE, &YES_A], &artifact),
            Selection::Unique(extractor) if extractor.slug() == "yes-a"
        ));
        assert!(matches!(
            select(&[&YES_A, &YES_B], &artifact),
            Selection::Ambiguous(candidates) if candidates.len() == 2
        ));
        assert!(matches!(
            select(&[&NO, &MAYBE], &artifact),
            Selection::Unconfirmed(candidates)
                if candidates[0].reason == "no signature"
        ));
    }

    #[test]
    fn select_prefers_a_recognized_unsupported_format() {
        let artifact = artifact();

        assert!(matches!(
            select(&[&MAYBE, &UNSUPPORTED], &artifact),
            Selection::Unsupported(candidate)
                if candidate.reason == "key is not in the file"
        ));
        assert!(matches!(
            select(&[&UNSUPPORTED, &YES_A], &artifact),
            Selection::Unique(extractor) if extractor.slug() == "yes-a"
        ));
    }

    #[test]
    fn selection_does_not_call_extract() {
        struct Counting;
        static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

        impl Extractor for Counting {
            fn slug(&self) -> &'static str {
                "counting"
            }

            fn probe(&self, _: &Artifact) -> Probe {
                Probe::maybe("try me")
            }

            fn extract(&self, _: &Artifact) -> Result<Extracted, ExtractError> {
                CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(Vec::new())
            }
        }

        let _ = select(&[&Counting], &artifact());
        assert_eq!(CALLS.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn detect_survives_a_panicking_probe_and_reports_it() {
        static PANICS: Fake = Fake {
            slug: "panics",
            probe: || panic!("probe bug"),
        };

        let detection = detect(&[&PANICS, &YES_A, &NO], &artifact());

        assert!(matches!(
            detection.selection,
            Selection::Unique(extractor) if extractor.slug() == "yes-a"
        ));
        assert_eq!(detection.panicked.len(), 1);
        assert_eq!(detection.panicked[0].slug(), "panics");

        let detection = detect(&[&PANICS], &artifact());
        assert!(matches!(detection.selection, Selection::None));
        assert_eq!(detection.panicked.len(), 1);
        assert!(matches!(
            select(&[&PANICS, &MAYBE], &artifact()),
            Selection::Unconfirmed(_)
        ));
    }
}

#[cfg(test)]
mod probe_budget_tests {
    use super::*;

    #[test]
    fn probe_sources_stop_after_the_budget() {
        let artifact = Artifact::from_bytes("large", vec![0u8; 3 * 1024 * 1024]);
        let bounded = artifact.bounded(PROBE_BUDGET);

        assert!(bounded.primary().read_all().is_err());
        assert!(bounded.primary().read_exact_at(0, &mut [0u8; 4096]).is_ok());
        assert!(
            bounded
                .primary()
                .read_exact_at(0, &mut vec![0u8; 3 * 1024 * 1024])
                .is_err()
        );
    }

    #[test]
    fn read_vec_rejects_ranges_beyond_the_source_before_allocating() {
        let source = MemorySource::new(vec![1, 2, 3, 4, 5]);

        assert_eq!(source.read_vec(1, 3).unwrap(), [2, 3, 4]);
        assert_eq!(source.read_vec(5, 0).unwrap(), [] as [u8; 0]);
        assert_eq!(
            source.read_vec(0, u64::MAX).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            source.read_vec(u64::MAX, 2).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(source.read_vec(4, 2).is_err());
    }

    #[test]
    fn probe_read_vec_checks_the_budget_before_allocating() {
        let artifact = Artifact::from_bytes("large", vec![7u8; 3 * 1024 * 1024]);
        let bounded = artifact.bounded(PROBE_BUDGET);
        let source = bounded.primary();

        assert!(source.read_vec(0, u64::MAX).is_err());
        assert!(source.read_vec(0, 3 * 1024 * 1024).is_err());
        assert_eq!(source.read_vec(16, 4096).unwrap(), vec![7u8; 4096]);
        assert!(source.read_vec(0, PROBE_BUDGET).is_err());
    }
}
