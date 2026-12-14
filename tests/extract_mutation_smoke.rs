//! Deterministic mutation smoke test over every committed artifact fixture.
//!
//! Each fixture is mutated with a fixed-seed generator (bit flips, interesting
//! integers, length-like fields replaced by huge values, truncation, splices,
//! deletions, and text fragments such as unbalanced braces, multi-byte
//! characters, and overflowing numbers). Every mutated
//! input goes through every probe with the auto-detection read budget, then
//! through the fixture's own extractor and every extractor whose probe was
//! confident, and every extracted value is rendered for both tools.
//!
//! A second, systematic pass feeds the fixture's own extractor truncations of
//! the fixture and length-like fields shrunk to small boundary values, which is
//! where a nested record shorter than its parser expects shows up. A fixture
//! whose full set of damaged inputs would exceed the per-fixture time budget,
//! judged from its undamaged run, is sampled evenly down to that budget.
//!
//! A panic, a call slower than the time ceiling, or a single allocation above
//! the allocation ceiling is a failure. Every failure is reported with its
//! case, iteration, and seed, and the test fails once at the end. This is the
//! regression gate for the bug classes the `fuzz/` targets look for; it is not
//! a replacement for them.
//!
//! Environment:
//!
//! - `OMNIEX_MUTATION_ITERATIONS`: mutations per fixture case.
//! - `OMNIEX_MUTATION_CASE`: run only cases whose label contains this text.
//! - `OMNIEX_MUTATION_DUMP`: directory that receives every failing input.
//!
//! Both tests share the allocation and hang trackers, so they run one at a time.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io::Write;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use omniex::extract::{self, Artifact, Extractor, MemorySource, Selection};
use omniex::{RenderOptions, Tool};

const DEFAULT_ITERATIONS: u64 = 16;
const ALLOCATION_CEILING: usize = 256 * 1024 * 1024;
const CALL_CEILING: Duration = Duration::from_secs(5);
const HANG_LIMIT: Duration = Duration::from_secs(120);
const FULL_TRUNCATION: usize = 256;
const TRUNCATION_POINTS: usize = 128;
const FIELD_WINDOW: usize = 64 * 1024;
const FIXTURE_BUDGET: Duration = Duration::from_millis(50);
const MIN_DAMAGED_PER_FIXTURE: usize = 16;
const SHRUNK: &[u64] = &[0, 1, 4, 8, 16, 32];

static SERIAL: Mutex<()> = Mutex::new(());

/// Counts the largest single allocation so oversized requests fail the test.
struct CountingAllocator;

static LARGEST: AtomicUsize = AtomicUsize::new(0);
static CURRENT: Mutex<Option<(String, Instant)>> = Mutex::new(None);

impl CountingAllocator {
    fn note(size: usize) {
        LARGEST.fetch_max(size, Ordering::Relaxed);
        if size > ALLOCATION_CEILING
            && let Ok(current) = CURRENT.try_lock()
            && let Some((label, _)) = current.as_ref()
        {
            // The request may still abort the process if the system refuses
            // it, so name the input first.
            let mut stderr = std::io::stderr().lock();
            let _ = stderr.write_all(b"oversized allocation during ");
            let _ = stderr.write_all(label.as_bytes());
            let _ = stderr.write_all(b"\n");
        }
    }
}

// SAFETY: every call forwards to the system allocator unchanged.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Self::note(layout.size());
        // SAFETY: forwarded with the caller's layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Self::note(layout.size());
        // SAFETY: forwarded with the caller's layout.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        Self::note(new_size);
        // SAFETY: forwarded with the caller's pointer and layout.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded with the caller's pointer and layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

thread_local! {
    static PANICS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Records every panic on this thread, including panics caught by the code
/// under test, so a probe panic is reported even if detection survives it.
fn install_panic_recorder() {
    panic::set_hook(Box::new(|info| {
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .map(|message| (*message).to_owned())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-string panic payload".to_owned());
        let location = info
            .location()
            .map(|location| format!("{}:{}", location.file(), location.line()))
            .unwrap_or_default();
        PANICS.with(|panics| panics.borrow_mut().push(format!("{message} at {location}")));
    }));
}

fn take_panics() -> Vec<String> {
    PANICS.with(|panics| std::mem::take(&mut *panics.borrow_mut()))
}

/// Aborts the run with the input's name when one call never returns.
fn spawn_watchdog() {
    std::thread::spawn(|| {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let Ok(current) = CURRENT.lock() else {
                return;
            };
            if let Some((label, started)) = current.as_ref()
                && started.elapsed() > HANG_LIMIT
            {
                eprintln!("mutation smoke: {label} did not finish within {HANG_LIMIT:?}");
                std::process::exit(101);
            }
        }
    });
}

/// xorshift64*: small, fast, and stable across platforms and releases.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() % bound as u64) as usize
        }
    }

    /// Offsets favor the first 512 bytes and the first 4 KiB, where headers,
    /// lengths, and offsets live.
    fn offset(&mut self, len: usize) -> usize {
        match self.below(3) {
            0 => self.below(len.min(512)),
            1 => self.below(len.min(4096)),
            _ => self.below(len),
        }
    }
}

const INTERESTING: &[u64] = &[
    0,
    1,
    0x7f,
    0x80,
    0xff,
    0x100,
    0x7fff,
    0x8000,
    0xffff,
    0x1_0000,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_fffe,
    0xffff_ffff,
    0x1_0000_0000,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    u64::MAX,
];

/// Fragments that break text formats: delimiters, multi-byte characters that
/// split badly when sliced by byte offset, and numbers that overflow.
const TEXT: &[&[u8]] = &[
    b"{",
    b"}",
    b"\"",
    b":",
    b"$",
    b"*",
    b"\n",
    b"\0",
    "\u{e9}".as_bytes(),
    "\u{20ac}".as_bytes(),
    "\u{1f600}".as_bytes(),
    b"-1",
    b"0",
    b"4294967296",
    b"99999999999999999999",
];

fn write_int(data: &mut [u8], at: usize, value: u64, width: usize, big_endian: bool) {
    let bytes = if big_endian {
        value.to_be_bytes()[8 - width..].to_vec()
    } else {
        value.to_le_bytes()[..width].to_vec()
    };
    for (slot, byte) in data[at..].iter_mut().zip(bytes) {
        *slot = byte;
    }
}

/// Finds an aligned word that looks like a length, count, or offset: small
/// and non-zero in either byte order.
fn small_field(data: &[u8], rng: &mut Rng, width: usize) -> Option<(usize, bool)> {
    let words = data.len().min(64 * 1024) / width;
    for _ in 0..64 {
        let at = rng.below(words) * width;
        let word = data.get(at..at + width)?;
        let mut le = [0; 8];
        let mut be = [0; 8];
        le[..width].copy_from_slice(word);
        be[8 - width..].copy_from_slice(word);
        let (le, be) = (u64::from_le_bytes(le), u64::from_be_bytes(be));
        if (1..=0x10_0000).contains(&le) {
            return Some((at, false));
        }
        if (1..=0x10_0000).contains(&be) {
            return Some((at, true));
        }
    }
    None
}

fn mutate(input: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut data = input.to_vec();
    for _ in 0..=rng.below(4) {
        if data.is_empty() {
            data.push(rng.next() as u8);
            continue;
        }
        let len = data.len();
        match rng.below(10) {
            0 => {
                let at = rng.offset(len);
                data[at] ^= 1 << rng.below(8);
            }
            1 => {
                let at = rng.offset(len);
                data[at] = [0, 1, 0x7f, 0x80, 0xff][rng.below(5)];
            }
            2 => {
                let value = INTERESTING[rng.below(INTERESTING.len())];
                let width = [2, 4, 8][rng.below(3)];
                let big_endian = rng.next() & 1 == 0;
                let at = rng.offset(len);
                write_int(&mut data, at, value, width, big_endian);
            }
            3 | 4 => {
                let width = [2, 4, 8][rng.below(3)];
                if let Some((at, big_endian)) = small_field(&data, rng, width) {
                    let value = INTERESTING[INTERESTING.len() - 1 - rng.below(9)];
                    write_int(&mut data, at, value, width, big_endian);
                }
            }
            5 => data.truncate(rng.below(len)),
            6 => {
                let from = rng.below(len);
                let size = rng.below((len - from).min(256)) + 1;
                let chunk = data[from..from + size].to_vec();
                let to = rng.offset(len);
                if rng.next() & 1 == 0 {
                    data.splice(to..to, chunk);
                } else {
                    for (slot, byte) in data[to..].iter_mut().zip(&chunk) {
                        *slot = *byte;
                    }
                }
            }
            7 => {
                let from = rng.offset(len);
                let size = rng.below((len - from).min(256)) + 1;
                data.drain(from..from + size);
            }
            _ => {
                let fragment = TEXT[rng.below(TEXT.len())];
                let at = rng.offset(len);
                if rng.next() & 1 == 0 {
                    data.splice(at..at, fragment.iter().copied());
                } else {
                    let end = (at + fragment.len()).min(len);
                    data.splice(at..end, fragment.iter().copied());
                }
            }
        }
    }
    data
}

struct Case {
    label: String,
    extractor: &'static dyn Extractor,
    data: Vec<u8>,
    companions: Vec<(String, Vec<u8>)>,
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/artifacts")
}

fn cases() -> Vec<Case> {
    let mut directories = std::fs::read_dir(fixtures())
        .expect("read fixtures")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect::<Vec<_>>();
    directories.sort();

    let mut cases = Vec::new();
    for directory in directories {
        let Ok(text) = std::fs::read_to_string(directory.join("manifest.toml")) else {
            continue;
        };
        let manifest: toml::Value = toml::from_str(&text).expect("parse fixture manifest");
        let name = directory.file_name().and_then(|name| name.to_str());
        let Some(extractor) = manifest
            .get("type")
            .and_then(toml::Value::as_str)
            .and_then(extract::by_slug)
            .or_else(|| name.and_then(extract::by_slug))
        else {
            continue;
        };

        let entries = manifest
            .get("case")
            .and_then(toml::Value::as_array)
            .cloned()
            .unwrap_or_else(|| vec![manifest.clone()]);
        let mut files = entries
            .iter()
            .filter_map(|entry| {
                let artifact = entry.get("artifact")?.as_str()?.to_owned();
                let companions = entry
                    .get("companions")
                    .and_then(toml::Value::as_table)
                    .map(|table| {
                        table
                            .iter()
                            .filter_map(|(role, file)| {
                                Some((role.clone(), file.as_str()?.to_owned()))
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                Some((artifact, companions))
            })
            .collect::<Vec<_>>();
        if files.is_empty() {
            let mut names = std::fs::read_dir(&directory)
                .expect("read fixture directory")
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|file| {
                    ![".hash", ".toml", ".sh", ".py", ".md"]
                        .iter()
                        .any(|suffix| file.ends_with(suffix))
                })
                .collect::<Vec<_>>();
            names.sort();
            files = names.into_iter().map(|name| (name, Vec::new())).collect();
        }

        for (file, companions) in files {
            let Ok(data) = std::fs::read(directory.join(&file)) else {
                continue;
            };
            let companions = companions
                .into_iter()
                .filter_map(|(role, file)| Some((role, std::fs::read(directory.join(file)).ok()?)))
                .collect();
            cases.push(Case {
                label: format!("{}/{file}", extractor.slug()),
                extractor,
                data,
                companions,
            });
        }
    }
    cases
}

fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Runs one step and reports panics, slow calls, and oversized allocations.
fn guarded<T>(
    label: &str,
    step: &str,
    failures: &mut Vec<String>,
    run: impl FnOnce() -> T,
) -> Option<T> {
    if let Ok(mut current) = CURRENT.lock() {
        *current = Some((format!("{label}: {step}"), Instant::now()));
    }
    LARGEST.store(0, Ordering::Relaxed);
    let started = Instant::now();
    let result = panic::catch_unwind(AssertUnwindSafe(run));
    let elapsed = started.elapsed();
    let largest = LARGEST.load(Ordering::Relaxed);
    if let Ok(mut current) = CURRENT.lock() {
        *current = None;
    }

    let panics = take_panics();
    if result.is_err() && panics.is_empty() {
        failures.push(format!("{label}: {step} panicked"));
    }
    for message in panics {
        failures.push(format!("{label}: {step} panicked: {message}"));
    }
    if elapsed > CALL_CEILING {
        failures.push(format!("{label}: {step} took {elapsed:?}"));
    }
    if largest > ALLOCATION_CEILING {
        failures.push(format!("{label}: {step} allocated {largest} bytes at once"));
    }
    result.ok()
}

fn extract_and_render(
    label: &str,
    extractor: &dyn Extractor,
    artifact: &Artifact,
    failures: &mut Vec<String>,
) {
    let step = format!("extract {}", extractor.slug());
    guarded(label, &step, failures, || {
        let Ok(values) = extractor.extract(artifact) else {
            return;
        };
        for value in values {
            let _ = value.describe();
            for tool in [Tool::Hashcat, Tool::John] {
                let opts = RenderOptions {
                    tool,
                    ..RenderOptions::default()
                };
                if value.streams() {
                    let _ = value.render_to(&opts, &mut std::io::sink());
                } else {
                    let _ = value.render(&opts);
                }
            }
        }
    });
}

fn run_case(case: &Case, iteration: u64, failures: &mut Vec<String>, dump: Option<&Path>) {
    let seed = fnv1a(&case.label) ^ iteration.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut rng = Rng::new(seed);
    let data = mutate(&case.data, &mut rng);
    let label = format!("{} #{iteration} seed={seed:#018x}", case.label);
    let before = failures.len();

    let mut artifact = Artifact::from_bytes(case.label.clone(), data.clone());
    for (role, bytes) in &case.companions {
        artifact = artifact.with_member(role.clone(), MemorySource::new(bytes.clone()));
    }

    let mut confident = BTreeSet::new();
    for extractor in extract::EXTRACTORS {
        let step = format!("probe {}", extractor.slug());
        let selection = guarded(&label, &step, failures, || {
            extract::select(std::slice::from_ref(extractor), &artifact)
        });
        if let Some(Selection::Unique(found)) = selection {
            confident.insert(found.slug());
        }
    }

    extract_and_render(&label, case.extractor, &artifact, failures);
    for slug in confident {
        if slug != case.extractor.slug()
            && let Some(extractor) = extract::by_slug(slug)
        {
            extract_and_render(&label, extractor, &artifact, failures);
        }
    }

    if failures.len() > before
        && let Some(directory) = dump
    {
        let name = format!("{}-{iteration}-{seed:016x}", case.label.replace('/', "_"));
        let _ = std::fs::create_dir_all(directory);
        let _ = std::fs::write(directory.join(name), &data);
    }
}

#[test]
fn mutated_fixtures_do_not_panic_hang_or_allocate_unboundedly() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let iterations = std::env::var("OMNIEX_MUTATION_ITERATIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_ITERATIONS);
    let filter = std::env::var("OMNIEX_MUTATION_CASE").ok();
    let dump = std::env::var_os("OMNIEX_MUTATION_DUMP").map(PathBuf::from);

    install_panic_recorder();
    spawn_watchdog();

    let cases = cases();
    assert!(!cases.is_empty(), "no artifact fixtures found");

    let mut failures = Vec::new();
    let mut ran = 0;
    for case in &cases {
        if filter
            .as_deref()
            .is_some_and(|filter| !case.label.contains(filter))
        {
            continue;
        }
        for iteration in 0..iterations {
            run_case(case, iteration, &mut failures, dump.as_deref());
            ran += 1;
        }
    }
    let _ = panic::take_hook();

    assert!(
        failures.is_empty(),
        "{} failures over {ran} mutated inputs:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn truncation_points(len: usize) -> Vec<usize> {
    let mut points = (0..len.min(FULL_TRUNCATION)).collect::<Vec<_>>();
    if len > FULL_TRUNCATION {
        let stride = ((len - FULL_TRUNCATION) / TRUNCATION_POINTS).max(1);
        points.extend((FULL_TRUNCATION..len).step_by(stride));
    }
    points
}

fn is_text(data: &[u8]) -> bool {
    let head = &data[..data.len().min(4096)];
    let printable = head
        .iter()
        .filter(|byte| byte.is_ascii_graphic() || b" \t\r\n".contains(byte))
        .count();
    printable * 20 > head.len() * 19
}

/// Aligned words in the window that look like a length, count, or offset:
/// a 32-bit value up to 1 MiB, or else a 16-bit value up to 4 KiB, little
/// endian first.
fn length_fields(data: &[u8]) -> Vec<(usize, usize, bool, u64)> {
    let window = &data[..data.len().min(FIELD_WINDOW)];
    let mut fields = Vec::new();
    for (index, word) in window.as_chunks::<4>().0.iter().enumerate() {
        let at = index * 4;
        let le = u64::from(u32::from_le_bytes(*word));
        let be = u64::from(u32::from_be_bytes(*word));
        if (1..=0x10_0000).contains(&le) {
            fields.push((at, 4, false, le));
        } else if (1..=0x10_0000).contains(&be) {
            fields.push((at, 4, true, be));
        } else {
            for half in [0, 2] {
                let pair = [word[half], word[half + 1]];
                let le = u64::from(u16::from_le_bytes(pair));
                let be = u64::from(u16::from_be_bytes(pair));
                if (1..=0x1000).contains(&le) {
                    fields.push((at + half, 2, false, le));
                } else if (1..=0x1000).contains(&be) {
                    fields.push((at + half, 2, true, be));
                }
            }
        }
    }
    fields
}

/// Each length-like field replaced in turn by smaller values, so a nested
/// record ends before the fields its parser reads.
fn shrunk_fields(data: &[u8]) -> Vec<(usize, usize, bool, u64)> {
    if is_text(data) {
        return Vec::new();
    }
    length_fields(data)
        .into_iter()
        .flat_map(|(at, width, big_endian, value)| {
            SHRUNK
                .iter()
                .copied()
                .chain([value - 1, value / 2])
                .filter(move |candidate| *candidate < value)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(move |candidate| (at, width, big_endian, candidate))
        })
        .collect()
}

enum Damage {
    Truncate(usize),
    Field {
        at: usize,
        width: usize,
        big_endian: bool,
        value: u64,
    },
}

impl Damage {
    fn apply(&self, original: &[u8]) -> (String, Vec<u8>) {
        match *self {
            Self::Truncate(len) => (format!("truncated to {len}"), original[..len].to_vec()),
            Self::Field {
                at,
                width,
                big_endian,
                value,
            } => {
                let mut data = original.to_vec();
                write_int(&mut data, at, value, width, big_endian);
                let order = if big_endian { "be" } else { "le" };
                (format!("u{}{order}@{at:#x}={value}", width * 8), data)
            }
        }
    }
}

fn damage(data: &[u8]) -> Vec<Damage> {
    truncation_points(data.len())
        .into_iter()
        .map(Damage::Truncate)
        .chain(
            shrunk_fields(data)
                .into_iter()
                .map(|(at, width, big_endian, value)| Damage::Field {
                    at,
                    width,
                    big_endian,
                    value,
                }),
        )
        .collect()
}

fn run_damaged(
    case: &Case,
    step: &str,
    data: Vec<u8>,
    failures: &mut Vec<String>,
    dump: Option<&Path>,
) {
    let label = format!("{} {step}", case.label);
    let before = failures.len();
    let mut artifact = Artifact::from_bytes(case.label.clone(), data.clone());
    for (role, bytes) in &case.companions {
        artifact = artifact.with_member(role.clone(), MemorySource::new(bytes.clone()));
    }
    guarded(&label, "probe", failures, || {
        case.extractor.probe(&artifact)
    });
    extract_and_render(&label, case.extractor, &artifact, failures);
    if failures.len() > before
        && let Some(directory) = dump
    {
        let name = format!(
            "{}-{}",
            case.label.replace('/', "_"),
            step.replace(' ', "-")
        );
        let _ = std::fs::create_dir_all(directory);
        let _ = std::fs::write(directory.join(name), &data);
    }
}

#[test]
fn truncated_fixtures_and_shrunk_length_fields_do_not_panic() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let filter = std::env::var("OMNIEX_MUTATION_CASE").ok();
    let dump = std::env::var_os("OMNIEX_MUTATION_DUMP").map(PathBuf::from);

    install_panic_recorder();
    spawn_watchdog();

    let mut failures = Vec::new();
    let mut ran = 0;
    for case in &cases() {
        if filter
            .as_deref()
            .is_some_and(|filter| !case.label.contains(filter))
        {
            continue;
        }
        let damage = damage(&case.data);
        let undamaged = (0..3)
            .map(|_| {
                let started = Instant::now();
                run_damaged(
                    case,
                    "undamaged",
                    case.data.clone(),
                    &mut failures,
                    dump.as_deref(),
                );
                started.elapsed()
            })
            .min()
            .unwrap_or_default();
        let affordable = usize::try_from(FIXTURE_BUDGET.as_nanos() / undamaged.as_nanos().max(1))
            .unwrap_or(usize::MAX)
            .max(MIN_DAMAGED_PER_FIXTURE);
        let keep = damage.len().min(affordable);
        for index in 0..keep {
            let (step, data) = damage[index * damage.len() / keep].apply(&case.data);
            run_damaged(case, &step, data, &mut failures, dump.as_deref());
            ran += 1;
        }
    }
    let _ = panic::take_hook();

    assert!(
        failures.is_empty(),
        "{} failures over {ran} damaged inputs:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
