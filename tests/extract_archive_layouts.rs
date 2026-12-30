//! ZIP and 7-Zip archives built from their published formats, with entries and
//! coders that need another line than the plain fixtures, or none. The
//! encrypted bytes are made up; only their layout matters here.

use omniex::extract::{self, Artifact, ExtractError, ExtractOptions, Probe};
use omniex::{Mode, RenderOptions, Tool};

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 * (crc & 1))
        })
    })
}

fn run(slug: &str, artifact: &Artifact) -> Result<Vec<String>, ExtractError> {
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    extract::run(extract::by_slug(slug).unwrap(), artifact).map(|values| {
        values
            .iter()
            .map(|value| value.render(&john).unwrap())
            .collect()
    })
}

fn probe(slug: &str, artifact: &Artifact) -> Probe {
    extract::by_slug(slug).unwrap().probe(artifact)
}

/// One ZIP entry: its local header with data, and its directory record.
#[derive(Clone)]
struct Entry {
    name: &'static str,
    method: u16,
    /// Sizes and CRC follow the data, as programs that write to a pipe do.
    streamed: bool,
    /// Writes those sizes in eight bytes.
    wide: bool,
    size: usize,
    extra: Vec<u8>,
    version: u16,
    flags: u16,
}

impl Entry {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            method: 8,
            streamed: false,
            wide: false,
            size: 40,
            extra: Vec::new(),
            version: 20,
            flags: 1,
        }
    }

    fn data(&self) -> Vec<u8> {
        self.name.bytes().cycle().take(self.size).collect()
    }

    fn header(&self, central: bool) -> Vec<u8> {
        let flags = self.flags | if self.streamed { 8 } else { 0 };
        let mut data = if central {
            b"PK\x01\x02\x14\x00".to_vec()
        } else {
            b"PK\x03\x04".to_vec()
        };
        data.extend(self.version.to_le_bytes());
        data.extend(flags.to_le_bytes());
        data.extend(self.method.to_le_bytes());
        data.extend([0x34, 0x12, 0x21, 0x43]);
        // Info-ZIP leaves the time in the CRC field of a streamed entry.
        let hidden = self.streamed && !central;
        data.extend(if hidden { [0, 0, 0x34, 0x12] } else { CRC });
        let sizes = if hidden { [0; 2] } else { [self.size, 99] };
        for size in sizes {
            data.extend(u32::try_from(size).unwrap().to_le_bytes());
        }
        data.extend(u16::try_from(self.name.len()).unwrap().to_le_bytes());
        data.extend(u16::try_from(self.extra.len()).unwrap().to_le_bytes());
        data
    }

    fn local(&self) -> Vec<u8> {
        let mut data = self.header(false);
        data.extend(self.name.bytes());
        data.extend(&self.extra);
        data.extend(self.data());
        if self.streamed {
            data.extend(b"PK\x07\x08");
            data.extend(CRC);
            for size in [self.size as u64, 99] {
                let bytes = size.to_le_bytes();
                data.extend(&bytes[..if self.wide { 8 } else { 4 }]);
            }
        }
        data
    }
}

const CRC: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

fn zip(entries: &[Entry]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut directory = Vec::new();
    for entry in entries {
        directory.extend(entry.header(true));
        directory.extend([0; 10]);
        directory.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
        directory.extend(entry.name.bytes());
        directory.extend(&entry.extra);
        data.extend(entry.local());
    }
    let start = u32::try_from(data.len()).unwrap();
    let count = u16::try_from(entries.len()).unwrap().to_le_bytes();
    data.extend(&directory);
    data.extend(b"PK\x05\x06\0\0\0\0");
    data.extend([count, count].concat());
    data.extend(u32::try_from(directory.len()).unwrap().to_le_bytes());
    data.extend(start.to_le_bytes());
    data.extend([0; 2]);
    data
}

fn archive(data: Vec<u8>) -> Artifact {
    Artifact::from_bytes("archive.zip", data)
}

#[test]
fn a_zip_without_its_end_is_read_from_its_headers() {
    let entries = [Entry::new("a.txt"), Entry::new("b.txt")];
    let whole = zip(&entries);
    let expected = run("pkzip", &archive(whole.clone())).unwrap();
    for cut in [1, 10, 21, 40] {
        let artifact = archive(whole[..whole.len() - cut].to_vec());
        assert_eq!(run("pkzip", &artifact).unwrap(), expected, "{cut} bytes");
        assert!(matches!(probe("pkzip", &artifact), Probe::Yes(_)));
    }
    // The signature in a comment is not the end record.
    let mut commented = whole.clone();
    let length = commented.len();
    commented[length - 2] = 6;
    commented.extend(b"xPK\x05\x06x");
    assert_eq!(run("pkzip", &archive(commented)).unwrap(), expected);

    // A download that broke off in the next entry's extra field.
    let mut third = Entry::new("c.txt");
    third.extra = vec![0; 20];
    let mut data = [entries[0].local(), entries[1].local()].concat();
    data.extend(&third.local()[..30 + 5 + 5]);
    let artifact = archive(data);
    assert_eq!(run("pkzip", &artifact).unwrap(), expected);
    assert!(artifact.take_skipped()[0].contains("damaged"));
}

#[test]
fn a_streamed_entry_takes_its_crc_from_the_descriptor() {
    for wide in [false, true] {
        let mut entry = Entry::new("a.txt");
        entry.streamed = true;
        entry.wide = wide;
        let expected = run("pkzip", &archive(zip(&[entry.clone()]))).unwrap();
        assert!(expected[0].contains("*44332211*"), "{}", expected[0]);
        let found = run("pkzip", &archive(entry.local())).unwrap();
        assert_eq!(found, expected, "wide {wide}");
    }
}

#[test]
fn many_headers_without_sizes_are_read_quickly() {
    let mut entry = Entry::new("a");
    entry.streamed = true;
    let header = &entry.local()[..31];
    let started = std::time::Instant::now();
    for slug in ["pkzip", "winzip"] {
        assert!(run(slug, &archive(header.repeat(20_000))).is_err());
    }
    assert!(started.elapsed().as_secs() < 20);
}

#[test]
fn zipcrypto_entries_that_no_line_can_hold_are_reported() {
    let mut bzip2 = Entry::new("b.bz2");
    bzip2.method = 12;
    let mixed = archive(zip(&[Entry::new("a.txt"), bzip2.clone()]));
    assert_eq!(run("pkzip", &mixed).unwrap().len(), 1);
    assert!(mixed.take_skipped()[0].contains("other than Deflate"));
    assert!(matches!(
        probe("pkzip", &archive(zip(&[bzip2]))),
        Probe::Unsupported(reason) if reason.contains("other than Deflate")
    ));
}

#[test]
fn one_entry_can_be_chosen_when_passwords_differ() {
    let data = zip(&[Entry::new("a.txt"), Entry::new("b.txt")]);
    let joined = archive(data.clone());
    assert!(run("pkzip", &joined).unwrap()[0].starts_with("$pkzip$2*"));
    assert!(joined.take_skipped()[0].contains("--opt entry=NAME"));
    let chosen = |name: &str| {
        let mut options = ExtractOptions::new();
        options.set("entry", Some(name.to_owned()));
        archive(data.clone()).with_options(options)
    };
    let one = chosen("b.txt");
    assert!(run("pkzip", &one).unwrap()[0].starts_with("$pkzip$1*"));
    assert!(one.take_skipped().is_empty());
    assert!(run("pkzip", &chosen("c.txt")).is_err());
}

#[test]
fn the_check_bytes_are_those_of_the_local_header() {
    let mut entry = Entry::new("a.txt");
    entry.streamed = true;
    let expected = run("pkzip", &archive(zip(&[entry.clone()]))).unwrap();
    let mut data = zip(&[entry]);
    let central = data.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    data[central + 12..central + 14].copy_from_slice(&[0xff, 0xff]);
    assert_eq!(run("pkzip", &archive(data)).unwrap(), expected);
}

#[test]
fn a_winzip_entry_listed_many_times_is_read_once() {
    let mut entry = Entry::new("a.txt");
    entry.method = 99;
    entry.size = 1 << 20;
    entry.extra = vec![0x01, 0x99, 7, 0, 2, 0, b'A', b'E', 3, 8, 0];
    let plain = zip(&[entry]);
    let central = plain.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let record = plain[central..plain.len() - 22].to_vec();
    let mut data = plain[..central].to_vec();
    data.extend(record.repeat(4000));
    let mut end = plain[plain.len() - 22..].to_vec();
    end[8..12].copy_from_slice(&[4000u16.to_le_bytes(), 4000u16.to_le_bytes()].concat());
    let size = u32::try_from(record.len() * 4000).unwrap();
    end[12..16].copy_from_slice(&size.to_le_bytes());
    data.extend(end);
    assert_eq!(run("winzip", &archive(data)).unwrap().len(), 1);
}

/// An entry with strong encryption (APPNOTE, section 7.2).
fn strong(name: &str, algorithm: u16, usage: u16, recipients: &[&[u8]]) -> Vec<u8> {
    let mut header = vec![16, 0];
    header.extend([9; 16]);
    header.extend([0; 4]);
    header.extend([3, 0]);
    header.extend(algorithm.to_le_bytes());
    header.extend(256u16.to_le_bytes());
    header.extend(usage.to_le_bytes());
    header.extend(144u16.to_le_bytes());
    header.extend([7; 144]);
    header.extend(u32::try_from(recipients.len()).unwrap().to_le_bytes());
    if !recipients.is_empty() {
        header.extend([0x04, 0x80, 20, 0]);
        for recipient in recipients {
            header.extend(u16::try_from(recipient.len()).unwrap().to_le_bytes());
            header.extend(*recipient);
        }
    }
    header.extend([2, 0, b'A', b'B']);
    let mut data = b"PK\x03\x04".to_vec();
    data.extend(51u16.to_le_bytes());
    data.extend([0x41, 0, 8, 0, 0, 0, 0, 0]);
    data.extend(CRC);
    data.extend(u32::try_from(header.len()).unwrap().to_le_bytes());
    data.extend(100u32.to_le_bytes());
    data.extend(u16::try_from(name.len()).unwrap().to_le_bytes());
    data.extend([0, 0]);
    data.extend(name.bytes());
    data.extend(header);
    data
}

#[test]
fn securezip_entries_are_told_apart_by_what_opens_them() {
    const AES256: u16 = 0x6610;
    let password = strong("a", AES256, 1, &[]);
    let expected = run("securezip", &archive(password.clone())).unwrap();
    let either = strong("a", AES256, 3, &[&[5; 60], &[6; 80]]);
    assert_eq!(run("securezip", &archive(either)).unwrap(), expected);
    for (other, reason) in [
        (strong("b", AES256, 2, &[&[5; 60]]), "only a certificate"),
        (strong("b", 0x6603, 1, &[]), "other than AES"),
    ] {
        let mixed = archive([other.clone(), password.clone()].concat());
        assert_eq!(run("securezip", &mixed).unwrap(), expected);
        assert!(mixed.take_skipped()[0].contains(reason));
        assert!(matches!(
            probe("securezip", &archive(other)),
            Probe::Unsupported(text) if text == reason_of(reason)
        ));
    }
}

fn reason_of(part: &str) -> &'static str {
    if part.contains("certificate") {
        "SecureZIP entries that only a certificate opens"
    } else {
        "SecureZIP entries with a cipher other than AES"
    }
}

#[test]
fn a_long_securezip_name_is_cut_for_hashcat_only() {
    let name = "directory/".repeat(6) + "\u{e9}\u{e9}\u{e9}.txt";
    let artifact = archive(strong(&name, 0x6610, 1, &[]));
    let extractor = extract::by_slug("securezip").unwrap();
    let values = extract::run(extractor, &artifact).unwrap();
    assert!(values[0].modes().contains(&Mode::Hashcat(23003)));
    let hashcat = values[0].render(&RenderOptions::default()).unwrap();
    let shown = hashcat.rsplit('*').next().unwrap();
    assert!(shown.len() <= 64 && name.starts_with(shown), "{shown}");
    assert!(run("securezip", &artifact).unwrap()[0].ends_with(&name));
}

fn number(value: u64) -> Vec<u8> {
    match u8::try_from(value) {
        Ok(value) if value < 0x80 => vec![value],
        _ => [&[0xff], &value.to_le_bytes()[..]].concat(),
    }
}

const AES: &[u8] = &[0x24, 0x06, 0xf1, 0x07, 0x01, 1, 19];
const BCJ2: &[u8] = &[0x14, 0x03, 0x03, 0x01, 0x1b, 4, 1];

fn coder(id: &[u8], attributes: &[u8]) -> Vec<u8> {
    let kind = id.len() as u8 | if attributes.is_empty() { 0 } else { 0x20 };
    let mut data = [&[kind], id].concat();
    if !attributes.is_empty() {
        data.extend(number(attributes.len() as u64));
        data.extend(attributes);
    }
    data
}

/// One folder of files: its coders with their bindings, the sizes that its
/// coders put out, and the CRCs of its files.
struct Folder {
    coders: Vec<u8>,
    outputs: Vec<u64>,
    packed: Vec<u64>,
    files: Vec<u64>,
    checksums: Vec<Option<u32>>,
}

impl Folder {
    fn new(second: Option<Vec<u8>>, compressed: u64, files: &[u64]) -> Self {
        let total = files.iter().sum();
        let (coders, outputs) = match second {
            Some(second) => (
                [&[2], AES, &second, &[1, 0]].concat(),
                vec![compressed, total],
            ),
            None => ([&[1], AES].concat(), vec![total]),
        };
        Self {
            coders,
            outputs,
            packed: vec![compressed.next_multiple_of(16)],
            files: files.to_vec(),
            checksums: (1..).map(Some).take(files.len()).collect(),
        }
    }
}

fn checksums(list: &[Option<u32>]) -> Vec<u8> {
    let mut data = vec![0];
    for chunk in list.chunks(8) {
        data.push(chunk.iter().enumerate().fold(0, |bits, (index, crc)| {
            bits | u8::from(crc.is_some()) << (7 - index)
        }));
    }
    data.extend(list.iter().flatten().flat_map(|crc| crc.to_le_bytes()));
    data
}

fn sevenzip(folders: &[Folder]) -> Vec<u8> {
    let numbers = |values: Vec<u64>| values.into_iter().flat_map(number).collect::<Vec<_>>();
    let packed: Vec<u64> = folders
        .iter()
        .flat_map(|folder| folder.packed.clone())
        .collect();
    let mut header = vec![1, 4, 6, 0];
    header.extend(number(packed.len() as u64));
    header.push(9);
    header.extend(numbers(packed.clone()));
    header.extend([0, 7, 0x0b]);
    header.extend(number(folders.len() as u64));
    header.push(0);
    header.extend(folders.iter().flat_map(|folder| folder.coders.clone()));
    header.push(0x0c);
    header.extend(numbers(
        folders
            .iter()
            .flat_map(|folder| folder.outputs.clone())
            .collect(),
    ));
    header.extend([0, 8, 0x0d]);
    header.extend(numbers(
        folders
            .iter()
            .map(|folder| folder.files.len() as u64)
            .collect(),
    ));
    header.push(9);
    header.extend(numbers(
        folders
            .iter()
            .flat_map(|folder| folder.files[..folder.files.len() - 1].to_vec())
            .collect(),
    ));
    header.push(0x0a);
    let all: Vec<_> = folders
        .iter()
        .flat_map(|folder| folder.checksums.clone())
        .collect();
    header.extend(checksums(&all));
    header.extend([0, 0, 0]);

    let mut start = Vec::new();
    start.extend(packed.iter().sum::<u64>().to_le_bytes());
    start.extend((header.len() as u64).to_le_bytes());
    start.extend(crc32(&header).to_le_bytes());
    let mut data = b"7z\xbc\xaf\x27\x1c\0\x04".to_vec();
    data.extend(crc32(&start).to_le_bytes());
    data.extend(start);
    let content = packed.iter().sum::<u64>();
    data.extend((0..content).map(|index| index as u8));
    data.extend(header);
    data
}

fn folder_line(folder: Folder) -> Result<String, String> {
    let artifact = Artifact::from_bytes("archive.7z", sevenzip(&[folder]));
    run("sevenzip", &artifact)
        .map(|lines| lines[0].clone())
        .map_err(|error| error.to_string())
}

const LZMA2: &[u8] = &[0x21];
const DEFLATE: &[u8] = &[4, 1, 8];
const PPMD: &[u8] = &[3, 4, 1];

#[test]
fn a_folder_of_several_files_is_checked_by_its_first() {
    // Fields: data type, ..., CRC, data length, unpacked size.
    let fields = |line: &str| -> Vec<String> { line.split('$').map(str::to_owned).collect() };
    let stored = fields(&folder_line(Folder::new(None, 148, &[48, 100])).unwrap());
    assert_eq!(
        [&stored[2], &stored[8], &stored[9], &stored[10]],
        ["0", "1", "48", "48"]
    );

    // John reads zeros behind the file, so the padding serves better here.
    let padded = fields(&folder_line(Folder::new(None, 150, &[50, 100])).unwrap());
    assert_eq!([&padded[2], &padded[9], &padded[10]], ["128", "16", "6"]);

    let deflate = coder(DEFLATE, &[]);
    let line = folder_line(Folder::new(Some(deflate.clone()), 100, &[48, 100])).unwrap();
    assert_eq!(fields(&line)[2], "128");
    let line = folder_line(Folder::new(Some(deflate), 100, &[148])).unwrap();
    assert_eq!(fields(&line)[2], "7");
    let line = folder_line(Folder::new(Some(coder(LZMA2, &[24])), 100, &[48, 100])).unwrap();
    assert_eq!(fields(&line)[2], "2");
}

#[test]
fn coders_the_tools_cannot_undo_leave_the_padding() {
    let ppmd = coder(PPMD, &[6, 0, 0, 0, 1]);
    let line = folder_line(Folder::new(Some(ppmd.clone()), 100, &[148])).unwrap();
    assert!(line.starts_with("$7z$128$"), "{line}");
    let unpadded = Folder::new(Some(ppmd), 110, &[148]);
    let artifact = Artifact::from_bytes("archive.7z", sevenzip(&[unpadded]));
    let error = run("sevenzip", &artifact).unwrap_err().to_string();
    assert!(error.contains("no padding"), "{error}");
    assert!(matches!(
        probe("sevenzip", &artifact),
        Probe::Unsupported(reason) if reason.contains("no padding")
    ));

    // BCJ2 joins four streams, each of which AES encrypts: coders 0 to 3 read
    // the packed ones, and coder 4 reads their output.
    let coders = [
        &[5],
        AES,
        AES,
        AES,
        AES,
        BCJ2,
        &[4, 0, 5, 1, 6, 2, 7, 3],
        &[0, 1, 2, 3],
    ]
    .concat();
    let folder = Folder {
        coders,
        outputs: vec![64, 48, 100, 5, 200],
        packed: vec![64, 48, 112, 16],
        files: vec![200],
        checksums: vec![Some(1)],
    };
    // The third stream is the first with enough padding.
    let line = folder_line(folder).unwrap();
    let block: Vec<u8> = (64 + 48 + 96..64 + 48 + 112)
        .map(|index| index as u8)
        .collect();
    assert!(line.starts_with("$7z$128$"), "{line}");
    assert!(
        line.ends_with(&format!("$16$4${}", hex::encode(block))),
        "{line}"
    );
}

#[test]
fn zstandard_is_offered_to_hashcat() {
    let zstandard = coder(&[4, 0xf7, 0x11, 1], &[1, 5, 1, 0, 0]);
    let data = sevenzip(&[Folder::new(Some(zstandard), 100, &[148])]);
    let artifact = Artifact::from_bytes("archive.7z", data);
    let values = extract::run(extract::by_slug("sevenzip").unwrap(), &artifact).unwrap();
    assert_eq!(values[0].modes(), [Mode::Hashcat(11600)]);
}

#[test]
fn a_file_without_a_checksum_does_not_shift_the_others() {
    let lzma2 = || Some(coder(LZMA2, &[24]));
    let mut first = Folder::new(lzma2(), 100, &[48, 50, 50]);
    first.checksums = vec![Some(11), None, Some(13)];
    let mut second = Folder::new(lzma2(), 100, &[148]);
    second.checksums = vec![Some(21)];
    let artifact = Artifact::from_bytes("archive.7z", sevenzip(&[first, second]));
    let lines = run("sevenzip", &artifact).unwrap();
    let crc = |line: &str| line.split('$').nth(8).unwrap().to_owned();
    assert_eq!([crc(&lines[0]), crc(&lines[1])], ["11", "21"]);

    let mut unnamed = Folder::new(lzma2(), 100, &[48, 100]);
    unnamed.checksums = vec![None, Some(2)];
    assert!(folder_line(unnamed).unwrap().starts_with("$7z$128$"));
}

#[test]
fn a_solid_archive_is_cut_to_what_its_first_file_needs() {
    let total = 9 << 20;
    let folder = Folder::new(Some(coder(LZMA2, &[24])), total, &[51, total]);
    let artifact = Artifact::from_bytes("solid.7z", sevenzip(&[folder]));
    let values = extract::run(extract::by_slug("sevenzip").unwrap(), &artifact).unwrap();
    assert!(values[0].modes().contains(&Mode::Hashcat(11600)));
    let line = values[0].render(&RenderOptions::default()).unwrap();
    // 7z2john.pl: 32.5 + 51 * 1.05, rounded up to a block.
    assert!(line.contains("$96$96$"), "{line}");
    assert!(line.ends_with("$51$18"), "{line}");
}

#[test]
fn damaged_sevenzip_headers_do_not_panic() {
    let mut folder = Folder::new(None, 148, &[48, 100, 1]);
    folder.files = vec![u64::MAX, u64::MAX, 1];
    assert!(folder_line(folder).is_err());
}
