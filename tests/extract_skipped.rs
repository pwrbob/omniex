//! Records an extractor recognizes but no tool reads: they are reported, and
//! do not hide the records next to them.

use std::io;
use std::process::Command;

use base64::Engine;
use omniex::extract::{self, Artifact, ExtractError, ReadAt};
use omniex::{RenderOptions, Tool};

const TCP: u8 = 6;
const UDP: u8 = 17;
const EIGRP: u8 = 88;
const OSPF: u8 = 89;

fn ip(protocol: u8, source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(20 + payload.len()).unwrap().to_be_bytes();
    let mut packet = vec![
        0x45, 0, length[0], length[1], 0, 0, 0, 0, 64, protocol, 0, 0,
    ];
    packet.extend(source);
    packet.extend(destination);
    packet.extend(payload);
    packet
}

fn pcap(packets: &[Vec<u8>]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(0xa1b2_c3d4_u32.to_le_bytes());
    data.extend([2, 0, 4, 0]);
    data.extend([0; 8]);
    data.extend(65_535_u32.to_le_bytes());
    data.extend(1_u32.to_le_bytes());
    for packet in packets {
        let mut frame = vec![2; 12];
        frame.extend([0x08, 0x00]);
        frame.extend(packet);
        let length = u32::try_from(frame.len()).unwrap().to_le_bytes();
        data.extend([0; 8]);
        data.extend(length);
        data.extend(length);
        data.extend(frame);
    }
    data
}

fn send(protocol: u8, payload: &[u8]) -> Vec<u8> {
    ip(protocol, [10, 0, 0, 1], [10, 0, 0, 2], payload)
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

fn unsupported(slug: &str, artifact: &Artifact) -> String {
    match run(slug, artifact) {
        Err(ExtractError::Unsupported(reason)) => reason,
        other => panic!("`{slug}` must be unsupported, got {other:?}"),
    }
}

fn eigrp(length: usize) -> Vec<u8> {
    let mut data = vec![0x11; length];
    data[..2].copy_from_slice(&[2, 1]);
    data[4..8].fill(0);
    data[20..22].copy_from_slice(&[0, 2]);
    data[24..28].copy_from_slice(&[0, 3, 0, 32]);
    data[44..76].fill(0xab);
    send(EIGRP, &data)
}

fn ospf(length: usize) -> Vec<u8> {
    let mut data = vec![0x22; length + 16];
    data[0] = 2;
    data[2..4].copy_from_slice(&u16::try_from(length).unwrap().to_be_bytes());
    data[14..16].copy_from_slice(&[0, 2]);
    data[19] = 16;
    send(OSPF, &data)
}

fn tcp(source: [u8; 4], destination: [u8; 4], options: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut data = vec![0; 20];
    data[..4].copy_from_slice(&[0x05, 0xf1, 0x05, 0xf1]);
    data[12] = u8::try_from((20 + options.len()) / 4).unwrap() << 4;
    data.extend(options);
    data.extend(payload);
    ip(TCP, source, destination, &data)
}

fn tcp_md5(payload: usize) -> Vec<u8> {
    let mut options = vec![19, 18];
    options.extend([0xcd; 16]);
    options.extend([1, 1]);
    tcp([10, 0, 0, 1], [10, 0, 0, 2], &options, &vec![3; payload])
}

fn hsrp(groups: usize) -> Vec<u8> {
    let mut data = Vec::new();
    for _ in 0..groups {
        data.extend([1, 40]);
        data.extend([4; 40]);
    }
    data.extend([4, 28]);
    data.extend([5; 28]);
    udp(1985, &data)
}

fn udp(port: u16, payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(port.to_be_bytes());
    data.extend(port.to_be_bytes());
    data.extend(u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    data.extend([0, 0]);
    data.extend(payload);
    send(UDP, &data)
}

#[test]
fn oversized_packets_are_reported_and_do_not_hide_others() {
    for (slug, short, long, limit) in [
        ("eigrp", eigrp(100), eigrp(1400), "1024 bytes"),
        ("ospf-md5", ospf(64), ospf(1600), "1500 bytes"),
        ("tcp-md5", tcp_md5(20), tcp_md5(1600), "1500 bytes"),
        ("hsrp", hsrp(1), hsrp(60), "2048 bytes"),
    ] {
        let mixed = Artifact::from_bytes("mixed", pcap(&[long.clone(), short]));
        assert_eq!(run(slug, &mixed).unwrap().len(), 1, "{slug}");
        let skipped = mixed.take_skipped();
        assert_eq!(skipped.len(), 1, "{slug}: {skipped:?}");
        assert!(skipped[0].contains(limit), "{slug}: {skipped:?}");
        assert!(mixed.take_skipped().is_empty(), "{slug}");

        let only = Artifact::from_bytes("long", pcap(&[long]));
        let reason = unsupported(slug, &only);
        assert!(reason.contains(limit), "{slug}: {reason}");
    }
}

fn sip(nonce: usize) -> Vec<u8> {
    let request = format!(
        "REGISTER sip:example.org SIP/2.0\r\n\
         Authorization: Digest username=\"user\", realm=\"realm\", nonce=\"{}\", \
         uri=\"sip:example.org\", response=\"{}\", algorithm=MD5\r\n\
         Content-Length: 0\r\n\r\n",
        "n".repeat(nonce),
        "0a".repeat(16)
    );
    udp(5060, request.as_bytes())
}

#[test]
fn hashes_no_tool_loads_are_reported_and_do_not_hide_others() {
    let mixed = Artifact::from_bytes("mixed", pcap(&[sip(990), sip(16)]));
    assert_eq!(run("sip-digest", &mixed).unwrap().len(), 1);
    assert_eq!(
        mixed.take_skipped(),
        ["1 hashes outside the limits of hashcat and John"]
    );
    let only = Artifact::from_bytes("long", pcap(&[sip(990)]));
    assert!(unsupported("sip-digest", &only).contains("outside the limits"));
}

fn tns(fields: &[(&str, usize)]) -> Vec<u8> {
    let mut data = vec![0, 0, 0, 0, 6, 0, 0, 0];
    for (name, bytes) in fields {
        data.extend(name.as_bytes());
        data.push(0);
        data.extend("AB".repeat(*bytes).as_bytes());
        data.push(0);
    }
    let length = u16::try_from(data.len()).unwrap().to_be_bytes();
    data[..2].copy_from_slice(&length);
    data
}

fn login(client: u8, server_key: usize, password: usize) -> [Vec<u8>; 2] {
    let (client, server) = ([10, 0, 0, client], [10, 0, 0, 200]);
    let challenge = tns(&[("AUTH_SESSKEY", server_key), ("AUTH_VFR_DATA", 10)]);
    let answer = tns(&[("AUTH_SESSKEY", 48), ("AUTH_PASSWORD", password)]);
    [
        tcp(server, client, &[], &challenge),
        tcp(client, server, &[], &answer),
    ]
}

#[test]
fn o5logon_keeps_the_servers_part_of_an_answer_john_cannot_read() {
    let server = format!("$o5logon${}*{}", "AB".repeat(48), "AB".repeat(10));
    let client = |password: usize| format!("*{}*{}", "AB".repeat(password), "AB".repeat(48));

    let capture = Artifact::from_bytes("short", pcap(&login(1, 48, 32)));
    assert_eq!(
        run("o5logon", &capture).unwrap(),
        [format!("{server}{}", client(32))]
    );
    assert!(capture.take_skipped().is_empty());

    let capture = Artifact::from_bytes("long", pcap(&login(1, 48, 64)));
    assert_eq!(run("o5logon", &capture).unwrap(), [server]);
    assert!(capture.take_skipped()[0].contains("the client's answer of 1 logins"));

    let mixed = [login(1, 32, 32), login(2, 48, 32)].concat();
    let capture = Artifact::from_bytes("mixed", pcap(&mixed));
    assert_eq!(run("o5logon", &capture).unwrap().len(), 1);
    assert!(capture.take_skipped()[0].contains("1 logins with a verifier"));

    let capture = Artifact::from_bytes("other", pcap(&login(1, 32, 32)));
    assert!(unsupported("o5logon", &capture).contains("verifier"));
}

#[test]
fn pem_keys_the_tools_cannot_read_do_not_hide_others() {
    let fixture = |name: &str| {
        let path = format!(
            "{}/tests/fixtures/artifacts/pem-private-key/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read_to_string(path).unwrap()
    };
    let supported = fixture("key-sha256.pem");
    let base64 = base64::engine::general_purpose::STANDARD;
    let body: String = supported
        .lines()
        .filter(|line| !line.starts_with('-'))
        .collect();
    let mut der = base64.decode(body).unwrap();
    let sha256 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
    let prf = der
        .windows(sha256.len())
        .position(|window| window == sha256)
        .unwrap();
    der[prf + sha256.len() - 1] = 0x0b;
    let sha512 = format!(
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}\n-----END ENCRYPTED PRIVATE KEY-----\n",
        base64.encode(der)
    );

    for text in [
        format!("{sha512}{supported}"),
        format!("{supported}{sha512}"),
    ] {
        let artifact = Artifact::from_bytes("keys.pem", text.into_bytes());
        let extractor = extract::by_slug("pem-private-key").unwrap();
        assert!(matches!(extractor.probe(&artifact), extract::Probe::Yes(_)));
        let values = extract::run(extractor, &artifact).unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(
            values[0].render(&RenderOptions::default()).unwrap(),
            fixture("key-sha256.hash").trim_end()
        );
        assert!(artifact.take_skipped()[0].contains("HMAC-SHA256"));
    }

    let only = Artifact::from_bytes("key.pem", sha512.into_bytes());
    assert!(unsupported("pem-private-key", &only).contains("HMAC-SHA256"));
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 * (crc & 1))
        })
    })
}

/// A 7-Zip archive whose packed stream reads as zeros, without storing it.
struct SparseArchive {
    start: Vec<u8>,
    packed: u64,
    header: Vec<u8>,
}

impl SparseArchive {
    fn new(packed: u64, unpacked: u64) -> Self {
        let number = |value: u64| {
            let mut out = vec![0xff];
            out.extend(value.to_le_bytes());
            out
        };
        let header = [
            vec![0x01, 0x04],
            vec![0x06, 0, 1, 0x09],
            number(packed),
            vec![0],
            vec![0x07, 0x0b, 1, 0, 1],
            vec![0x24, 0x06, 0xf1, 0x07, 0x01, 1, 19],
            vec![0x0c],
            number(unpacked),
            vec![0x0a, 1, 1, 2, 3, 4, 0],
            vec![0, 0],
        ]
        .concat();
        let mut start = vec![0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4, 0, 0, 0, 0];
        start.extend(packed.to_le_bytes());
        start.extend((header.len() as u64).to_le_bytes());
        start.extend([0; 4]);
        let checksum = crc32(&start[12..]).to_le_bytes();
        start[8..12].copy_from_slice(&checksum);
        Self {
            start,
            packed,
            header,
        }
    }
}

impl ReadAt for SparseArchive {
    fn len(&self) -> u64 {
        self.start.len() as u64 + self.packed + self.header.len() as u64
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let read = usize::try_from(self.len().saturating_sub(offset))
            .unwrap_or(usize::MAX)
            .min(out.len());
        let end = self.start.len() as u64 + self.packed;
        for (byte, position) in out[..read].iter_mut().zip(offset..) {
            *byte = match usize::try_from(position) {
                Ok(index) if index < self.start.len() => self.start[index],
                _ if position >= end => self.header[usize::try_from(position - end).unwrap()],
                _ => 0,
            };
        }
        Ok(read)
    }
}

#[test]
fn sevenzip_padding_of_folders_over_4_gib_is_exact() {
    let gib = 1 << 30;
    for (packed, padding, size) in [(gib, 8, 8), (5 * gib, 8, 8), (5 * gib, 4, 12)] {
        let source = SparseArchive::new(packed, packed - padding);
        let artifact = Artifact::new("large.7z", source);
        let lines = run("sevenzip", &artifact).unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("$7z$128$19$"), "{}", lines[0]);
        assert!(
            lines[0].ends_with(&format!("$16${size}${}", "00".repeat(16))),
            "{packed} bytes with {padding} of padding: {}",
            lines[0]
        );
    }

    let artifact = Artifact::new("large.7z", SparseArchive::new(5 * gib, 5 * gib));
    assert!(unsupported("sevenzip", &artifact).contains("too much data"));
}

#[test]
fn the_cli_warns_about_skipped_records() {
    let path = std::env::temp_dir().join(format!("omniex-skipped-{}.pcap", std::process::id()));
    std::fs::write(&path, pcap(&[eigrp(1400), eigrp(100)])).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_omniex"))
        .args(["extract", "--format", "hash"])
        .arg(&path)
        .output()
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap().lines().count(), 1);
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "omniex: warning: `eigrp` skipped 1 EIGRP packets longer than the 1024 bytes the tools read\n"
    );
}
