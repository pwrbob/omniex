//! WPA handshakes and PMKIDs whose capture tells more than the plain fixtures:
//! key management, network names, times, versions and frame types.

use omniex::RenderOptions;
use omniex::extract::{self, Artifact, ExtractError, Selection};

const AP: [u8; 6] = [2, 0, 0, 0, 0, 1];
const STATION: [u8; 6] = [2, 0, 0, 0, 0, 2];
const SECOND: u32 = 1;
const PMKID: [u8; 16] = [0x6d; 16];

const PSK: u8 = 2;
const ENTERPRISE: u8 = 1;
const FAST_TRANSITION: u8 = 4;
const PSK_SHA256: u8 = 6;

fn capture(link_type: u32, frames: &[(u32, Vec<u8>)]) -> Artifact {
    let mut data = 0xa1b2_c3d4_u32.to_le_bytes().to_vec();
    data.extend([2, 0, 4, 0]);
    data.extend([0; 8]);
    data.extend(262_144_u32.to_le_bytes());
    data.extend(link_type.to_le_bytes());
    for (time, frame) in frames {
        let length = u32::try_from(frame.len()).unwrap().to_le_bytes();
        data.extend(time.to_le_bytes());
        data.extend([0; 4]);
        data.extend(length);
        data.extend(length);
        data.extend(frame);
    }
    Artifact::from_bytes("wireless.pcap", data)
}

fn run(slug: &str, artifact: &Artifact) -> Result<Vec<String>, ExtractError> {
    extract::run(extract::by_slug(slug).unwrap(), artifact).map(|values| {
        values
            .iter()
            .map(|value| value.render(&RenderOptions::default()).unwrap())
            .collect()
    })
}

fn lines(frames: &[(u32, Vec<u8>)]) -> Vec<String> {
    run("wpa-pmkid", &capture(105, frames)).unwrap()
}

fn error(frames: &[(u32, Vec<u8>)]) -> String {
    run("wpa-pmkid", &capture(105, frames))
        .unwrap_err()
        .to_string()
}

fn element(id: u8, value: &[u8]) -> Vec<u8> {
    [&[id, u8::try_from(value.len()).unwrap()], value].concat()
}

/// An RSN element (IEEE 802.11, section 9.4.2.24) with one key management.
fn rsn(key_management: u8, pmkids: &[[u8; 16]]) -> Vec<u8> {
    let mut value = vec![1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0];
    value.extend([0, 0x0f, 0xac, key_management, 0, 0]);
    value.extend(u16::try_from(pmkids.len()).unwrap().to_le_bytes());
    value.extend(pmkids.concat());
    element(48, &value)
}

fn management(subtype: u8, from: [u8; 6], to: [u8; 6], fixed: usize, body: &[u8]) -> Vec<u8> {
    let bssid = if from == AP { from } else { to };
    [
        &[subtype << 4, 0, 0, 0][..],
        &to,
        &from,
        &bssid,
        &[0, 0],
        &vec![0; fixed],
        body,
    ]
    .concat()
}

fn beacon(name: &str) -> Vec<u8> {
    management(8, AP, [0xff; 6], 12, &element(0, name.as_bytes()))
}

fn probe_response(name: &str) -> Vec<u8> {
    management(5, AP, STATION, 12, &element(0, name.as_bytes()))
}

fn association(subtype: u8, name: &str, rsn: &[u8]) -> Vec<u8> {
    let fixed = if subtype == 2 { 10 } else { 4 };
    let body = [element(0, name.as_bytes()), rsn.to_vec()].concat();
    management(subtype, STATION, AP, fixed, &body)
}

/// An EAPOL-Key frame (section 12.7.2) of one of the first two messages.
fn eapol(message: u8, version: u8, counter: u8, key_data: &[u8]) -> Vec<u8> {
    let information: u16 = if message == 1 { 0x0088 } else { 0x0108 } | u16::from(version);
    let mut body = vec![2];
    body.extend(information.to_be_bytes());
    body.extend([0, 16, 0, 0, 0, 0, 0, 0, 0, counter]);
    body.extend([message; 32]);
    body.extend([0; 32]);
    body.extend(if message == 1 { [0; 16] } else { [0x3c; 16] });
    body.extend(u16::try_from(key_data.len()).unwrap().to_be_bytes());
    body.extend(key_data);
    let mut frame = vec![2, 3];
    frame.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
    frame.extend(body);
    frame
}

const FROM_AP: u8 = 2;
const TO_AP: u8 = 1;

fn data(flags: u8, eapol: &[u8]) -> Vec<u8> {
    let (first, second) = match (flags, eapol[6] & 0x80 != 0) {
        (FROM_AP, _) | (3, true) => (STATION, AP),
        _ => (AP, STATION),
    };
    let fourth: &[u8] = if flags == 3 { &second } else { &[] };
    let llc = [0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e];
    [
        &[8, flags, 0, 0][..],
        &first,
        &second,
        &first,
        &[0, 0],
        fourth,
        &llc,
        eapol,
    ]
    .concat()
}

fn pmkid_data(pmkid: [u8; 16]) -> Vec<u8> {
    element(0xdd, &[&[0, 0x0f, 0xac, 4], &pmkid[..]].concat())
}

fn handshake(time: u32, key_management: u8, version: u8) -> Vec<(u32, Vec<u8>)> {
    let first = data(FROM_AP, &eapol(1, version, 1, &[]));
    let second = data(TO_AP, &eapol(2, version, 1, &rsn(key_management, &[])));
    vec![(time, first), (time, second)]
}

fn named(name: &str) -> String {
    format!("*{}*", hex::encode(name))
}

#[test]
fn the_name_comes_from_the_network_in_use() {
    let after = [
        vec![(0, beacon("home"))],
        handshake(1, PSK, 2),
        vec![(2, probe_response("other"))],
    ];
    let probed_before = [
        vec![(0, beacon("home")), (0, probe_response("other"))],
        handshake(1, PSK, 2),
    ];
    let renamed = [
        vec![(0, beacon("old")), (1, beacon("home"))],
        handshake(1, PSK, 2),
        vec![(2, beacon("new"))],
    ];
    // A reassociation request has six bytes more before its elements.
    let roamed = [
        vec![
            (0, beacon("other")),
            (0, association(2, "home", &rsn(PSK, &[]))),
        ],
        handshake(1, PSK, 2),
    ];
    let later = [handshake(1, PSK, 2), vec![(2, beacon("home"))]];
    for (label, frames) in [
        ("probe response after", after.concat()),
        ("probe response before", probed_before.concat()),
        ("renamed", renamed.concat()),
        ("reassociation", roamed.concat()),
        ("beacon after", later.concat()),
    ] {
        let lines = lines(&frames);
        assert_eq!(lines.len(), 1, "{label}");
        assert!(lines[0].contains(&named("home")), "{label}: {}", lines[0]);
    }
}

#[test]
fn handshakes_without_a_name_are_reported() {
    assert!(error(&handshake(1, PSK, 2)).contains("whose name is not in the capture"));
}

#[test]
fn messages_of_different_logins_are_not_paired() {
    let mut frames = vec![(0, beacon("home"))];
    frames.extend(handshake(10, PSK, 2));
    frames[2].0 = 3600 * SECOND;
    assert!(error(&frames).contains("no WPA handshake"));
    // Nor are those on both sides of an association.
    frames[2].0 = 11;
    assert_eq!(lines(&frames).len(), 1);
    frames.insert(2, (10, association(0, "home", &rsn(PSK, &[]))));
    assert!(error(&frames).contains("no WPA handshake"));
}

#[test]
fn key_management_decides_the_kind_of_line() {
    let with = |key_management, version| {
        [
            vec![(0, beacon("home"))],
            handshake(1, key_management, version),
        ]
        .concat()
    };
    assert!(lines(&with(PSK, 2))[0].starts_with("WPA*02*"));
    assert!(lines(&with(PSK_SHA256, 3))[0].starts_with("WPA*02*"));
    assert!(error(&with(ENTERPRISE, 2)).contains("no passphrase"));
    assert!(error(&with(FAST_TRANSITION, 3)).contains("key holders are missing"));
    assert!(error(&with(8, 0)).contains("WPA3"));

    // 802.11r: mobility domain, then an element whose subelements 3 and 1
    // name the key holders.
    let transition = [vec![0; 82], element(1, &[0xc1; 6]), element(3, b"holder")].concat();
    let settings = [
        rsn(FAST_TRANSITION, &[PMKID]),
        element(54, &[0xa1, 0xb2, 1]),
        element(55, &transition),
    ]
    .concat();
    let mut frames = with(FAST_TRANSITION, 3);
    frames[2].1 = data(TO_AP, &eapol(2, 3, 1, &settings));
    let lines = lines(&frames);
    assert!(lines[0].starts_with("WPA*04*"), "{}", lines[0]);
    let holders = format!("*00*a1b2*{}*{}", hex::encode("holder"), "c1".repeat(6));
    assert!(lines[0].ends_with(&holders), "{}", lines[0]);
}

#[test]
fn pmkids_are_written_for_the_tools_that_can_test_them() {
    let first = |version, pmkid| {
        let message = eapol(1, version, 1, &pmkid_data(pmkid));
        vec![(0, beacon("home")), (0, data(FROM_AP, &message))]
    };
    let expected = |end: &str| {
        format!(
            "WPA*01*{}*020000000001*020000000002{}**{end}",
            "6d".repeat(16),
            named("home")
        )
    };
    assert_eq!(lines(&first(2, PMKID)), [expected("")]);
    assert_eq!(lines(&first(3, PMKID)), [expected("03")]);
    assert!(run("wpa-pmkid", &capture(105, &first(0, PMKID))).is_err());
    assert!(run("wpa-pmkid", &capture(105, &first(2, [0; 16]))).is_err());

    // The station's request can list one too.
    let requested =
        |key_management| vec![(0, association(0, "home", &rsn(key_management, &[PMKID])))];
    assert_eq!(lines(&requested(PSK)), [expected("")]);
    assert_eq!(lines(&requested(PSK_SHA256)), [expected("03")]);
    assert!(error(&requested(ENTERPRISE)).contains("no passphrase"));

    // The older line has no flag for HMAC-SHA256, and does not compete.
    let artifact = capture(105, &first(2, PMKID));
    assert_eq!(run("wpa-pmkid-legacy", &artifact).unwrap().len(), 1);
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &artifact),
        Selection::Unique(extractor) if extractor.slug() == "wpa-pmkid"
    ));
    assert!(run("wpa-pmkid-legacy", &capture(105, &first(3, PMKID))).is_err());
}

#[test]
fn every_802_1x_version_and_direction_is_read() {
    let mut newer = eapol(1, 2, 1, &[]);
    newer[0] = 3;
    let mut second = eapol(2, 2, 1, &rsn(PSK, &[]));
    second[0] = 3;
    for (label, first_flags, second_flags) in [("version 3", FROM_AP, TO_AP), ("bridges", 3, 3)] {
        let frames = [
            (0, beacon("home")),
            (1, data(first_flags, &newer)),
            (1, data(second_flags, &second)),
        ];
        let lines = lines(&frames);
        assert_eq!(lines.len(), 1, "{label}");
        assert!(lines[0].contains("*020000000001*020000000002*"), "{label}");
    }
}

#[test]
fn headers_of_monitor_mode_captures_are_stripped() {
    let frames = [vec![(0, beacon("home"))], handshake(1, PSK, 2)].concat();
    let expected = lines(&frames);
    let tzsp_over_udp = |frame: &[u8]| {
        let tzsp = [&[1, 0, 0, 18, 1], frame].concat();
        let udp_length = u16::try_from(tzsp.len() + 8).unwrap();
        let mut packet = vec![2; 12];
        packet.extend([8, 0, 0x45, 0]);
        packet.extend((udp_length + 20).to_be_bytes());
        packet.extend([0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        packet.extend([0x90, 0x90, 0x90, 0x90]);
        packet.extend(udp_length.to_be_bytes());
        packet.extend([0, 0]);
        packet.extend(tzsp);
        packet
    };
    let avs = |frame: &[u8]| {
        let mut header = vec![0; 64];
        header[..8].copy_from_slice(&[0x80, 0x21, 0x10, 1, 0, 0, 0, 64]);
        [&header, frame].concat()
    };
    type Wrap<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;
    let wraps: [(&str, u32, Wrap<'_>); 6] = [
        ("radiotap", 127, &|frame| {
            [&[0, 0, 8, 0, 0, 0, 0, 0], frame].concat()
        }),
        ("PPI", 192, &|frame| {
            [&[0, 0, 8, 0, 105, 0, 0, 0], frame].concat()
        }),
        ("Prism", 119, &|frame| [&[0; 144], frame].concat()),
        ("AVS as Prism", 119, &avs),
        ("AVS", 163, &avs),
        ("TZSP over UDP", 1, &tzsp_over_udp),
    ];
    for (label, link_type, wrap) in wraps {
        let wrapped: Vec<_> = frames
            .iter()
            .map(|(time, frame)| (*time, wrap(frame)))
            .collect();
        let found = run("wpa-pmkid", &capture(link_type, &wrapped));
        assert_eq!(found, Ok(expected.clone()), "{label}");
    }
}
