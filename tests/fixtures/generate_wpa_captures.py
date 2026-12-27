#!/usr/bin/env python3
"""Build IEEE 802.11 captures for the WPA extractors.

Every handshake authenticates with PASSWORD below, following IEEE 802.11i
(PBKDF2-HMAC-SHA1 with 4096 iterations, PRF-384 or PRF-512, and an HMAC over
the EAPOL frame with its MIC zeroed), so the extracted hashes are real ones a
cracker can be pointed at by hand:

- a WPA2 handshake (key version 2, HMAC-SHA1), as pcap and pcapng, whose
  message 4 has no station nonce, as many clients send it,
- a second network with a WPA handshake (key version 1, HMAC-MD5) after an
  unanswered message 1 with the same replay counter and another nonce,
- a PMKID in the key data of message 1, behind a radiotap header.

Uses the standard library only. Run from anywhere; the captures are written
next to their manifests.
"""

import hashlib
import hmac
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "artifacts"
PASSWORD = b"omniex-wpa"

IEEE802_11 = 105
RADIOTAP = 127

ACK, MIC, INSTALL, SECURE, PAIRWISE = 0x0080, 0x0100, 0x0040, 0x0200, 0x0008
RSN_IE = bytes.fromhex("30140100000fac040100000fac040100000fac020000")
WPA_IE = bytes.fromhex("dd160050f20101000050f20201000050f20201000050f202")


class Network:
    def __init__(self, essid, access_point, station, version):
        self.essid = essid
        self.access_point = bytes.fromhex(access_point)
        self.station = bytes.fromhex(station)
        self.version = version
        self.pmk = hashlib.pbkdf2_hmac("sha1", PASSWORD, essid, 4096, 32)

    def nonce(self, label):
        return hashlib.sha256(self.essid + label).digest()

    def beacon(self):
        header = b"\x80\x00\x00\x00" + b"\xff" * 6 + self.access_point * 2 + b"\x00\x00"
        fixed = bytes(8) + struct.pack("<HH", 100, 0x0431)
        rates = bytes([1, 4, 0x82, 0x84, 0x8B, 0x96])
        return header + fixed + bytes([0, len(self.essid)]) + self.essid + rates

    def kck(self, access_point_nonce, station_nonce):
        data = b"".join(
            sorted([self.access_point, self.station])
            + sorted([access_point_nonce, station_nonce])
        )
        text = b"Pairwise key expansion\x00" + data + b"\x00"
        return hmac.new(self.pmk, text, hashlib.sha1).digest()[:16]

    def pmkid(self):
        text = b"PMK Name" + self.access_point + self.station
        return hmac.new(self.pmk, text, hashlib.sha1).digest()[:16]

    def key(self, flags, replay, nonce, key_data=b"", kck=None):
        """One EAPOL-Key message in a data frame."""
        body = (
            struct.pack("!BHHQ", 2, flags | PAIRWISE | self.version, 16, replay)
            + nonce
            + bytes(16 + 8 + 8)
        )
        eapol = struct.pack("!BBH", 2, 3, len(body) + 18 + len(key_data)) + body
        tail = struct.pack("!H", len(key_data)) + key_data
        mic = bytes(16)
        if kck:
            digest = {1: hashlib.md5, 2: hashlib.sha1}[self.version]
            mic = hmac.new(kck, eapol + mic + tail, digest).digest()[:16]
        if flags & ACK:
            header = b"\x08\x02\x00\x00" + self.station + self.access_point * 2
        else:
            header = b"\x08\x01\x00\x00" + self.access_point + self.station + self.access_point
        llc = bytes.fromhex("aaaa03000000888e")
        return header + b"\x00\x00" + llc + eapol + mic + tail

    def handshake(self, replay=1):
        access_point, station = self.nonce(b"ap"), self.nonce(b"station")
        kck = self.kck(access_point, station)
        element = RSN_IE if self.version == 2 else WPA_IE
        return [
            self.key(ACK, replay, access_point),
            self.key(MIC, replay, station, element, kck),
            self.key(ACK | MIC | INSTALL | SECURE, replay + 1, access_point, element, kck),
            self.key(MIC | SECURE, replay + 1, bytes(32), kck=kck),
        ]


def pcap(link_type, frames):
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type)
    for index, frame in enumerate(frames):
        data += struct.pack("<IIII", index, 0, len(frame), len(frame)) + frame
    return data


def pcapng(link_type, frames):
    def block(kind, body):
        body += bytes(-len(body) % 4)
        size = struct.pack("<I", len(body) + 12)
        return struct.pack("<I", kind) + size + body + size

    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += block(1, struct.pack("<HHI", link_type, 0, 65535))
    for index, frame in enumerate(frames):
        data += block(6, struct.pack("<IIIII", 0, 0, index, len(frame), len(frame)) + frame)
    return data


def main():
    first = Network(b"test-essid", "001122334455", "66778899aabb", 2)
    second = Network(b"second-net", "aabbccddeeff", "112233445566", 1)

    single = [first.beacon(), *first.handshake()]
    directory = ROOT / "wpa-pmkid"
    (directory / "eapol.pcap").write_bytes(pcap(IEEE802_11, single))
    (directory / "eapol.pcapng").write_bytes(pcapng(IEEE802_11, single))
    multi = [
        first.beacon(),
        second.beacon(),
        *first.handshake(),
        second.key(ACK, 1, second.nonce(b"unanswered")),
        *second.handshake(),
    ]
    (directory / "multi.pcap").write_bytes(pcap(IEEE802_11, multi))

    key_data = bytes.fromhex("dd14000fac04") + first.pmkid()
    radiotap = bytes.fromhex("0000080000000000")
    frames = [first.beacon(), first.key(ACK, 1, first.nonce(b"ap"), key_data)]
    capture = pcap(RADIOTAP, [radiotap + frame for frame in frames])
    for slug in ("wpa-pmkid", "wpa-pmkid-legacy"):
        (ROOT / slug / "pmkid.pcap").write_bytes(capture)


if __name__ == "__main__":
    main()
