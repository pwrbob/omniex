#!/usr/bin/env python3
"""Build network captures for the protocol extractors.

Each capture authenticates with PASSWORD below, computed here from the
protocol's own definition rather than from omniex's code, so the extracted
hashes are real ones a cracker can be pointed at by hand:

- HSRPv1 and HSRPv2 MD5 authentication (keyed MD5: key, packet, key),
- EIGRP MD5, and HMAC-SHA-256 with TLVs after the authentication TLV,
- a TACACS+ authentication GETPASS reply with a server prompt (RFC 8907),
- SNMPv3 USM HMAC-MD5-96 and HMAC-SHA-96 with a 17-byte engine ID
  (RFC 3414),
- PPP CHAP over PPPoE (RFC 1994),
- NTLMSSP NetNTLMv1 with extended session security ([MS-NLMP] 3.3.1).

Requires scapy and pycryptodome (MD4 and DES). Run from anywhere; the captures are written next to their
manifests.
"""

import hashlib
import hmac
import struct
from pathlib import Path

from Crypto.Cipher import DES
from Crypto.Hash import MD4
from scapy.all import IP, TCP, UDP, Ether, PPPoE, PPP, Raw, wrpcap

ROOT = Path(__file__).resolve().parent / "artifacts"
PASSWORD = b"omniex-net"


def keyed_md5(key, data):
    """MD5 over the key as one padded block, the data, and the key again."""
    block = key + b"\x80" + bytes(55 - len(key)) + struct.pack("<Q", len(key) * 8)
    return hashlib.md5(block + data + key).digest()


def hsrp_v1():
    packet = struct.pack(
        "!BBBBBBBB8s4s", 0, 0, 16, 3, 10, 100, 7, 0, b"\0" * 8, bytes([10, 0, 7, 1])
    )
    auth = struct.pack("!BBBBH4sI", 4, 28, 1, 0, 0, bytes([10, 0, 7, 2]), 0)
    zeroed = packet + auth + bytes(16)
    digest = keyed_md5(PASSWORD, zeroed)
    payload = packet + auth + digest
    return (
        Ether(dst="01:00:5e:00:00:02")
        / IP(src="10.0.7.2", dst="224.0.0.2", ttl=1)
        / UDP(sport=1985, dport=1985)
        / Raw(payload)
    )


def hsrp_v2():
    group = struct.pack(
        "!BBBBBBH6sIII16s",
        1, 40, 2, 4, 6, 0, 7, b"\x00\x00\x0c\x9f\xf0\x07", 100, 3000, 10000,
        bytes([10, 0, 8, 1]) + bytes(12),
    )
    auth = struct.pack("!BBBBH4sI", 4, 28, 1, 0, 0, bytes([10, 0, 8, 2]), 0)
    zeroed = group + auth + bytes(16)
    digest = keyed_md5(PASSWORD, zeroed)
    return (
        Ether(dst="01:00:5e:00:00:66")
        / IP(src="10.0.8.2", dst="224.0.0.102", ttl=1)
        / UDP(sport=1985, dport=1985)
        / Raw(group + auth + digest)
    )


def vrrp():
    # Cisco's authentication type 254. John's first vrrp2john.py gives what the
    # digest covers: the header with a zero checksum, one address and the empty
    # authentication data. It says nothing of the four bytes after them.
    covered = struct.pack(
        "!BBBBBBH4s8s", 0x21, 9, 100, 1, 254, 1, 0, bytes([10, 0, 9, 1]), bytes(8)
    )
    digest = keyed_md5(PASSWORD, covered)
    packet = covered + bytes(4) + digest
    checksum = struct.pack("!H", internet_checksum(packet))
    packet = packet[:6] + checksum + packet[8:]
    return (
        Ether(dst="01:00:5e:00:00:12")
        / IP(src="10.0.9.2", dst="224.0.0.18", ttl=255, proto=112)
        / Raw(packet)
    )


def eigrp_header(checksum=0):
    return struct.pack("!BBHIIIHH", 2, 5, checksum, 0, 0, 0, 0, 100)


def internet_checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def eigrp(md5):
    # Which TLVs after the authentication TLV Cisco's MD5 digest covers is
    # not documented; John's pcap2john encodes what real captures show. The
    # MD5 packet therefore ends at the authentication TLV. HMAC-SHA-256
    # covers the whole packet, so that one carries parameter and software
    # version TLVs.
    trailing = b""
    if not md5:
        trailing = struct.pack("!HHBBBBBBH", 1, 12, 1, 0, 1, 0, 0, 0, 15)
        trailing += struct.pack("!HHBBBB", 4, 8, 15, 0, 2, 0)
    if md5:
        auth = struct.pack("!HHHHII8s", 2, 40, 2, 16, 1, 0, bytes(8))
        digest_len = 16
    else:
        auth = struct.pack("!HHHHII8s", 2, 56, 3, 32, 1, 0, bytes(8))
        digest_len = 32
    zeroed = eigrp_header() + auth + bytes(digest_len) + trailing
    source = "10.0.9.2"
    if md5:
        # The padded key stands in the digest field while hashing.
        key = PASSWORD + bytes(16 - len(PASSWORD))
        digest = hashlib.md5(eigrp_header() + auth + key + trailing).digest()
    else:
        key = b"\n" + PASSWORD + source.encode()
        digest = hmac.new(key, zeroed, hashlib.sha256).digest()
    body = auth + digest + trailing
    checksum = internet_checksum(eigrp_header() + body)
    return (
        Ether(dst="01:00:5e:00:00:0a")
        / IP(src=source, dst="224.0.0.10", proto=88, ttl=2)
        / Raw(eigrp_header(checksum) + body)
    )


def tacacs_reply():
    session = 0x1A2B3C4D
    version, sequence = 0xC0, 2
    prompt = b"Password: "
    body = struct.pack("!BBHH", 5, 1, len(prompt), 0) + prompt
    pad = b""
    previous = b""
    while len(pad) < len(body):
        previous = hashlib.md5(
            struct.pack("!I", session) + PASSWORD + bytes([version, sequence]) + previous
        ).digest()
        pad += previous
    encrypted = bytes(a ^ b for a, b in zip(body, pad))
    header = struct.pack("!BBBBII", version, 1, sequence, 0, session, len(body))
    return (
        Ether()
        / IP(src="10.0.10.1", dst="10.0.10.2")
        / TCP(sport=49, dport=40100, flags="PA", seq=1000, ack=2000)
        / Raw(header + encrypted)
    )


def ber(tag, value):
    if len(value) < 0x80:
        return bytes([tag, len(value)]) + value
    length = len(value).to_bytes(2, "big")
    return bytes([tag, 0x82]) + length + value


def ber_int(value):
    return ber(0x02, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big"))


def localized_key(digest, engine_id):
    repeated = (PASSWORD * (1048576 // len(PASSWORD) + 1))[:1048576]
    ku = hashlib.new(digest, repeated).digest()
    return hashlib.new(digest, ku + engine_id + ku).digest()


def snmpv3(digest, user):
    engine_id = bytes.fromhex("80001f8880e9c5c3a1b2c3d4e5f6071809")
    pdu = ber(0xA0, ber_int(4242) + ber_int(0) + ber_int(0) + ber(0x30, b""))
    scoped = ber(0x30, ber(0x04, engine_id) + ber(0x04, b"") + pdu)
    header = ber(0x30, ber_int(31337) + ber_int(65507) + ber(0x04, b"\x05") + ber_int(3))

    def message(auth):
        usm = ber(
            0x30,
            ber(0x04, engine_id)
            + ber_int(7)
            + ber_int(1234)
            + ber(0x04, user)
            + ber(0x04, auth)
            + ber(0x04, b""),
        )
        return ber(0x30, ber_int(3) + header + ber(0x04, usm) + scoped)

    key = localized_key(digest, engine_id)
    mac = hmac.new(key, message(bytes(12)), digest).digest()[:12]
    return (
        Ether()
        / IP(src="10.0.11.2", dst="10.0.11.1")
        / UDP(sport=40161, dport=161)
        / Raw(message(mac))
    )


def chap():
    identifier = 0x2A
    challenge = bytes(range(0x30, 0x40))
    response = hashlib.md5(bytes([identifier]) + PASSWORD + challenge).digest()
    name = b"omniex"
    challenge_packet = (
        struct.pack("!BBHB", 1, identifier, 5 + len(challenge) + 3, len(challenge))
        + challenge
        + b"nas"
    )
    response_packet = (
        struct.pack("!BBHB", 2, identifier, 5 + len(response) + len(name), len(response))
        + response
        + name
    )
    return [
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02", type=0x8864)
        / PPPoE(sessionid=0x11)
        / PPP(proto=0xC223)
        / Raw(challenge_packet),
        Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01", type=0x8864)
        / PPPoE(sessionid=0x11)
        / PPP(proto=0xC223)
        / Raw(response_packet),
    ]


def des_key(seven):
    """Spread 56 key bits over eight bytes, leaving the parity bits clear."""
    bits = int.from_bytes(seven, "big")
    return bytes(((bits >> (49 - 7 * i)) & 0x7F) << 1 for i in range(8))


def netntlmv1_ess(server_challenge, client_challenge):
    nt_hash = MD4.new(PASSWORD.decode().encode("utf-16le")).digest() + bytes(5)
    session = hashlib.md5(server_challenge + client_challenge).digest()[:8]
    return b"".join(
        DES.new(des_key(nt_hash[i : i + 7]), DES.MODE_ECB).encrypt(session)
        for i in (0, 7, 14)
    )


def ntlmssp_challenge(server_challenge):
    flags = 0x00080201
    return (
        b"NTLMSSP\0"
        + struct.pack("<IHHII", 2, 0, 0, 48, flags)
        + server_challenge
        + bytes(8)
        + struct.pack("<HHI", 0, 0, 48)
    )


def ntlmssp_authenticate(user, server_challenge, client_challenge):
    domain = "DOMAIN".encode("utf-16le")
    user = user.encode("utf-16le")
    lm = client_challenge + bytes(16)
    nt = netntlmv1_ess(server_challenge, client_challenge)
    offset = 64
    fields = []
    payload = b""
    for value in (lm, nt, domain, user, b"", b""):
        fields.append(struct.pack("<HHI", len(value), len(value), offset + len(payload)))
        payload += value
    lm_field, nt_field, domain_field, user_field, host_field, key_field = fields
    flags = 0x00080201
    return (
        b"NTLMSSP\0"
        + struct.pack("<I", 3)
        + lm_field
        + nt_field
        + domain_field
        + user_field
        + host_field
        + key_field
        + struct.pack("<I", flags)
        + payload
    )


def netntlmv1():
    packets = []
    exchanges = [
        ("alice", bytes.fromhex("0123456789abcdef"), bytes.fromhex("a1a2a3a4a5a6a7a8")),
        ("bob", bytes.fromhex("fedcba9876543210"), bytes.fromhex("b1b2b3b4b5b6b7b8")),
    ]
    for port, (user, server, client) in zip((50001, 50002), exchanges):
        packets.append(
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="10.0.0.1", dst="10.0.0.2")
            / UDP(sport=445, dport=port)
            / Raw(ntlmssp_challenge(server))
        )
        packets.append(
            Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
            / IP(src="10.0.0.2", dst="10.0.0.1")
            / UDP(sport=port, dport=445)
            / Raw(ntlmssp_authenticate(user, server, client))
        )
    return packets


def main():
    wrpcap(str(ROOT / "hsrp" / "crack.pcap"), [hsrp_v1()])
    wrpcap(str(ROOT / "hsrp" / "crack2.pcap"), [hsrp_v2()])
    wrpcap(str(ROOT / "hsrp" / "vrrp.pcap"), [vrrp()])
    wrpcap(str(ROOT / "eigrp" / "crack.pcap"), [eigrp(md5=True)])
    wrpcap(str(ROOT / "eigrp" / "crack-sha256.pcap"), [eigrp(md5=False)])
    wrpcap(str(ROOT / "tacacs-plus" / "crack.pcap"), [tacacs_reply()])
    wrpcap(str(ROOT / "snmpv3" / "crack-md5.pcap"), [snmpv3("md5", b"alice")])
    wrpcap(str(ROOT / "snmpv3" / "crack-sha1.pcap"), [snmpv3("sha1", b"bob")])
    wrpcap(str(ROOT / "chap" / "crack.pcap"), chap())
    wrpcap(str(ROOT / "netntlmv1" / "crack.pcap"), netntlmv1())


if __name__ == "__main__":
    main()
