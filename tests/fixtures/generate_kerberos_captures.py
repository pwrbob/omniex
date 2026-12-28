#!/usr/bin/env python3
"""Build Kerberos AES messages for the Kerberos extractors.

Each message is encrypted with a key derived from PASSWORD below, following
RFC 3961 and RFC 3962 (PBKDF2-HMAC-SHA1 with 4096 iterations, DK with
"kerberos", AES-CTS with a confounder and a truncated HMAC-SHA1), so the
extracted hashes are real ones a cracker can be pointed at by hand:

- AS-REQ PA-ENC-TIMESTAMP, key usage 1, salted with the client's realm and
  name, with the padata value both bare and wrapped in an OCTET STRING,
- AS-REP enc-part, key usage 3, salted with the client's realm and name,
- TGS-REP ticket enc-part, key usage 2, salted with the realm and the name
  of the service account, which the message does not carry.

The plaintexts carry the ASN.1 headers hashcat's kernels look for before
they check the HMAC. Requires scapy and pycryptodome. Run from anywhere; the
messages are written next to their manifests.
"""

import hashlib
import hmac
from functools import reduce
from math import gcd
from pathlib import Path

from Crypto.Cipher import AES
from scapy.all import IP, UDP, Ether, Raw, wrpcap

ROOT = Path(__file__).resolve().parent / "artifacts"
PASSWORD = b"omniex-krb"
KEY_SIZES = {17: 16, 18: 32}


def nfold(data, size):
    """RFC 3961 n-fold."""

    def rotate_right(value, bits):
        shift, remain = (bits // 8) % len(value), bits % 8
        return bytes(
            (value[i - shift] >> remain)
            | ((value[i - shift - 1] << (8 - remain)) & 0xFF)
            for i in range(len(value))
        )

    def add(left, right):
        total = [a + b for a, b in zip(left, right)]
        while any(value > 0xFF for value in total):
            total = [(total[i - len(total) + 1] >> 8) + (total[i] & 0xFF) for i in range(len(total))]
        return bytes(total)

    lcm = size * len(data) // gcd(size, len(data))
    big = b"".join(rotate_right(data, 13 * i) for i in range(lcm // len(data)))
    return reduce(add, (big[i : i + size] for i in range(0, lcm, size)))


def derive(key, constant):
    """RFC 3961 DK for AES, whose random-to-key is the identity."""
    cipher = AES.new(key, AES.MODE_ECB)
    block = nfold(constant, 16)
    out = b""
    while len(out) < len(key):
        block = cipher.encrypt(block)
        out += block
    return out[: len(key)]


def string_to_key(etype, salt):
    seed = hashlib.pbkdf2_hmac("sha1", PASSWORD, salt.encode(), 4096, KEY_SIZES[etype])
    return derive(seed, b"kerberos")


def cts_encrypt(key, data):
    """AES-CBC with ciphertext stealing and a zero IV (RFC 3962)."""
    cipher = AES.new(key, AES.MODE_CBC, bytes(16))
    if len(data) == 16:
        return cipher.encrypt(data)
    padded = data + bytes(-len(data) % 16)
    out = cipher.encrypt(padded)
    blocks = [out[i : i + 16] for i in range(0, len(out), 16)]
    blocks[-1], blocks[-2] = blocks[-2], blocks[-1]
    return b"".join(blocks)[: len(data)]


def encrypt(etype, salt, usage, plaintext, confounder):
    key = string_to_key(etype, salt)
    ke = derive(key, usage.to_bytes(4, "big") + b"\xaa")
    ki = derive(key, usage.to_bytes(4, "big") + b"\x55")
    data = confounder + plaintext
    return cts_encrypt(ke, data) + hmac.new(ki, data, hashlib.sha1).digest()[:12]


def der(tag, content):
    length = len(content)
    if length < 0x80:
        header = bytes([length])
    elif length < 0x100:
        header = bytes([0x81, length])
    else:
        header = bytes([0x82]) + length.to_bytes(2, "big")
    return bytes([tag]) + header + content


def seq(*items):
    return der(0x30, b"".join(items))


def ctx(number, content):
    return der(0xA0 + number, content)


def integer(value):
    return der(0x02, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big"))


def kstring(value):
    return der(0x1B, value.encode())


def ktime(value):
    return der(0x18, value.encode())


def principal(name_type, *names):
    return seq(ctx(0, integer(name_type)), ctx(1, seq(*(kstring(name) for name in names))))


def encrypted(etype, cipher, kvno=None):
    kvno = ctx(1, integer(kvno)) if kvno is not None else b""
    return seq(ctx(0, integer(etype)), kvno, ctx(2, der(0x04, cipher)))


def session_key(etype):
    return seq(ctx(0, integer(etype)), ctx(1, der(0x04, bytes(range(KEY_SIZES[etype])))))


def enc_ticket_part(etype, realm, client):
    """EncTicketPart, long enough for a two-byte length as Windows writes it."""
    pac = seq(seq(ctx(0, integer(128)), ctx(1, der(0x04, bytes(range(200))))))
    body = seq(
        ctx(0, der(0x03, b"\x00\x40\xa1\x00\x00")),
        ctx(1, session_key(etype)),
        ctx(2, kstring(realm)),
        ctx(3, principal(1, client)),
        ctx(4, seq(ctx(0, integer(1)), ctx(1, der(0x04, b"")))),
        ctx(5, ktime("20261226120000Z")),
        ctx(6, ktime("20261226120000Z")),
        ctx(7, ktime("20261226220000Z")),
        ctx(8, ktime("20270102120000Z")),
        ctx(10, pac),
    )
    return der(0x63, body)


def enc_as_rep_part(etype, realm):
    body = seq(
        ctx(0, session_key(etype)),
        ctx(1, seq(seq(ctx(0, integer(0)), ctx(1, ktime("20261226120000Z"))))),
        ctx(2, integer(0x1D2C3B4A)),
        ctx(3, ktime("20370913024805Z")),
        ctx(4, der(0x03, b"\x00\x40\xe1\x00\x00")),
        ctx(5, ktime("20261226120000Z")),
        ctx(6, ktime("20261226120000Z")),
        ctx(7, ktime("20261226220000Z")),
        ctx(8, ktime("20270102120000Z")),
        ctx(9, kstring(realm)),
        ctx(10, principal(2, "krbtgt", realm)),
        ctx(12, seq(seq(ctx(1, integer(165)), ctx(2, der(0x04, bytes(range(160))))))),
    )
    return der(0x79, body)


def krbtgt_ticket(realm):
    cipher = bytes(range(0x40, 0x40 + 96))
    return der(
        0x61,
        seq(
            ctx(0, integer(5)),
            ctx(1, kstring(realm)),
            ctx(2, principal(2, "krbtgt", realm)),
            ctx(3, encrypted(18, cipher, kvno=2)),
        ),
    )


def as_rep(etype, realm, user, confounder):
    cipher = encrypt(etype, realm + user, 3, enc_as_rep_part(etype, realm), confounder)
    return der(
        0x6B,
        seq(
            ctx(0, integer(5)),
            ctx(1, integer(11)),
            ctx(3, kstring(realm)),
            ctx(4, principal(1, user)),
            ctx(5, krbtgt_ticket(realm)),
            ctx(6, encrypted(etype, cipher, kvno=3)),
        ),
    )


def tgs_rep(etype, realm, client, account, spn, confounder):
    service, host = spn.split("/", 1)
    ticket_part = enc_ticket_part(etype, realm, client)
    cipher = encrypt(etype, realm + account, 2, ticket_part, confounder)
    ticket = der(
        0x61,
        seq(
            ctx(0, integer(5)),
            ctx(1, kstring(realm)),
            ctx(2, principal(2, service, host)),
            ctx(3, encrypted(etype, cipher, kvno=2)),
        ),
    )
    # The reply's own part is under the TGT session key, which no password
    # protects.
    reply_part = encrypted(etype, bytes(range(0x20, 0x20 + 120)))
    return der(
        0x6D,
        seq(
            ctx(0, integer(5)),
            ctx(1, integer(13)),
            ctx(3, kstring(realm)),
            ctx(4, principal(1, client)),
            ctx(5, ticket),
            ctx(6, reply_part),
        ),
    )


def as_req(etype, realm, user, confounder, wrapped):
    timestamp = seq(ctx(0, ktime("20261226120000Z")), ctx(1, integer(0x05A1B2)))
    assert len(timestamp) == 28
    cipher = encrypt(etype, realm + user, 1, timestamp, confounder)
    value = encrypted(etype, cipher)
    if wrapped:
        value = der(0x04, value)
    padata = seq(seq(ctx(1, integer(2)), ctx(2, value)))
    body = seq(ctx(1, principal(1, user)), ctx(2, kstring(realm)))
    return der(0x6A, seq(ctx(1, integer(5)), ctx(2, integer(10)), ctx(3, padata), ctx(4, body)))


def udp(payload, reply):
    ports = (88, 50088) if reply else (50088, 88)
    addresses = ("10.0.0.1", "10.0.0.2") if reply else ("10.0.0.2", "10.0.0.1")
    macs = ("02:00:00:00:00:01", "02:00:00:00:00:02")
    if not reply:
        macs = macs[::-1]
    return (
        Ether(src=macs[0], dst=macs[1])
        / IP(src=addresses[0], dst=addresses[1])
        / UDP(sport=ports[0], dport=ports[1])
        / Raw(payload)
    )


def write(path, data):
    (ROOT / path).write_bytes(data)


def main():
    bob = as_rep(17, "EXAMPLE.COM", "bob", bytes(range(0x10, 0x20)))
    erin = as_rep(18, "EXAMPLE.ORG", "erin", bytes(range(0x30, 0x40)))
    write("krb5asrep-aes/asrep.der", bob)
    write("krb5asrep-aes/asrep18.der", erin)
    wrpcap(str(ROOT / "krb5asrep-aes" / "asrep.pcap"), [udp(bob, True)])
    wrpcap(str(ROOT / "krb5asrep-aes" / "multi.pcap"), [udp(bob, True), udp(erin, True)])

    for etype, confounder in [(17, bytes(range(0x50, 0x60))), (18, bytes(range(0x60, 0x70)))]:
        reply = tgs_rep(etype, "EXAMPLE.COM", "alice", "srv_http", "HTTP/web.example.com", confounder)
        write(f"krb5tgs-aes/tgsrep-{etype}.der", reply)
        wrpcap(str(ROOT / "krb5tgs-aes" / f"tgsrep-{etype}.pcap"), [udp(reply, True)])

    web = tgs_rep(17, "EXAMPLE.COM", "alice", "srv_http", "HTTP/web.example.com", bytes(range(0x50, 0x60)))
    sql = tgs_rep(18, "EXAMPLE.COM", "alice", "srv_sql", "MSSQLSvc/db.example.com", bytes(range(0xB0, 0xC0)))
    wrpcap(str(ROOT / "krb5tgs-aes" / "several-spns.pcap"), [udp(web, True), udp(sql, True)])

    carol = bytes(range(0x70, 0x80))
    write("krb5pa-aes/asreq-17.der", as_req(17, "EXAMPLE.COM", "carol", carol, False))
    write("krb5pa-aes/asreq-17-wrapped.der", as_req(17, "EXAMPLE.COM", "carol", carol, True))
    wrpcap(
        str(ROOT / "krb5pa-aes" / "asreq-17.pcap"),
        [udp(as_req(17, "EXAMPLE.COM", "carol", carol, True), False)],
    )
    dave = bytes(range(0x90, 0xA0))
    write("krb5pa-aes/asreq-18.der", as_req(18, "EXAMPLE.COM", "dave", dave, False))
    wrpcap(
        str(ROOT / "krb5pa-aes" / "asreq-18.pcap"),
        [udp(as_req(18, "EXAMPLE.COM", "dave", dave, True), False)],
    )


if __name__ == "__main__":
    main()
