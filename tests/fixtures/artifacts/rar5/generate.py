#!/usr/bin/env python3
"""Build the synthetic RAR5 fixtures from the RAR 5.0 archive format: two
encrypted file records (archive.rar) and an encrypted header (header.rar)."""

import binascii
import hashlib
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIGNATURE = b"Rar!\x1a\x07\x01\x00"


def vint(value):
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def block(header):
    sized = vint(len(header)) + header
    return struct.pack("<L", binascii.crc32(sized)) + sized


def encryption(salt, iv, check):
    """Version, flags (password check present), iterations, and the values.
    The check value is followed by the start of its SHA-256."""
    return b"\0\x01\x0f" + salt + iv + check + hashlib.sha256(check).digest()[:4]


def file_block(name, salt, iv, check):
    record = b"\x01" + encryption(salt, iv, check)
    extra = vint(len(record)) + record
    header = b"\x02\x01" + vint(len(extra)) + bytes(5) + vint(len(name)) + name
    return block(header + extra)


def span(start, length=16):
    return bytes(range(start, start + length))


def main():
    files = file_block(b"a.txt", span(0x01), span(0x21), span(0x41, 8))
    files += file_block(b"b.txt", span(0x51), span(0x61), span(0x71, 8))
    archive = SIGNATURE + block(b"\x01\0\0") + files + block(b"\x05\0\0")
    (HERE / "archive.rar").write_bytes(archive)
    crypt = block(b"\x04\0" + encryption(span(0x01), b"", span(0x41, 8)))
    # The first encrypted header follows: its IV, then AES blocks.
    header = SIGNATURE + crypt + span(0x61) + bytes(32)
    (HERE / "header.rar").write_bytes(header)


if __name__ == "__main__":
    main()
