#!/usr/bin/env python3
"""Writes a keychain with one metadata table and a database blob.

The layout is that of a login keychain written by macOS: file header, schema
with table offsets, table header with record offsets, record header, blob.
"""

import struct
from pathlib import Path

SALT = bytes.fromhex("74cd1efd49e54a8fdc8750288801e09fa26a33b1")
IV = bytes.fromhex("66001ad4e0498dc7")
CIPHERTEXT = bytes.fromhex(
    "5a084b7314971b728cb551ac40b2e50b7b5bd8b8496b902e"
    "fe7af07538863a45394ead8399ec581681f7416003c49cc7"
)


def words(*values: int) -> bytes:
    return struct.pack(f">{len(values)}I", *values)


blob = words(0xFADE0711, 0x100, 0x78, 0xA8) + bytes(16) + words(1, 300, 1)
blob += SALT + IV + bytes(20) + bytes(28) + CIPHERTEXT
assert len(blob) == 0xA8
record = words(0xC0, 0, 1, 0, len(blob), 0) + blob
table = words(0xE8, 0x80008000, 1, 32, 0xE0, 0, 1, 32) + record + words(8, 0)
schema = words(12 + len(table), 1, 12) + table
header = b"kych" + words(0x10000, 16, 20, 0)
Path(__file__).with_name("login.keychain").write_bytes(header + schema)
