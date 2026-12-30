#!/usr/bin/env python3
"""Build the synthetic RAR3 header-encryption fixture and its expected hash."""

import struct
from pathlib import Path

marker = b"Rar!\x1a\x07\x00"
name = b"secret.txt"
salt = bytes.fromhex("45109af8ab5f297a")
encrypted = bytes((i * 5 + 9) & 0xFF for i in range(16))
main = struct.pack("<HBHHHI", 0, 0x73, 0x0080, 13, 0, 0)


def encrypted_block(salt, length):
    """An encrypted header as technote.txt has it: a salt, then whole AES
    blocks. The content is made up."""
    return salt + bytes((i * 7 + 3) & 0xFF for i in range((length + 15) // 16 * 16))


file_header = encrypted_block(bytes(range(8)), 32 + len(name) + 8)
packed = bytes(32)
Path("archive.rar").write_bytes(
    marker + main + file_header + packed + salt + encrypted
)
Path("archive.hash").write_text(
    f"$RAR3$*0*{salt.hex()}*{encrypted.hex()}\n"
)
