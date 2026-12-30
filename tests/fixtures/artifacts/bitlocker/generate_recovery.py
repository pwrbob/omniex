#!/usr/bin/env python3
"""Build synthetic BitLocker volumes: a password VMK (sample.img) and
password and recovery VMKs (recovery.img), each with three metadata copies."""

import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
PASSWORD_SALT = bytes(range(0x0F, -1, -1))
PASSWORD_NONCE = bytes(range(0x21, 0x2D))
PASSWORD_DATA = bytes(range(0x31, 0x6D))
RECOVERY_SALT = bytes(range(0x10, 0x20))
RECOVERY_NONCE = bytes(range(0x40, 0x4C))
RECOVERY_DATA = bytes(range(0x60, 0x9C))


def vmk_entry(protection, salt, nonce, data):
    value = bytes(16)
    value += bytes(10)
    value += struct.pack("<H", protection)
    stretch = struct.pack("<L", 0x2000) + salt
    value += struct.pack("<HHHH", 8 + len(stretch), 0, 3, 0) + stretch
    encrypted = nonce + data
    value += struct.pack("<HHHH", 8 + len(encrypted), 0, 5, 0) + encrypted
    return struct.pack("<HHHH", 8 + len(value), 0, 8, 0) + value


BITLOCKER_GUID = bytes.fromhex("3bd66749292ed84a8399f6a339e3d001")
BLOCKS = (0x400, 0x1000, 0x1C00)


def metadata_block(entries):
    """An FVE metadata block: 64-byte block header, 48-byte metadata header,
    entries. The size covers the metadata header and the entries, as the
    libbde documentation and bitlocker2hashcat.py have it."""
    size = 48 + len(entries)
    block = b"-FVE-FS-" + struct.pack("<HH", 0, 2) + bytes(4)
    block += struct.pack("<QLL", 0x100000, 0, 16)
    block += struct.pack("<QQQQ", *BLOCKS, 0x2000)
    block += struct.pack("<LLLL", size, 1, 48, size)
    block += bytes(range(0x80, 0x90))
    block += bytes(16)
    return block + entries


def volume(entries):
    """A Windows 7 BitLocker volume header with three metadata copies."""
    image = bytearray(0x2000)
    image[0:11] = b"\xeb\x58\x90-FVE-FS-"
    image[11:14] = struct.pack("<HB", 512, 8)
    image[0xA0:0xB0] = BITLOCKER_GUID
    image[0xB0:0xC8] = struct.pack("<QQQ", *BLOCKS)
    block = metadata_block(entries)
    for offset in BLOCKS:
        image[offset : offset + len(block)] = block
    return bytes(image)


def main():
    password = vmk_entry(0x2000, PASSWORD_SALT, PASSWORD_NONCE, PASSWORD_DATA)
    recovery = vmk_entry(0x0800, RECOVERY_SALT, RECOVERY_NONCE, RECOVERY_DATA)
    (HERE / "sample.img").write_bytes(volume(password))
    (HERE / "recovery.img").write_bytes(volume(password + recovery))


if __name__ == "__main__":
    main()
