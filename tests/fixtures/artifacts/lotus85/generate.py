#!/usr/bin/env python3
"""Writes the start of a Lotus Notes 8.5 user ID file as lotus2john reads it,
with the blob of John's first lotus85 test vector.
"""

import struct
from pathlib import Path

BLOB = bytes.fromhex(
    "0040B2B17C344C236953F955B28E4865014034D1F664489D7F42B35FB6928A94"
    "DCFFEF7750CE029F94C83A582A80B4662D49B3FA45816143"
)


def main():
    data = bytes.fromhex("010001002e010000").ljust(0xD6, b"\0")
    data += struct.pack("<H", len(BLOB)) + BLOB
    Path(__file__).with_name("user.id").write_bytes(data.ljust(512, b"\0"))


if __name__ == "__main__":
    main()
