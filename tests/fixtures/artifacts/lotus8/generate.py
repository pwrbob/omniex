#!/usr/bin/env python3
"""Build synthetic Lotus Notes/Domino user ID files with 6 and 8 digests."""

import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
G_DIGEST = b"(GDJ0nDZI8l8RJzlRbemg)"
H_DIGEST = b"(HC34tD3KtDp4oCZWmCJ4qC30mC30mC3KmC30mCcA5ovrMLH9M)"


def write(directory, digest):
    identity = bytearray(0xD8)
    identity[0xD6:0xD8] = struct.pack("<H", 0x10)
    identity += bytes(range(0xA0, 0xB0))
    identity += b"\nUSERINFO\n"
    identity += digest + b"\n"
    identity += b"\0" * 16
    (HERE.parent / directory / "user.id").write_bytes(bytes(identity))


def main():
    write("lotus6", G_DIGEST)
    write("lotus8", H_DIGEST)


if __name__ == "__main__":
    main()
