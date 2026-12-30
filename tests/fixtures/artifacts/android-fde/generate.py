#!/usr/bin/env python3
"""Build the synthetic Android FDE userdata images.

The footer is `struct crypt_mnt_ftr` of Android 4.x's system/vold/cryptfs.h, as
John's androidfde2john.py reads it. cryptfs.c writes it 16 KiB before the end
of the partition, sets fs_size to the sectors before it and names the cipher
`aes-cbc-essiv:sha256`. Key and salt are synthetic, the data is a counter.
"""

import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
FOOTER_OFFSET = 0x4000
KEY = bytes(range(16))
SALT = bytes(range(16, 32))
DATA = bytes((index * 7) & 0xFF for index in range(4096))


def image(cipher):
    footer = struct.pack(
        "<IHHIIIIQI64s",
        0xD0B5B1C4,
        1,
        0,
        104,
        0,
        len(KEY),
        0,
        len(DATA) // 512,
        0,
        cipher.encode(),
    )
    footer = footer.ljust(104, b"\0") + KEY + bytes(32) + SALT
    return DATA + footer.ljust(FOOTER_OFFSET, b"\0")


def main():
    (HERE / "sample.img").write_bytes(image("aes-cbc-essiv:sha256"))
    (HERE / "wrong-cipher.img").write_bytes(image("aes-xts-plain64"))


if __name__ == "__main__":
    main()
