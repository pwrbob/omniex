#!/usr/bin/env python3
"""Writes an encrypted disk image with a `cdsaencr` (version 1) trailer.

The offsets are those dmg2john reads, and the keys are wrapped as John's
dmg format unwraps them. The password is `password`; the image is zeros.
"""

import hashlib
import struct
from pathlib import Path

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SALT = bytes(range(20))
ITERATIONS = 1000
AES_KEY = bytes(range(0x20, 0x30))
HMAC_KEY = bytes(range(0x30, 0x44))
WRAP_IV = bytes.fromhex("4adda22c79e82105")
INNER_IV = bytes(range(0x50, 0x58))


def encrypt(cipher, iv, data):
    padding = 8 - len(data) % 8
    encryptor = Cipher(cipher, modes.CBC(iv)).encryptor()
    return encryptor.update(data + bytes([padding]) * padding) + encryptor.finalize()


def wrap(key, data):
    inner = INNER_IV + encrypt(TripleDES(key), INNER_IV, data + b"CKIE")
    return encrypt(TripleDES(key), WRAP_IV, inner[::-1])


def main():
    key = hashlib.pbkdf2_hmac("sha1", b"password", SALT, ITERATIONS, 24)
    aes, mac = wrap(key, AES_KEY), wrap(key, HMAC_KEY)
    header = bytearray(1276)
    struct.pack_into(">II", header, 48, ITERATIONS, len(SALT))
    header[56:76] = SALT
    struct.pack_into(">I", header, 136, len(aes))
    header[140 : 140 + len(aes)] = aes
    struct.pack_into(">I", header, 436, len(mac))
    header[440 : 440 + len(mac)] = mac
    header[-8:] = b"cdsaencr"
    encryptor = Cipher(algorithms.AES(AES_KEY), modes.CBC(bytes(16))).encryptor()
    image = encryptor.update(bytes(4096)) + encryptor.finalize()
    Path(__file__).with_name("image.dmg").write_bytes(image + bytes(header))


if __name__ == "__main__":
    main()
