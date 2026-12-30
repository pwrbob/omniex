#!/usr/bin/env python3
"""Writes a complete KDBX 4 database with an empty group.

The header fields have the order and sizes that KeePassXC writes; the keys are
derived as in the KDBX 4 format description. The password is `password`.
"""

import gzip
import hashlib
import hmac
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2d

HERE = Path(__file__).resolve().parent
PASSWORD = b"password"
AES256 = bytes.fromhex("31c1f2e6bf714350be5805216afc5aff")
ARGON2D = bytes.fromhex("ef636ddf8c29444b91f7a9a403e30a0c")
CHACHA20_STREAM = 3
SEED = bytes(range(32))
SALT = bytes(range(32, 64))
IV = bytes(range(64, 80))
ITERATIONS, MEMORY, LANES, VERSION = 2, 1 << 20, 2, 0x13


def sha256(data):
    return hashlib.sha256(data).digest()


def field(kind, data):
    return struct.pack("<BI", kind, len(data)) + data


def variant(kind, name, data):
    return struct.pack("<BI", kind, len(name)) + name + struct.pack("<I", len(data)) + data


def block_mac(base, index, data):
    key = hashlib.sha512(struct.pack("<Q", index) + base).digest()
    return hmac.digest(key, data, "sha256")


def main():
    kdf = struct.pack("<H", 0x100)
    kdf += variant(0x42, b"$UUID", ARGON2D)
    kdf += variant(0x05, b"I", struct.pack("<Q", ITERATIONS))
    kdf += variant(0x05, b"M", struct.pack("<Q", MEMORY))
    kdf += variant(0x04, b"P", struct.pack("<I", LANES))
    kdf += variant(0x42, b"S", SALT)
    kdf += variant(0x04, b"V", struct.pack("<I", VERSION))
    kdf += b"\0"
    header = struct.pack("<3I", 0x9AA2D903, 0xB54BFB67, 0x00040000)
    header += field(2, AES256)
    header += field(3, struct.pack("<I", 1))
    header += field(4, SEED)
    header += field(7, IV)
    header += field(11, kdf)
    header += field(0, b"\r\n\r\n")

    argon2 = Argon2d(
        salt=SALT, length=32, iterations=ITERATIONS, lanes=LANES, memory_cost=MEMORY // 1024
    )
    transformed = argon2.derive(sha256(sha256(PASSWORD)))
    base = hashlib.sha512(SEED + transformed + b"\x01").digest()

    inner = field(1, struct.pack("<I", CHACHA20_STREAM)) + field(2, bytes(64)) + field(0, b"")
    xml = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<KeePassFile><Meta><Generator>fixture</Generator></Meta><Root><Group>
<UUID>AAECAwQFBgcICQoLDA0ODw==</UUID><Name>Root</Name></Group></Root></KeePassFile>
"""
    payload = gzip.compress(inner + xml, mtime=0)
    padding = 16 - len(payload) % 16
    payload += bytes([padding]) * padding
    cipher = Cipher(algorithms.AES(sha256(SEED + transformed)), modes.CBC(IV)).encryptor()
    payload = cipher.update(payload) + cipher.finalize()

    data = header + sha256(header) + block_mac(base, 0xFFFFFFFFFFFFFFFF, header)
    for index, block in enumerate([payload, b""]):
        size = struct.pack("<I", len(block))
        data += block_mac(base, index, struct.pack("<Q", index) + size + block) + size + block
    (HERE / "sample.kdbx").write_bytes(data)


if __name__ == "__main__":
    main()
