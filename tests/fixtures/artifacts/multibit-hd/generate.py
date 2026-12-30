#!/usr/bin/env python3
"""Writes the start of a MultiBit HD 0.5 wallet: an IV and an AES-256-CBC
encrypted bitcoinj protobuf. The key derivation is that of John's multibit
format, with its fixed salt. The password is `password`.
"""

import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SALT = bytes.fromhex("3551038075a3b0c5")
IV = bytes(range(16))


def main():
    password = "password".encode("utf-16-be")
    key = hashlib.scrypt(password, salt=SALT, n=16384, r=8, p=1, dklen=32)
    wallet = b"\x0a\x16org.bitcoin.production"
    wallet += bytes(64 - len(wallet))
    encryptor = Cipher(algorithms.AES(key), modes.CBC(IV)).encryptor()
    data = IV + encryptor.update(wallet) + encryptor.finalize()
    Path(__file__).with_name("mbhd.wallet.aes").write_bytes(data)


if __name__ == "__main__":
    main()
