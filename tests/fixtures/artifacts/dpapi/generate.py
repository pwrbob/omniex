#!/usr/bin/env python3
"""Build a synthetic DPAPI collection: two masterkey files and a vault policy SID.

The layout, the algorithm identifiers and the key derivation follow John's
DPAPImk2john.py (MasterKeyFile.parse, MasterKey.parse, MasterKey.jhash,
dataDecrypt). Flags 0 and 5 are those of local and domain accounts. The
password is `password`.
"""

import hashlib
import hmac
import struct
from pathlib import Path

from Crypto.Cipher import AES, DES3
from Crypto.Hash import MD4

HERE = Path(__file__).resolve().parent
SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
DESCRIPTION = "00000000-1111-2222-3333-444444444444"
PASSWORD = "password".encode("utf-16-le")
CALG_HMAC, CALG_3DES = 0x8009, 0x6603
CALG_SHA_512, CALG_AES_256 = 0x800E, 0x6610


def pbkdf2_ms(key, salt, length, rounds, digest):
    out = b""
    block = 1
    while len(out) < length:
        derived = hmac.digest(key, salt + struct.pack(">L", block), digest)
        for _ in range(rounds - 1):
            actual = hmac.digest(key, derived, digest)
            derived = bytes(x ^ y for x, y in zip(derived, actual))
        out += derived
        block += 1
    return out[:length]


def contents(password_hash, digest, module, key_length, pad, salt, rounds):
    user_key = hmac.digest(password_hash, (SID + "\0").encode("utf-16-le"), "sha1")
    master_key = bytes(range(64))
    hmac_salt = bytes(range(0x60, 0x70))
    check = hmac.digest(hmac.digest(user_key, hmac_salt, digest), master_key, digest)
    clear = hmac_salt + check + bytes(pad) + master_key
    derived = pbkdf2_ms(user_key, salt, key_length + module.block_size, rounds, digest)
    cipher = module.new(derived[:key_length], module.MODE_CBC, derived[key_length:])
    return cipher.encrypt(clear)


def masterkey_file(flags, salt, rounds, hash_algo, cipher_algo, data, domain_key):
    header = struct.pack("<L", 2)
    header += struct.pack("<2L", 0, 0)
    header += DESCRIPTION.encode("utf-16-le").ljust(72, b"\0")
    header += struct.pack("<2L", 0, 0)
    header += struct.pack("<L", flags)
    blob = struct.pack("<L", 2) + salt + struct.pack("<LLL", rounds, hash_algo, cipher_algo)
    blob += data
    header += struct.pack("<4Q", len(blob), 0, 0, len(domain_key))
    return header + blob + domain_key


def main():
    salt1 = bytes(range(0xB0, 0xC0))
    data1 = contents(hashlib.sha1(PASSWORD).digest(), "sha1", DES3, 24, 4, salt1, 24000)
    salt2 = bytes(range(1, 17))
    data2 = contents(MD4.new(PASSWORD).digest(), "sha512", AES, 32, 0, salt2, 8000)
    data = masterkey_file(0, salt1, 24000, CALG_HMAC, CALG_3DES, data1, b"")
    data += masterkey_file(5, salt2, 8000, CALG_SHA_512, CALG_AES_256, data2, bytes([0x11]) * 16)
    data += b"VAULT POLICY ".ljust(0x20, b"\0")
    data += SID.encode("utf-16-le")
    data += b"\0" * 8
    (HERE / "masterkey.bin").write_bytes(data)
    lines = [
        f"$DPAPImk$1*1*{SID}*des3*sha1*24000*{salt1.hex()}*{2 * len(data1)}*{data1.hex()}"
    ]
    for context in (2, 3):
        lines.append(
            f"$DPAPImk$2*{context}*{SID}*aes256*sha512*8000*{salt2.hex()}"
            f"*{2 * len(data2)}*{data2.hex()}"
        )
    (HERE / "masterkey.hash").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
