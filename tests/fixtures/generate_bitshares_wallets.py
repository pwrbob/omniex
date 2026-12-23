#!/usr/bin/env python3
"""Generate the BitShares 2 wallet fixtures with the wallet's real crypto.

Writes tests/fixtures/artifacts/bitshares-payload/wallet.sqlite, a light
wallet database whose `wallet` rows hold an AES-CBC `encryption_key` keyed by
SHA-512 of the password, and backup.bin, a backup file: a compressed
secp256k1 public key followed by AES-CBC data keyed through ECDH with
SHA-256 of the password, as John's bitshares format checks them.

Every random-looking value is derived from a fixed label, so the output is
reproducible. Requires pycryptodome.
"""

import hashlib
import json
import pathlib
import sqlite3

from Crypto.Cipher import AES

PASSWORD = b"omniex-bts"
OUT = pathlib.Path(__file__).resolve().parent / "artifacts" / "bitshares-payload"

# secp256k1
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def multiply(k, point):
    result = None
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


def compressed(point):
    return bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")


def derived(label, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"{label}/{counter}".encode()).digest()
        counter += 1
    return out[:length]


def pad(data):
    count = 16 - len(data) % 16
    return data + bytes([count]) * count


def wallet_key(label):
    """BitShares' encryption_key: a 32-byte key, AES-256-CBC under SHA-512."""
    seed = hashlib.sha512(PASSWORD).digest()
    cipher = AES.new(seed[:32], AES.MODE_CBC, seed[32:48])
    return cipher.encrypt(pad(derived(label, 32))).hex()


def write_sqlite(path):
    path.unlink(missing_ok=True)
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE wallet (key TEXT PRIMARY KEY, value TEXT)")
    for name in ("default", "omniex"):
        record = {
            "public_name": name,
            "encryption_key": wallet_key(f"wallet-key-{name}"),
            "created": "2018-01-15T00:00:00",
        }
        db.execute(
            "INSERT INTO wallet VALUES (?, ?)",
            (f"3-{name}", json.dumps(record, separators=(",", ":"))),
        )
    db.commit()
    db.close()


def write_backup(path):
    sender = int.from_bytes(derived("backup-sender", 32), "big") % N
    public = compressed(multiply(sender, G))
    secret = int.from_bytes(hashlib.sha256(PASSWORD).digest(), "big")
    shared = multiply(sender * secret % N, G)
    seed = hashlib.sha512(hashlib.sha512(shared[0].to_bytes(32, "big")).hexdigest().encode()).digest()
    body = derived("backup-body", 210)
    plain = hashlib.sha256(body).digest()[:4] + body
    data = AES.new(seed[:32], AES.MODE_CBC, seed[32:48]).encrypt(pad(plain))
    path.write_bytes(public + data)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    write_sqlite(OUT / "wallet.sqlite")
    write_backup(OUT / "backup.bin")


if __name__ == "__main__":
    main()
