#!/usr/bin/env python3
"""Generate wallet and vault fixtures with the real crypto of each format.

- bisq/bisq.wallet: a bitcoinj `Wallet` message (wallet.proto, as John's
  run/protobuf/wallet_pb2.py has it) with Bisq's scrypt parameters.
- blockchain/wallet.json: a version 3 wallet, PBKDF2-SHA1 and AES-256-CBC.
- lpcli/verify.bin: an HMAC-SHA256, an IV and AES-256-CBC ciphertext, as
  `config_write_encrypted_string` of lastpass-cli writes them.
- multibit/classic.key: `openssl enc` with MD5, in lines of 76 characters.
- pgpsda/sample.sda: the SDAHEADER of pgpsda2john.py behind its data.
- bitshares/wallet.log: the master key record of a 0.x wallet.
- armory/test.hash: the payload of John's armory format for test.wallet.

Every random-looking value is derived from a fixed label, so the output is
reproducible. Requires pycryptodome. The passwords are in the manifests.
"""

import base64
import binascii
import hashlib
import hmac
import json
import pathlib
import struct

from Crypto.Cipher import AES

PASSWORD = b"hashcat"
OUT = pathlib.Path(__file__).resolve().parent / "artifacts"


def random_bytes(label, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"{label} {counter}".encode()).digest()
        counter += 1
    return out[:length]


def encrypt(key, iv, data):
    padding = 16 - len(data) % 16
    return AES.new(key, AES.MODE_CBC, iv).encrypt(data + bytes([padding]) * padding)


def varint(value):
    out = b""
    while value >= 0x80:
        out += bytes([value & 0x7F | 0x80])
        value >>= 7
    return out + bytes([value])


def number(field, value):
    return varint(field << 3) + varint(value)


def message(field, data):
    return varint(field << 3 | 2) + varint(len(data)) + data


def bisq():
    salt = random_bytes("bisq salt", 8)
    n, r, p = 32768, 8, 6
    key = hashlib.scrypt(
        PASSWORD.decode().encode("utf-16-be"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=32,
        maxmem=1 << 28,
    )
    iv = random_bytes("bisq iv", 16)
    encrypted = encrypt(key, iv, random_bytes("bisq private key", 32))
    wallet_key = (
        number(1, 2)
        + message(3, b"\x02" + random_bytes("bisq public key", 32))
        + number(5, 1500000000000)
        + message(6, message(1, iv) + message(2, encrypted))
    )
    parameters = message(1, salt) + number(2, n) + number(3, r) + number(4, p)
    wallet = (
        message(1, b"org.bitcoin.production")
        + message(2, random_bytes("bisq block", 32))
        + message(3, wallet_key)
        + number(5, 2)
        + message(6, parameters)
    )
    (OUT / "bisq/bisq.wallet").write_bytes(wallet)
    (OUT / "bisq/bisq.hash").write_text(
        f"$bisq$3*{n}*{r}*{p}*{salt.hex()}*{encrypted[-32:].hex()}\n"
    )


def blockchain():
    iterations = 5000
    iv = random_bytes("blockchain iv", 16)
    key = hashlib.pbkdf2_hmac("sha1", PASSWORD, iv, iterations, 32)
    guid = "0b3d8b7a-1111-4222-8333-444455556666"
    shared = "1c4e9c8b-2222-4333-9444-555566667777"
    text = json.dumps(
        {"guid": guid, "sharedKey": shared, "options": {"pbkdf2_iterations": 5000}},
        separators=(",", ":"),
    )
    payload = iv + encrypt(key, iv, text.encode())
    wallet = {
        "pbkdf2_iterations": iterations,
        "version": 3,
        "payload": base64.b64encode(payload).decode(),
    }
    (OUT / "blockchain/wallet.json").write_text(json.dumps(wallet, indent=2) + "\n")
    (OUT / "blockchain/wallet.hash").write_text(
        f"$blockchain$v2${iterations}${len(payload)}${payload.hex()}\n"
    )


def lpcli():
    folder = OUT / "lpcli"
    username = (folder / "username.txt").read_text().strip().lower()
    iterations = int((folder / "iterations.txt").read_text())
    key = hashlib.pbkdf2_hmac("sha256", PASSWORD, username.encode(), iterations, 32)
    iv = random_bytes("lpcli iv", 16)
    data = iv + encrypt(key, iv, b"`lpass` was written by LastPass.\n")
    mac = hmac.new(key, data, hashlib.sha256).digest()
    (folder / "verify.bin").write_bytes(mac + data)
    (folder / "verify.hash").write_text(
        f"$lpcli$0${username}${iterations}${iv.hex()}${data[16:32].hex()}\n"
    )


def multibit():
    salt = random_bytes("multibit salt", 8)
    digests = [b""]
    for _ in range(3):
        digests.append(hashlib.md5(digests[-1] + PASSWORD + salt).digest())
    key, iv = digests[1] + digests[2], digests[3]
    text = (
        b"# KEEP YOUR PRIVATE KEYS SAFE !\r\n"
        b"# Anyone who can read this file can spend your bitcoin.\r\n"
        b"#\r\n# Format:\r\n#   <Base58 encoded private key>\r\n"
    )
    data = b"Salted__" + salt + encrypt(key, iv, text)
    encoded = base64.b64encode(data)
    lines = [encoded[index : index + 76] for index in range(0, len(encoded), 76)]
    (OUT / "multibit/classic.key").write_bytes(b"\r\n".join(lines))
    (OUT / "multibit/classic.hash").write_text(
        f"$multibit$1*{salt.hex()}*{data[16:48].hex()}\n"
    )


def pgpsda():
    stub = random_bytes("pgpsda stub", 64)
    data = random_bytes("pgpsda data", 128)
    salt = bytes.fromhex("1122334455667788")
    check = bytes.fromhex("99aabbccddeeff00")
    header = struct.pack(
        "<6sIQQ8sH8s", b"PGPSDA", len(stub), len(data), 1, salt, 1000, check
    )
    (OUT / "pgpsda/sample.sda").write_bytes(stub + data + header)


def armory():
    # Offsets of PyBtcWallet's version 1.35 file, from armoryengine.
    wallet = (OUT / "armory/test.wallet").read_bytes()
    memory, iterations = struct.unpack_from("<QI", wallet, 334)
    seed = wallet[346:378]
    lines = []
    offset = 2107
    while offset < len(wallet):
        assert wallet[offset] == 0, "the fixture holds only keys"
        address = wallet[offset + 1 : offset + 21]
        entry = wallet[offset + 21 : offset + 258]
        payload = b"ar:" + address + entry[108:140] + entry[88:104]
        payload += struct.pack("<II", memory, iterations) + seed
        payload += struct.pack("<I", binascii.crc32(payload))
        lines.append(base64.b64encode(payload).decode())
        offset += 258
    (OUT / "armory/test.hash").write_text("\n".join(lines) + "\n")


def bitshares():
    # The master key record of a BitShares 0.x wallet in a LevelDB log, laid out
    # as wallet_records.hpp declares it and fc::raw packs it: the record type,
    # then an object of the index, the encrypted key and the checksum.
    def text(value):
        return varint(len(value)) + value

    def string(value):
        return b"\x05" + text(value.encode())

    checksum = hashlib.sha512(hashlib.sha512(PASSWORD).digest()).hexdigest()
    value = b"\x00\x07" + varint(3)
    value += text(b"index") + b"\x01" + struct.pack("<q", -1)
    value += text(b"encrypted_key") + string(random_bytes("bitshares key", 80).hex())
    value += text(b"checksum") + string(checksum)
    batch = struct.pack("<QI", 1, 1) + b"\x01"
    batch += text(struct.pack("<i", -1)) + text(value)
    (OUT / "bitshares/wallet.log").write_bytes(
        struct.pack("<IHB", crc32c_masked(b"\x01" + batch), len(batch), 1) + batch
    )


def crc32c_masked(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = crc >> 1 ^ (0x82F63B78 if crc & 1 else 0)
    crc ^= 0xFFFFFFFF
    return ((crc >> 15 | crc << 17) + 0xA282EAD8) & 0xFFFFFFFF


if __name__ == "__main__":
    bitshares()
    bisq()
    blockchain()
    lpcli()
    multibit()
    pgpsda()
    armory()
