#!/usr/bin/env python3
"""Build the synthetic SAM and SYSTEM registry fixtures of the extraction tests.

The layout follows impacket: winregistry.py (REG_REGF, REG_NK, REG_VK) for the
hive and examples/secretsdump.py (DOMAIN_ACCOUNT_F, USER_ACCOUNT_V, SAM_HASH,
SAM_HASH_AES, CryptoCommon.transformKey, LocalOperations.getBootKey) for the
account data. The passwords are `password` and `Password1`.
"""

import hashlib
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = Path(__file__).resolve().parent
HBIN = 0x1000
HEADER = 0x20
NIL = 0xFFFFFFFF
PERMUTATION = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7]
QWERTY = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\x00"
DIGITS = b"0123456789012345678901234567890123456789\x00"
NTPASSWORD = b"NTPASSWORD\x00"


def align8(value):
    return (value + 7) & ~7


class HiveBuilder:
    def __init__(self):
        self.bins = []
        self.bin = bytearray(HEADER)
        self.bin_index = 0

    def add(self, payload):
        size = align8(len(payload) + 4)
        if len(self.bin) + size > HBIN:
            self.bins.append(self.bin)
            self.bin = bytearray(HEADER)
            self.bin_index += 1
        offset = self.bin_index * HBIN + len(self.bin)
        self.bin += struct.pack("<i", -size)
        self.bin += payload
        self.bin += bytes(size - 4 - len(payload))
        return offset

    def key(self, name, subkeys=(), values=(), class_name=None):
        subkey_list = NIL
        if subkeys:
            payload = b"li" + struct.pack("<H", len(subkeys))
            payload += b"".join(struct.pack("<I", offset) for offset in subkeys)
            subkey_list = self.add(payload)
        value_list = NIL
        if values:
            value_list = self.add(
                b"".join(struct.pack("<I", offset) for offset in values)
            )
        class_offset = NIL
        class_length = 0
        if class_name is not None:
            encoded = class_name.encode("utf-16le")
            class_offset = self.add(encoded)
            class_length = len(encoded)
        encoded_name = name.encode("ascii")
        payload = bytearray(0x4C)
        payload[0:2] = b"nk"
        struct.pack_into("<H", payload, 2, 0x20)
        struct.pack_into("<I", payload, 0x14, len(subkeys))
        struct.pack_into("<I", payload, 0x1C, subkey_list)
        struct.pack_into("<I", payload, 0x24, len(values))
        struct.pack_into("<I", payload, 0x28, value_list)
        struct.pack_into("<I", payload, 0x30, class_offset)
        struct.pack_into("<H", payload, 0x48, len(encoded_name))
        struct.pack_into("<H", payload, 0x4A, class_length)
        payload += encoded_name
        return self.add(payload)

    def value(self, name, data):
        encoded_name = name.encode("ascii")
        payload = bytearray(0x14)
        payload[0:2] = b"vk"
        struct.pack_into("<H", payload, 2, len(encoded_name))
        if len(data) <= 4:
            inline = int.from_bytes(data.ljust(4, b"\x00"), "little")
            struct.pack_into("<I", payload, 4, 0x80000000 | len(data))
            struct.pack_into("<I", payload, 8, inline)
        else:
            data_offset = self.add(data)
            struct.pack_into("<I", payload, 4, len(data))
            struct.pack_into("<I", payload, 8, data_offset)
        struct.pack_into("<I", payload, 0x0C, 3)
        struct.pack_into("<H", payload, 0x10, 0x01)
        payload += encoded_name
        return self.add(payload)

    def finish(self, root):
        self.bins.append(self.bin)
        for index, block in enumerate(self.bins):
            block.extend(bytes(HBIN - len(block)))
            block[0:4] = b"hbin"
            struct.pack_into("<I", block, 4, index * HBIN)
            struct.pack_into("<I", block, 8, HBIN)
            struct.pack_into("<Q", block, 12, 0)
        area = b"".join(self.bins)
        base = bytearray(HBIN)
        base[0:4] = b"regf"
        struct.pack_into("<I", base, 4, 1)
        struct.pack_into("<I", base, 8, 1)
        struct.pack_into("<Q", base, 0x0C, 0)
        struct.pack_into("<I", base, 0x14, 1)
        struct.pack_into("<I", base, 0x18, 3)
        struct.pack_into("<I", base, 0x1C, 0)
        struct.pack_into("<I", base, 0x20, 1)
        struct.pack_into("<I", base, 0x24, root)
        struct.pack_into("<I", base, 0x28, len(area))
        struct.pack_into("<I", base, 0x2C, 1)
        return bytes(base) + area


def rc4(key, data):
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]
    i = 0
    j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        out.append(byte ^ state[(state[i] + state[j]) & 0xFF])
    return bytes(out)


def des_encrypt(key, block):
    cipher = Cipher(algorithms.TripleDES(key), modes.ECB()).encryptor()
    return cipher.update(block) + cipher.finalize()


def transform_key(key):
    bits = int.from_bytes(key, "big")
    return bytes(((bits >> shift) & 0x7F) << 1 for shift in range(49, -1, -7))


def rid_des_keys(rid):
    value = struct.pack("<L", rid)
    key1 = bytes([value[0], value[1], value[2], value[3], value[0], value[1], value[2]])
    key2 = bytes([value[3], value[0], value[1], value[2], value[3], value[0], value[1]])
    return transform_key(key1), transform_key(key2)


def old_style_hash(rid, plaintext, hashed_boot_key):
    key1, key2 = rid_des_keys(rid)
    inner = des_encrypt(key1, plaintext[:8]) + des_encrypt(key2, plaintext[8:])
    rc4_key = hashlib.md5(
        hashed_boot_key + struct.pack("<L", rid) + NTPASSWORD
    ).digest()
    encrypted = rc4(rc4_key, inner)
    return struct.pack("<HH", 0, 1) + encrypted


def aes_encrypt(key, iv, plaintext):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return cipher.update(plaintext) + cipher.finalize()


def new_style_hash(rid, plaintext, hashed_boot_key, salt):
    key1, key2 = rid_des_keys(rid)
    inner = des_encrypt(key1, plaintext[:8]) + des_encrypt(key2, plaintext[8:])
    encrypted = aes_encrypt(hashed_boot_key, salt, inner + bytes([16]) * 16)
    return struct.pack("<HHI", 0, 2, 24) + salt + encrypted


V_DATA = 0xCC


def v_record(encrypted_hash):
    """The V value: 17 entries of offset, length and reserved, then the data.

    Offsets count from the start of the data.
    """
    name = "user".encode("utf-16le")
    data = bytearray(V_DATA)
    struct.pack_into("<II", data, 0x0C, 0, len(name))
    struct.pack_into("<I", data, 0xA8, len(name))
    struct.pack_into("<I", data, 0xAC, len(encrypted_hash))
    return bytes(data) + name + encrypted_hash


def f_value_aes(salt, data):
    value = bytearray(0xF0)
    struct.pack_into("<I", value, 0x68, 2)
    struct.pack_into("<I", value, 0x6C, 0x50)
    struct.pack_into("<I", value, 0x70, 0x10)
    struct.pack_into("<I", value, 0x74, len(data))
    value[0x78:0x88] = salt
    value[0x88 : 0x88 + len(data)] = data
    return bytes(value)


def f_value(salt, key, checksum):
    data = bytearray(0xF0)
    struct.pack_into("<I", data, 0x68, 1)
    struct.pack_into("<I", data, 0x6C, 0x50)
    data[0x70:0x80] = salt
    data[0x80:0x90] = key
    data[0x90:0xA0] = checksum
    return bytes(data)


BOOT_KEY = bytes(range(0x11, 0x21))
PASSWORD = bytes.fromhex("8846f7eaee8fb117ad06bdd830b7586c")
PASSWORD1 = bytes.fromhex("64f12cddaa88057e06a81b54e73b949b")


def hive(f, records):
    builder = HiveBuilder()
    users = [
        builder.key(f"{rid:08X}", values=[builder.value("V", v_record(record))])
        for rid, record in records
    ]
    names = builder.key("Names")
    users_key = builder.key("Users", subkeys=[*users, names])
    account = builder.key("Account", subkeys=[users_key], values=[builder.value("F", f)])
    domains = builder.key("Domains", subkeys=[account])
    sam = builder.key("SAM", subkeys=[domains])
    return builder.finish(builder.key("ROOT", subkeys=[sam]))


def build_sam():
    hashed_boot_key = bytes(range(0x20, 0x30))
    salt = bytes(range(0x80, 0x90))
    checksum = hashlib.md5(hashed_boot_key + DIGITS + hashed_boot_key + QWERTY).digest()
    rc4_key = hashlib.md5(salt + QWERTY + BOOT_KEY + DIGITS).digest()
    encrypted_key = rc4(rc4_key, hashed_boot_key + checksum)
    return hive(
        f_value(salt, encrypted_key[:16], encrypted_key[16:]),
        [
            (500, old_style_hash(500, PASSWORD, hashed_boot_key)),
            (501, struct.pack("<HH", 1, 1)),
            (1000, struct.pack("<HH", 1, 9) + bytes(16)),
            (1001, old_style_hash(1001, PASSWORD1, hashed_boot_key)),
        ],
    )


def build_sam_aes():
    hashed_boot_key = bytes(range(0x40, 0x50))
    salt = bytes(range(0x40, 0x50))
    encrypted = aes_encrypt(BOOT_KEY, salt, hashed_boot_key + bytes([16]) * 16)
    return hive(
        f_value_aes(salt, encrypted),
        [
            (500, new_style_hash(500, PASSWORD, hashed_boot_key, salt)),
            (501, struct.pack("<HHI", 1, 2, 24) + bytes(16)),
            (1001, new_style_hash(1001, PASSWORD1, hashed_boot_key, salt)),
        ],
    )


def build_system():
    scrambled = bytearray(16)
    for index, source in enumerate(PERMUTATION):
        scrambled[source] = BOOT_KEY[index]
    builder = HiveBuilder()
    lsa = builder.key(
        "Lsa",
        subkeys=[
            builder.key(name, class_name=scrambled[start : start + 4].hex())
            for name, start in zip(["JD", "Skew1", "GBG", "Data"], range(0, 16, 4))
        ],
    )
    control = builder.key("Control", subkeys=[lsa])
    control_set = builder.key("ControlSet001", subkeys=[control])
    current = builder.value("Current", struct.pack("<I", 1))
    select = builder.key("Select", values=[current])
    return builder.finish(builder.key("ROOT", subkeys=[control_set, select]))


def main():
    sam = build_sam()
    (HERE / "sam.hive").write_bytes(sam)
    (HERE / "truncated.hive").write_bytes(sam[: HBIN + 0x40])
    (HERE / "sam-aes.hive").write_bytes(build_sam_aes())
    (HERE / "system.hive").write_bytes(build_system())


if __name__ == "__main__":
    main()
