#!/usr/bin/env python3
"""Writes a capture of an RFB 3.8 login by VNC authentication (RFC 6143).

The response is the challenge encrypted with DES under the password, whose
bytes are bit-reversed as VNC does. The password is `password`.
"""

import struct
from pathlib import Path

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes

CHALLENGE = bytes(range(0x10, 0x20))
KEY = bytes(int(f"{byte:08b}"[::-1], 2) for byte in b"password")
SERVER, CLIENT = 5900, 50000


def frame(from_server, sequence, acknowledged, payload):
    ports = (SERVER, CLIENT) if from_server else (CLIENT, SERVER)
    tcp = struct.pack(">2H2I2B3H", *ports, sequence, acknowledged, 5 << 4, 0x18, 65535, 0, 0)
    hosts = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
    if not from_server:
        hosts = hosts[::-1]
    ip = struct.pack(">2B3H2BH", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0) + hosts[0] + hosts[1]
    return bytes(12) + b"\x08\x00" + ip + tcp + payload


def main():
    encryptor = Cipher(TripleDES(KEY * 3), modes.ECB()).encryptor()
    response = encryptor.update(CHALLENGE) + encryptor.finalize()
    messages = [
        (True, b"RFB 003.008\n"),
        (False, b"RFB 003.008\n"),
        (True, b"\x01\x02"),
        (False, b"\x02"),
        (True, CHALLENGE),
        (False, response),
        (True, bytes(4)),
    ]
    data = struct.pack("<I2HiI2I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    sent = {True: 1, False: 1}
    for index, (from_server, payload) in enumerate(messages):
        packet = frame(from_server, sent[from_server], sent[not from_server], payload)
        sent[from_server] += len(payload)
        data += struct.pack("<4I", index, 0, len(packet), len(packet)) + packet
    Path(__file__).with_name("login.pcap").write_bytes(data)


if __name__ == "__main__":
    main()
