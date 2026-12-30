#!/usr/bin/env python3
"""Build the synthetic VMware VMX fixture.

The line is escaped as John's vmx2john.py undoes it: once as a whole, and the
salt once more before that. Salt and cipher data are those of the first test
vector in John's vmx_common_plug.c. The base64 key id holds slashes.
"""

import base64
import os
import urllib.parse

SALT = bytes.fromhex("514fb565d74db333352661023874f07d")
CIPHERDATA = bytes.fromhex(
    "81dc8986e299d55dee724198a572619b87de0b96501dd2285fbe928c831446fb92c056e02e6ca011"
    "9213e9cf094222c0e4d0df6f014615c915412cb0c892d4528070ead0d2443d0c457a7db445fd17b0"
    "60899033a5c69d43315abd3d262ad3570379c12c97fc2490d7a42b04f99a24386f27aa56"
)


def b64(data):
    return base64.b64encode(data).decode()


def escape(text):
    return "".join(
        character if character.isalnum() or character in "+/." else f"%{ord(character):02x}"
        for character in text
    )


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    pair = (
        "pass2key=PBKDF2-HMAC-SHA-1:cipher=AES-256:rounds=10000:salt="
        + escape(b64(SALT))
    )
    key_safe = (
        "vmware:key/list/(pair/(phrase/D//KWc0eFUo%3d/"
        + escape(pair)
        + ",HMAC%2dSHA%2d1,"
        + escape(b64(CIPHERDATA))
        + "))"
    )
    with open(os.path.join(here, "sample.vmx"), "w") as handle:
        handle.write('displayName = "fixture"\n')
        handle.write(f'encryption.keySafe = "{key_safe}"\n')
    with open(os.path.join(here, "sample.hash"), "w") as handle:
        handle.write(
            "$vmx$0$10000$" + SALT.hex() + "$" + CIPHERDATA[:32].hex() + "\n"
        )
    with open(os.path.join(here, "sample.john"), "w") as handle:
        handle.write(
            "$vmx$1$0$0$10000$" + SALT.hex() + "$" + CIPHERDATA.hex() + "\n"
        )


if __name__ == "__main__":
    main()
