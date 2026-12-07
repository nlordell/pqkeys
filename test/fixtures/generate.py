#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
"""
Generate the WebAuthn ML-DSA-44 test fixture (test/fixtures/webauthn.json).

Uses OpenSSL (>= 3.5) to derive an ML-DSA-44 key from a fixed seed and to sign a
WebAuthn assertion, and prepare/prepare.py to build the prepared public key.

    python3 test/fixtures/generate.py > test/fixtures/webauthn.json
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "prepare"))

import prepare  # noqa: E402

SEED = bytes(range(32))
CHALLENGE = hashlib.sha256(b"pqkeys").digest()
RP_ID = "safe.global"
ORIGIN = "https://safe.global"
CLIENT_DATA_FIELDS = f'"origin":"{ORIGIN}","crossOrigin":false'
# User present (0x01) and user verified (0x04).
FLAGS = 0x05
SIGN_COUNT = 0


def openssl(*args, stdin=None):
    return subprocess.run(["openssl", *args], input=stdin, capture_output=True, check=True).stdout


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def main():
    with tempfile.TemporaryDirectory() as tmp:
        key = os.path.join(tmp, "key.pem")
        msg = os.path.join(tmp, "msg.bin")
        openssl("genpkey", "-algorithm", "ML-DSA-44", "-pkeyopt", f"hexseed:{SEED.hex()}", "-out", key)
        # The DER SubjectPublicKeyInfo is a 22-byte header followed by the raw 1312-byte key.
        public_key = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-1312:]

        authenticator_data = hashlib.sha256(RP_ID.encode()).digest() + bytes([FLAGS]) + SIGN_COUNT.to_bytes(4, "big")
        client_data_json = (
            f'{{"type":"webauthn.get","challenge":"{b64url(CHALLENGE)}",{CLIENT_DATA_FIELDS}}}'
        ).encode()
        message = authenticator_data + hashlib.sha256(client_data_json).digest()

        with open(msg, "wb") as f:
            f.write(message)
        # Pure ML-DSA-44 over the raw message, with an empty context string.
        signature = openssl(
            "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", msg, "-pkeyopt", "deterministic:1"
        )

    assert len(public_key) == 1312 and len(signature) == 2420
    json.dump(
        {
            "publicKey": "0x" + public_key.hex(),
            "preparedPublicKey": "0x" + prepare.build(public_key).hex(),
            "rpId": RP_ID,
            "origin": ORIGIN,
            "challenge": "0x" + CHALLENGE.hex(),
            "authenticatorData": "0x" + authenticator_data.hex(),
            "clientDataFields": CLIENT_DATA_FIELDS,
            "clientDataJson": client_data_json.decode(),
            "signature": "0x" + signature.hex(),
        },
        sys.stdout,
        indent=2,
    )
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
