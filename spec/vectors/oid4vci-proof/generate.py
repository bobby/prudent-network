"""Regenerate public OID4VCI challenge fixtures with OpenSSL Ed25519."""

import hashlib
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
TAG = b"prudent-oid4vci-pop-v1\0"
PROTECTED = b"\xa2\x01\x32\x03\x78\x18application/octet-stream"
ISSUER = b"did:web:site.example"
NONCE = b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"


def text_field(value):
    return struct.pack(">I", len(value)) + value


def bstr(value):
    length = len(value)
    if length < 24:
        return bytes([0x40 | length]) + value
    if length <= 255:
        return bytes([0x58, length]) + value
    return b"\x59" + struct.pack(">H", length) + value


def sign(work, key, payload, purpose=b"oid4vci-proof", binding=b""):
    aad = b"prudent-cose-v1\0" + struct.pack(">Q", len(purpose)) + purpose
    aad += struct.pack(">Q", len(binding)) + binding
    structure = b"\x84\x6aSignature1" + bstr(PROTECTED) + bstr(aad) + bstr(payload)
    (work / "structure").write_bytes(structure)
    signature = subprocess.check_output([
        "openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", str(key),
        "-in", str(work / "structure"),
    ])
    assert len(signature) == 64
    return b"\x84" + bstr(PROTECTED) + b"\xa0" + bstr(payload) + bstr(signature)


def main():
    with TemporaryDirectory() as temporary:
        work = Path(temporary)
        key = work / "fixture.der"
        # RFC 8410 PrivateKeyInfo containing only the public fixture seed.
        key.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + bytes([0x51]) * 32)
        valid_payload = TAG + text_field(NONCE) + text_field(ISSUER)
        valid = sign(work, key, valid_payload)
        wide = sign(work, key, TAG + text_field("é".encode() * 2048) + text_field(ISSUER))
        binding = bytes([0x21]) * 32 + bytes([0x47]) * 32
        binding += hashlib.sha256(b"https://site.example/enroll/").digest()
        vectors = {
            "challenge.cbor": valid,
            "deployment-challenge.cbor": sign(work, key, valid_payload, binding=binding),
            "utf8-byte-boundary.cbor": wide,
            "wrong-purpose.cbor": sign(work, key, valid_payload, b"reaffirmation-challenge"),
            "wrong-tag.cbor": sign(work, key, b"other-oid4vci-pop-v1\0" + text_field(NONCE) + text_field(ISSUER)),
            "trailing-field.cbor": sign(work, key, valid_payload + text_field(b"extra")),
            "noncanonical-array.cbor": b"\x98\x04" + valid[1:],
        }
        for name, value in vectors.items():
            (ROOT / name).write_bytes(value)


if __name__ == "__main__":
    main()
