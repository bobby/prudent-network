"""Generate public synthetic RFC 10049 witnesses using OpenSSL Ed25519."""

import hashlib
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

OUTPUT = Path(__file__).resolve().parent
MIDPOINT = 1_700_500_000


def u32(number):
    return struct.pack("<I", number)


def u64(number):
    return struct.pack("<Q", number)


def hash32(*parts):
    return hashlib.sha512(b"".join(parts)).digest()[:32]


def message(fields):
    tags = sorted((name.encode().ljust(4, b"\0") for name in fields), key=lambda tag: tag[::-1])
    values = []
    offsets = []
    position = 0
    for tag in tags:
        offsets.append(u32(position))
        value = fields[tag.rstrip(b"\0").decode()]
        values.append(value)
        position += len(value)
    return b"".join([u32(len(tags)), *offsets[1:], *tags, *values])


def packet(payload):
    return b"ROUGHTIM" + u32(len(payload)) + payload


def make_key(directory, name, seed):
    private = directory / name
    private.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + bytes([seed]) * 32)
    public_der = subprocess.check_output(
        ["openssl", "pkey", "-inform", "DER", "-in", str(private), "-pubout", "-outform", "DER"]
    )
    assert public_der[:12] == bytes.fromhex("302a300506032b6570032100")
    return private, public_der[12:]


def sign(directory, key, context, wire):
    input_file = directory / "signing-input"
    input_file.write_bytes(context + b"\0" + wire)
    return subprocess.check_output(
        ["openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", str(key), "-in", str(input_file)]
    )


def main():
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        server_key, public = make_key(directory, "server.der", 0x61)
        delegate_key, delegate = make_key(directory, "delegate.der", 0x62)
        nonce = bytes([0x73]) * 32

        def make_request(public_key, challenge):
            fields = {"VER": u32(1), "SRV": hash32(b"\xff", public_key),
                      "NONC": challenge, "TYPE": u32(0), "ZZZZ": b""}
            fields["ZZZZ"] = bytes(1024 - len(message(fields)))
            return packet(message(fields))

        request = make_request(public, nonce)
        leaf = hash32(b"\0", request)

        def response(root, path=b"", index=0, radius=2, midpoint=MIDPOINT,
                     max_time=MIDPOINT + 10, authority=server_key, challenge=nonce):
            delegation = message({"PUBK": delegate, "MINT": u64(MIDPOINT - 10), "MAXT": u64(max_time)})
            certificate = message({
                "DELE": delegation,
                "SIG": sign(directory, authority, b"Roughtime v1 delegation signature", delegation),
            })
            reply = message({
                "VER": u32(1),
                "RADI": u32(radius),
                "MIDP": u64(midpoint),
                "VERS": u32(1) + u32(2),
                "ROOT": root,
                "EXTR": b"test",
            })
            return packet(message({
                "SIG": sign(directory, delegate_key, b"Roughtime v1 response signature", reply),
                "NONC": challenge,
                "TYPE": u32(1),
                "PATH": path,
                "SREP": reply,
                "CERT": certificate,
                "INDX": u32(index),
            }))

        neighbor = hash32(b"synthetic adjacent leaf")
        subtree = hash32(b"synthetic adjacent subtree")
        branch = hash32(b"\x01", subtree, hash32(b"\x01", leaf, neighbor))
        fixtures = {
            "server-key.bin": public,
            "request.bin": request,
            "single-leaf.bin": response(leaf),
            "two-level-path.bin": response(branch, neighbor + subtree, index=2),
            "unused-index-bits.bin": response(branch, neighbor + subtree, index=6),
            "expired-delegation.bin": response(leaf, max_time=MIDPOINT - 1),
            "zero-radius.bin": response(leaf, radius=0),
            "unrepresentable-time.bin": response(leaf, midpoint=2**64 - 1, max_time=2**64 - 1),
        }
        servers = [(server_key, public)] + [
            make_key(directory, f"server-{i}.der", 0x64 + i) for i in range(2)
        ]

        def chain(offsets):
            previous = b""
            responses = []
            for i, offset in enumerate(offsets):
                entropy = bytes([0x73 + i]) * 32
                challenge = hash32(previous, entropy) if previous else entropy
                authority, public_key = servers[i % len(servers)]
                leaf = hash32(b"\0", make_request(public_key, challenge))
                previous = response(leaf, midpoint=MIDPOINT + offset,
                                    authority=authority, challenge=challenge)
                responses.append(previous)
            return b"".join(responses)

        fixtures["chain-keys.bin"] = b"".join(key for _, key in servers)
        fixtures["chain.bin"] = chain([0, 0, 1, 0, 1, 1])
        fixtures["contradictory-chain.bin"] = chain([0, -3, -5])
        for name, data in fixtures.items():
            (OUTPUT / name).write_bytes(data)


if __name__ == "__main__":
    main()
