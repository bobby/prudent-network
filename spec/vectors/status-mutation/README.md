# Logged status mutation witness

The synthetic event revokes index 42 of bucket 0, at Site sequence 7 and
time `1750000000000` ms. The issuer is `did:web:issuer.example` and its
test keyset is derived from byte `0x69` repeated 32 times. The catalogue ID is
32 bytes of `0xc1`. The commitment uses
opening `0x31` and anchor entropy `0x32`, each repeated 32 times. The
synthetic C2SP log origin and key name are `rekor.example/status-mutation`.
Its separate Ed25519 test seed is byte `0xe1` repeated 32 times.

The Rust `content_transparency` test prepares the event through the issuer,
submits it to the in-memory log, signs the resulting checkpoint, and compares
both `logged.cbor` and `checkpoint.note` byte for byte. The Go witness
independently encodes the claim, signs it, reconstructs the commitment and
tree, and compares the complete bundle to `logged.cbor`. It authenticates
`checkpoint.note` with the independently derived public key before verifying
the receipt.

Verification checks the pinned Site and catalogue, time window and content-bound receipt.
Consumers separately enforce sequence continuity and the applicable bucket
policy before applying an event. The witness does not supply a running feed.
