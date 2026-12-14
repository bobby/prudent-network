# Classical C2SP checkpoint witnesses

All keys, seeds, signatures and roots are public synthetic test data. These are
format witnesses, not actual log entries or deployment keys.

`go-witnesses.json` comes from `dev/format-oracle` using Go's standard Ed25519
and golang.org/x/mod/sumdb/note v0.44.0. `rust-witnesses.json` comes from the
production C2SP dependencies and `PinnedContentLog` via
`cargo run -p prudent-admission --example gen-checkpoint-witness`. Reciprocal
positive inputs produce byte-identical notes, verifier keys and full log IDs.

The 28 Go cases cover base64 `+` delimiters, exact key/name/hint binding, a
wrong full key with a spoofed hint, 16/100/101 signatures, duplicate known and
unknown signers, opaque metadata, malformed framing, canonical body fields and
resource boundaries. Rust tests exercise production pinning/verification and
preservation of caller-selected observation time.

`want_go_note` records the Go **generic note** signature oracle's expected
result. `want_checkpoint` records Prudent's bounded **checkpoint** profile.
Generic signed-note parsing does not enforce checkpoint body semantics,
Prudent's input budgets, lowercase vkey hints or the checkpoint rule prohibiting
duplicate signer pairs. These deliberate distinctions are tested, not hidden by
claiming that the generic oracle rejects every profile violation. `want_pin`
separately records configuration validation.

The Go reference checkpoint implementation checks both sets through its
pinned profile and uses verified checkpoints for Site root transitions.
Its additional continuity tests compare append-only proofs with the Go
log oracle and exercise replay and floor restoration. The HTTPS tile fixture
uses the Go log oracle to construct the hash tiles for an append-only advance.
The protected Go store exercises HTTPS refresh, restart, concurrent
predecessor checks, and rejection of older restored state against an
independently retained floor. Go retains up to 32 historical checkpoints.
It verifies their links to the retained head before using an old reference
for a Site root proof. Complete v1 conformance remains open (#74).
[C2SP tiled transparency logs](https://c2sp.org/tlog-tiles@v1.0.0)

The recovery fingerprint witness `history-fingerprint.sha256` comes from
the Go production store and is checked by the Rust production store. Both
tests separately sign the three checkpoints using the public synthetic
Ed25519 seed consisting of 32 copies of byte `0x71`, with
`checkpoint.example/log` as the signing name and log origin. The tree has
entries `a`, `b`, and `c` observed at sizes 1, 2, and 3 starting at
1,700,000,000 seconds and advancing one second per size. Both tests preserve
the two verified consistency links in the final history. ADR-0165 specifies
the digest encoding.

`https-history-fingerprint.sha256` compares the production checkpoint history
after pinned HTTPS refresh. Both tests independently build a log of
four-byte big-endian leaf numbers, starting at zero. They use the same
public `0x71` seed and `checkpoint.test/log` for the signer and origin.
The store starts at size 1, observed at 1,000 seconds, and commits size
513 at 2,000 seconds. The Go producer uses `golang.org/x/mod/sumdb/tlog`
to build the C2SP hash tiles.

Both stores preserve the original history after receiving a corrupt tile,
fall back to a full tile when a partial tile is missing, and keep the first
observation time when the head is unchanged. Both prove a size-2 receipt
against the size-513 head without persisting the receipt's proof, and reject
a conflicting receipt or a time interval reaching the head's expiry. A
complete restore matches the shared fingerprint. A head-only restore has
the same signed head and time but fails comparison because it omits the
size-1 consistency link.

Regenerate with:

```sh
go -C crates/reference-impl-go test -mod=readonly ./transparency \
  -run '^TestHTTPSCheckpointRecoveryCorpus$' -count=1 -args -regenerate-https-checkpoint
```
