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
