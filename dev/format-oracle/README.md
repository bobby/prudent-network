# Independent Go format oracle

Pinned Go 1.27.5 and golang.org/x/mod v0.44.0. Offline verification uses Go's
standard crypto/x509 and Ed25519 plus the upstream sumdb/note implementation;
there are no Prudent Rust crypto calls, network log submissions or production
key imports. Inputs and generation seeds are public synthetic fixtures only.

From this directory:

```sh
go run -mod=readonly . check-checkpoints ../../spec/vectors/checkpoint
go run -mod=readonly . check-keyfiles ../../spec/vectors/keyfile
go run -mod=readonly . generate-checkpoints ../../spec/vectors/checkpoint
go run -mod=readonly . generate-keyfiles ../../spec/vectors/keyfile
```

See the fixture READMEs for the distinction between the generic-note oracle and
the bounded checkpoint profile, and for the classical-only PKCS#8 scope. This
tool does not replace the full Go credential implementation or its freeze gate.
