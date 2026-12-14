# Federation publication conformance

The Rust-produced Admission carrier supplies the exact hybrid-signed member,
three links, and Federation Group. The Go producer binds those signed claims to
one C2SP checkpoint using the pinned Go transparency log implementation. It also
produces the signed status seeds and the populated and empty Site bundles.
Every key, DID, and credential in the corpus is synthetic.

Rust and Go authenticate the same checkpoint note against the same independently
provisioned fixture observation, then verify membership, the complete path, and
its current status. The Go test serves the locked bundles over loopback HTTPS.
The Rust test supplies the same bytes through the discovery source interface
and reproduces the canonical encoding of the carriers, bundles, and status
envelopes. Rust's separate loopback tests exercise the HTTPS transport.

The decisions run in order against one publication cache. They compare the
granted scopes and actual bundle requests for a live path, a mixed path during
a Site outage, an entirely cached path, removal, restoration, cache expiry,
and status expiry before a network request.

Regenerate from a clean checkout with:

```sh
go -C crates/reference-impl-go test -mod=readonly ./credentials \
  -run '^TestFederationPublicationCorpus$' -count=1 \
  -args -regenerate-federation-publication
```
