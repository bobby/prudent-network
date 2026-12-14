# Federation publication conformance

The Rust-produced Admission carrier supplies the exact hybrid-signed member,
three links, and Federation Group. The Go producer binds those signed claims to
one C2SP checkpoint using the pinned Go transparency log implementation. It also
signs the Capability Delta, a replacement intermediate link, and the baseline,
renewed, and revoked status lists. It produces the populated, replacement, and
empty Site bundles.
Every key, DID, and credential in the corpus is synthetic.

Rust and Go authenticate the same checkpoint note against the same independently
provisioned fixture observation, then verify membership, the complete path, and
its current status. The Go test serves the locked bundles over loopback HTTPS.
The Rust test supplies the same bytes through the discovery source interface
and reproduces the canonical encoding of the carriers, bundles, and status
envelopes. Rust's separate loopback tests exercise the HTTPS transport.

The decisions compare granted scopes and actual bundle requests for a live
path, a mixed path during a Site outage, an entirely cached path, removal,
restoration, cache expiry, and status expiry before a network request. Each
sequence retains its publication cache and signed status history. The capability
sequence checks that a Delta removes a scope and cannot grant a scope outside
the path and Federation Group ceiling. It also checks that renewed status lists
extend the authorization deadline and that the deadline is exclusive.

Independent sequences exercise revocation of the member, each of the three
links, the Group, and the Delta. Each sequence first admits the path, then
rejects the newly revoked dependency before pulling any publication, then
rejects the prior clear status as a rollback. The intermediate Site then
publishes a newly signed link using a fresh slot in the same status bucket.
The replacement restores the path and can be used during a partial outage.
The old link remains revoked.

Regenerate from a clean checkout with:

```sh
go -C crates/reference-impl-go test -mod=readonly ./credentials \
  -run '^TestFederationPublicationCorpus$' -count=1 \
  -args -regenerate-federation-publication
```
