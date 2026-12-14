
## Durable offline offer claim

`offline-offer-001-claim.sha256` records the claim digest for the signed
`positive/offline-offer-001.cbor` offer. Both tests compare the digest actually
committed to their local stores, then exercise replay refusal after restart.
The digest can be reproduced independently with:

```python
import hashlib

claim = b"did:web:site-a.example" + bytes([0xF0]) * 16
prefix = b"prudent-offline-offer-claim-v1\0" + len(claim).to_bytes(4, "big")
print(hashlib.sha256(prefix + claim).hexdigest())
```

The shared `offline-offer-recovery.sha256` witness covers the protected
store with ID `0xb3` repeated 32 times after redeeming
`offline-offer-001.cbor` and `offline-offer-002.cbor`. Both implementations
compare the exact claim history across supervised restore, rejecting an
older restore and a different restore with the same count. The verified
restore preserves both spent offers. Bounded time controls new redemption
and a claim survives loss of trusted time after commit. See ADR-0140 for
the digest encoding.

Regenerate with:

```sh
go -C crates/reference-impl-go test -mod=readonly ./credentials \
  -run '^TestOfflineOfferSupervisedRecoveryCorpus$' -count=1 -args -regenerate-offline-offer-recovery
```
