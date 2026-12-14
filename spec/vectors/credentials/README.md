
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
