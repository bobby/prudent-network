# ADR-0159 — Authorize a dedicated Nebula host key

**Status:** Accepted for implementation

**Related:** #61, #62, #71, ADR-0142, ADR-0156, ADR-0157. L1, L4, L7, L9, L12, L15, L25.

A Nebula endpoint generates a separate X25519 host key for the
deployment using the upstream key generator. It keeps the private key
on that endpoint. The admitted Prudent device authorizes the public key
with both of its member signing keys. The issuer verifies this
authorization alongside the witnessed full device thumbprint, current
signed membership, status and applicable role before writing a manifest.

Use the standard hybrid COSE_Sign profile under the purpose
`nebula-host-key`. Its deterministic CBOR payload is one 32-byte byte
string. Its external binding concatenates the configured 32-byte
deployment ID and the full 32-byte thumbprint of the admitted device.
The issuer obtains both expected values through its ordinary enrollment
operation. A zero host key or the membership bundle's own X25519 key is
rejected. The endpoint still proves possession of the host private
key during the Nebula handshake.

A key authorization can accompany a renewal for the same host key and
device within its deployment. Every issuance independently requires
current membership and remains subject to its signed time limits.
The deployment-scoped certificate name continues to identify the member
device for withdrawal. Renewed and overlapping certificates, including
certificates with different authorized host keys, use that same name.
Keep a separate private inventory and enrollment record directory for
each deployment.

Generating distinct host keys reduces the direct public-key correlation
between the admission plane and the pilot transport. Reusing those keys
between deployments, presenting the same admission keyset, or observing
the same network endpoints can still link activity. The authorization
carries no human identity and leaves the operator's witnessed enrollment
and participant-directed SimpleX verification in force.
