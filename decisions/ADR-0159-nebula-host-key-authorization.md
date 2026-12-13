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

For a planned rotation, an operator verifies the replacement through
the approved enrollment and then retires the old key using a verified
issued certificate fingerprint. The inventory records retirement under
the exact subject and host public key stored for that fingerprint. It
adds all recorded certificates for that pair to the existing signed
blocklist and refuses new issuance for the pair. Retirement is
idempotent and survives restore checks against a separately retained
inventory. A verified historical certificate import for the retired
key enters the blocklist without authorizing new access. Only the
separate device-wide withdrawal applies to all of the device's host keys.

The inventory schema changes because earlier pre-release rows did not
retain host keys. Reprovision the new schema after retiring the earlier
deployment's CA trust. Receiver snapshots keep the same wire shape.

The pilot inventory is initialized with its deployment ID. Every command
checks that ID, including backup and recovery. Issuance manifests and
withdrawal markers carry the same deployment ID. An issuance command
rejects a foreign manifest. Spool processing excludes foreign markers
with the other invalid entries. The publisher checks the inventory
scope before reconciling records and before consuming the spool or
signing a snapshot. The same guard applies when reconciliation is disabled.
