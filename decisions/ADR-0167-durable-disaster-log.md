# ADR-0167 — Durable disaster round log

**Status:** Accepted

A Site can persist one disaster round in a protected SQLite store. Provision the
store explicitly for the Site DID, full root key set and round ID before opening
the round. The log uses the same protected path and SQLite durability
settings as status history. The store holds the complete original COSE_Sign1
records in order. A write locks the current head in an immediate transaction,
validates the candidate record and commits before reporting its sequence.
Issuance IDs and remaining capacity are reconstructed from the signed records.
A closed round remains available for private reconciliation.

On restart, the caller supplies a record count and fingerprint retained
independently of the database backup. The fingerprint is SHA-256 over
`prudent-disaster-log-recovery-v1\0`, the root key thumbprint, the eight-byte
round ID, the Site DID preceded by its eight-byte big-endian byte length,
and the original COSE_Sign1 bytes of each record, each preceded by its
eight-byte big-endian byte length. The store validates this exact prefix and
authenticates every record, including any suffix. An empty floor is for
initial provisioning. A floor can only detect loss or replacement through the
last independently recorded prefix. The operating procedure must retain new
floors outside the database backup to extend that protection.

When reconciling a received batch, the auditor selects the expected round
and a nonempty retained prefix for the pinned Site. Both the private
inclusion receipt and the full signed round must verify. The batch must
contain the same original signed records through the retained count, even
when a different history also has a valid receipt. The round's close must
have occurred at the earliest bound of the decision interval, and the
original checkpoint deadline must follow the latest bound. The caller can
retain the returned full floor after success. An exact replay yields the
same floor. A conflict leaves the retained floor in force and requires
operator review before changing it.

The log holds private membership information. Operators keep it on the
protected local filesystem and share complete records only with authorized
auditors. Clock continuity, Site authorization to activate a disaster round and
remote membership reconciliation are governed separately.
