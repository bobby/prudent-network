# draft-mcnally-deterministic-cbor (rev -17)

Individual-submission draft (Wolf McNally) specifying dCBOR, a deterministic CBOR encoding profile stricter than RFC 8949 §4.2.1 — it forbids ambiguous representations (e.g., float/int crossovers, indefinite-length items, non-canonical maps) so every value has exactly one valid encoding. Supports Prudent `PROTOCOLS.md §2`, where dCBOR is the binding profile for any payload that must be hashed or signed (admission credentials, mesh announces). Treat as stable shape with possible IETF re-homing.
