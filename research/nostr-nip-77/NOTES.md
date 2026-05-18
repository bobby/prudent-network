# Nostr NIP-77 — Negentropy Syncing

Nostr Improvement Proposal specifying how relays use negentropy to reconcile event sets: the message envelope (`NEG-OPEN`, `NEG-MSG`, `NEG-CLOSE`), filter semantics, and timeout rules. Supports Prudent `MESH_ROUTING.md §6.2` as a real-world deployment template for the negentropy protocol over a noisy p2p network — Prudent's mesh-gossip envelope is shaped after NIP-77's framing. Active spec; treat as the canonical "how to actually deploy negentropy".
