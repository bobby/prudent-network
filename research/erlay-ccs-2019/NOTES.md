# Erlay — Bandwidth-Efficient Transaction Relay for Bitcoin (Naumenko et al.; CCS 2019; arXiv 1905.10518)

Combines low-fanout flooding with periodic set-reconciliation (using BCH sketches via minisketch) to drop p2p relay bandwidth by ~40% while preserving propagation latency. Supports Prudent `MESH_ROUTING.md §6.2`, where the same flood + sketch-reconcile pattern is reused for mesh-wide announce/state synchronisation so background gossip cost scales sub-linearly with neighbours. Read alongside BIP-330, libminisketch, and the negentropy spec for the implementation surface.
