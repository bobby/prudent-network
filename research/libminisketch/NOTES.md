# libminisketch (sipa/minisketch)

Pieter Wuille's reference C implementation of PinSketch-based set reconciliation over GF(2^n): two parties exchange `O(d)` bytes (where `d` is the symmetric difference size) to enumerate all elements one side has and the other lacks. Supports Prudent `MESH_ROUTING.md §6.2` as the algorithmic substrate beneath BIP-330 Erlay and the analogous Prudent mesh-gossip reconciler. Production-quality library used by Bitcoin Core; the README is the canonical algorithmic + API reference.
