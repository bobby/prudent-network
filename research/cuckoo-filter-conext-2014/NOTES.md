# Cuckoo Filter — Practically Better Than Bloom (Fan, Andersen, Kaminsky, Mitzenmacher; CoNEXT 2014)

Introduces the cuckoo filter, a Bloom-filter alternative supporting deletion, better space efficiency at moderate false-positive rates, and lower per-lookup memory accesses. Supports Prudent `MESH_ROUTING.md §3.3`, where each node maintains a cuckoo filter over its recently observed message IDs / route announcements so neighbour gossip can compactly summarise "what I already have" without per-item state. Foundational paper, stable citation.
