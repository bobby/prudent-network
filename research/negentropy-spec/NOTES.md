# Negentropy (hoytech/negentropy)

Range-based set reconciliation protocol that, unlike minisketch, doesn't need a pre-agreed estimate of the difference size: it recursively splits the keyspace on a Merkle-like fingerprint until the two parties either match or have to enumerate. Includes the project README plus `docs/negentropy-protocol-v1.md` (the wire-format spec). Supports Prudent `MESH_ROUTING.md §6.2` as the alternative reconciliation engine when the symmetric-difference size is unknown or very large — used in Nostr (NIP-77) and a candidate for Prudent's higher-volume gossip channels.
