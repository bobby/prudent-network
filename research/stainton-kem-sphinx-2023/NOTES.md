# Post Quantum Sphinx — Stainton (IACR ePrint 2023/1960)

Describes two PQ Sphinx variants: a straightforward CSIDH/CTIDH drop-in, and the so-called "KEM Sphinx" that swaps the per-hop DH primitive for a KEM in exchange for ~2× throughput at the cost of much larger headers. Cited in Prudent `MESH_ROUTING.md §9.4` as the explicit **"do not implement this"** reference — the KEM-Sphinx construction has subsequently been shown to break Sphinx's bitwise unlinkability property (see Outfox paper for the corrected design). Keep for historical / negative-example context.
