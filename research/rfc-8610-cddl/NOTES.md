# RFC 8610 — Concise Data Definition Language (CDDL)

Defines CDDL, the schema language for CBOR (and JSON-compatible structures). Supports Prudent `ROADMAP.md §3` as the schema substrate for all wire-format definitions — each Prudent payload type ships with a `.cddl` that gates encoder/decoder generation and conformance tests. Stable RFC; pair with RFC 9165 (CDDL control operators) when extension operators are needed.
