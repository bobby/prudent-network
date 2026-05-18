# W3C Bitstring Status List

Defines a compact, privacy-preserving revocation/suspension mechanism for verifiable credentials: status is a single bit at a known offset in a gzipped bitstring served at a stable URL, so a verifier can check N credentials with one fetch and the issuer can't tell which one is being checked. Supports Prudent `ADMISSION.md §3.3`, where admission grant revocation is published as a bitstring status list so offline-replica verifiers can reconcile state cheaply. Stable W3C Recommendation track.
