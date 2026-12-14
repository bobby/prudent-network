# DID discovery JSON profile

The Site A document exercises the six Admission service lookups and their
first-match ordering, optional method fields, relationship references, and an
extension. Its public key strings are placeholders for the parser.

Rust and Go reject the shared malformed documents for duplicate names
(including escaped names and nested extension names), positional service entries,
null service arrays or relationship entries, incorrect field casing, and invalid
Unicode. The tests also cover the byte and nesting limits. The adjacent
`did-document-signature` corpus checks the signed exact-body bytes separately.
