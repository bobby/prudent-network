# ADR-0165 — Independent checkpoint history recovery check

Status: Accepted

A protected checkpoint database authenticates its signed head and retained
consistency links. A complete earlier copy can pass those checks under the
same log pin. Operators need a value held independently of the database and
its backup to verify an exact restoration.

The Rust daemon and Go reference store export a SHA-256 fingerprint of the
logical history. The input is the ASCII tag `prudent-checkpoint-history-fingerprint-v1` followed by
a zero byte, the 32-byte configured log ID, the original observation time
as an unsigned 64-bit integer, the note byte length as an unsigned 32-bit
integer, and the original signed note bytes. Append one record for each
retained ancestor, in descending tree-size order, through the end of the
input. A record contains the tree size as an unsigned 64-bit integer, its
32-byte root, the consistency proof length in bytes as an unsigned 32-bit
integer, and the proof bytes. All integers use big-endian encoding.

The head and all included links must authenticate against the configured log
in one read transaction. Even an expired observation can be fingerprinted.
Fingerprinting grants no authority or freshness. Operators capture an
expected value while writes are quiesced and retain it outside the backup's
failure domain. An exact comparison gates the supervised restore. A mismatch
requires investigation. Separate trusted-time, multi-store recovery and
restart checks still apply.
