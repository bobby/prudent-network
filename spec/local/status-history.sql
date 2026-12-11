-- ADR-0102. CBOR bodies are validated against local/status-history.cddl.
-- Initialization only; normal open never executes CREATE or migration SQL.
CREATE TABLE prudent_status_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    body BLOB NOT NULL CHECK (length(body) <= 4096)
) STRICT;
CREATE TABLE prudent_status_buckets (
    identity BLOB PRIMARY KEY CHECK (length(identity) <= 1024),
    observation BLOB NOT NULL CHECK (length(observation) <= 102400)
) STRICT, WITHOUT ROWID;
