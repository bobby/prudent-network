-- ADR-0120. A separately initialized local floor for one pinned log.
CREATE TABLE prudent_checkpoint (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    log_id BLOB NOT NULL CHECK (length(log_id) = 32),
    note BLOB NOT NULL CHECK (length(note) BETWEEN 1 AND 16384),
    observed_at INTEGER NOT NULL CHECK (observed_at >= 0)
) STRICT;
