-- ADR-0120. A separately initialized local floor for one pinned log.
CREATE TABLE prudent_checkpoint (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    log_id BLOB NOT NULL CHECK (length(log_id) = 32),
    note BLOB NOT NULL CHECK (length(note) BETWEEN 1 AND 16384),
    observed_at INTEGER NOT NULL CHECK (observed_at >= 0)
) STRICT;

CREATE TABLE prudent_checkpoint_ancestor (
    tree_size BLOB PRIMARY KEY CHECK (length(tree_size) = 8 AND tree_size != X'0000000000000000'),
    root_hash BLOB NOT NULL CHECK (length(root_hash) = 32),
    proof BLOB NOT NULL CHECK (length(proof) BETWEEN 32 AND 2080 AND length(proof) % 32 = 0)
) STRICT, WITHOUT ROWID;
