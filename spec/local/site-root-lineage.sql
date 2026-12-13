-- Prudent Site authority lineage, local schema 1.
CREATE TABLE root_lineage_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    genesis BLOB NOT NULL CHECK (length(genesis) = 32),
    time_floor BLOB NOT NULL CHECK (length(time_floor) = 8),
    conflict BLOB CHECK (conflict IS NULL OR length(conflict) = 32)
) STRICT;
CREATE TABLE root_lineage_events (
    position INTEGER PRIMARY KEY CHECK (position BETWEEN 1 AND 1024),
    claim BLOB NOT NULL CHECK (length(claim) BETWEEN 1 AND 4096)
) STRICT;
