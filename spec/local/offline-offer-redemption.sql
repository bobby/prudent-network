CREATE TABLE prudent_offline_claims (
    sequence INTEGER PRIMARY KEY CHECK (sequence BETWEEN 1 AND 262144),
    claim BLOB NOT NULL UNIQUE CHECK (length(claim) = 32)
) STRICT;
CREATE TABLE prudent_offline_store (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    store_id BLOB NOT NULL CHECK (length(store_id) = 32)
) STRICT;
