CREATE TABLE prudent_disaster_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    site TEXT NOT NULL,
    root_thumbprint BLOB NOT NULL CHECK (length(root_thumbprint) = 32),
    round_id BLOB NOT NULL CHECK (length(round_id) = 8),
    deployment_binding BLOB NOT NULL CHECK (length(deployment_binding) IN (0, 133))
) STRICT;
CREATE TABLE prudent_disaster_records (
    sequence INTEGER PRIMARY KEY CHECK (sequence >= 0 AND sequence < 160),
    envelope BLOB NOT NULL CHECK (length(envelope) BETWEEN 1 AND 24832)
) STRICT;
