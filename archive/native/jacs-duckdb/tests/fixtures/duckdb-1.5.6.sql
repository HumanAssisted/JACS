CREATE TABLE jacs_document (
    jacs_id VARCHAR NOT NULL,
    jacs_version VARCHAR NOT NULL,
    agent_id VARCHAR,
    jacs_type VARCHAR NOT NULL,
    raw_contents VARCHAR NOT NULL,
    file_contents VARCHAR NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    tombstoned INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (jacs_id, jacs_version)
);
INSERT INTO jacs_document VALUES (
    'duckdb-1.5.6', 'v1', NULL, 'config',
    '{"jacsId":"duckdb-1.5.6","jacsVersion":"v1","jacsType":"config","jacsLevel":"raw","data":"pre-upgrade fixture"}',
    '{"jacsId":"duckdb-1.5.6","jacsVersion":"v1","jacsType":"config","jacsLevel":"raw","data":"pre-upgrade fixture"}',
    TIMESTAMP '2000-01-01 00:00:00', 0
);
CHECKPOINT;
