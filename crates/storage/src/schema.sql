CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mode TEXT NOT NULL CHECK(mode IN ('offline', 'live')),
    status TEXT NOT NULL CHECK(status IN ('running', 'completed', 'failed', 'interrupted')),
    started_at INTEGER NOT NULL,
    ended_at INTEGER,
    metrics TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    first_ns INTEGER NOT NULL,
    last_ns INTEGER NOT NULL,
    alert_count INTEGER NOT NULL,
    signals INTEGER NOT NULL,
    max_alert_score INTEGER NOT NULL,
    score INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS incidents_source ON incidents(run_id, source, last_ns DESC, id DESC);
CREATE INDEX IF NOT EXISTS incidents_run ON incidents(run_id, id DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    score INTEGER NOT NULL,
    data TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS alerts_run ON alerts(run_id, id DESC);
CREATE INDEX IF NOT EXISTS alerts_incident ON alerts(incident_id, id DESC);
CREATE INDEX IF NOT EXISTS runs_retention ON runs(ended_at);

CREATE TABLE IF NOT EXISTS metadata (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    revision INTEGER NOT NULL
) STRICT;

INSERT INTO metadata (id, revision) VALUES (1, 0) ON CONFLICT DO NOTHING;
PRAGMA user_version = 1;
