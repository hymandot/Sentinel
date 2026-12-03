# HTTP API

Start `sentinel serve` with the same `--db` path as the analyzer. The dashboard and API share one origin. The default listener is `127.0.0.1:8080` and checks that request hosts identify a loopback address. A non-loopback binding requires `--expose`. A deployment serving remote users should enforce authentication and TLS at its proxy.

## Endpoints

| Method and path | Response |
| --- | --- |
| `GET /api/health` | `{"status":"ok"}` when SQLite is reachable. |
| `GET /api/metrics` | Most recent run and counters, or `null` on an empty database. Use `run_id` to select a particular run. |
| `GET /api/runs` | Page of runs, newest first. |
| `GET /api/runs/{id}` | One run and its counters. |
| `GET /api/alerts` | Page of alerts, newest first, including score, severity, evidence, and incident IDs. |
| `GET /api/incidents` | Page of incidents, newest first, including interval, signal types, and correlated score. |
| `GET /api/export/json` | A streamed JSON array of matching alerts. |
| `GET /api/export/csv` | A streamed CSV attachment with a header. The evidence column contains a JSON object. |
| `GET /api/stream` | A server-sent event stream for database updates. |

List endpoints return `items` and `next_before`. Pass the returned cursor as `before` for the next page. An exhausted list returns a null cursor. List requests default to 50 records and accept `limit` values between 1 and 200. Alerts and incidents accept inclusive `min_score` and `max_score` in the range 0–100 and a `run_id`. Alert queries and exports also accept `incident_id`. Exports page through all matching rows below their initial high-water ID. Concurrent purging can remove rows from an ongoing export.

A run's `started_at` and `ended_at` are UTC Unix seconds. Alert `time_ns` and incident `first_ns` and `last_ns` are Unix nanoseconds based on the analysis clock. A zero `time_ns` can represent evidence with no capture timestamp or a timestamp at the Unix epoch. IDs establish ingestion order within each table.

The event stream sends an initial `update` event and sends a new revision after committed changes. Refetch the relevant JSON endpoint when a revision arrives. Intermediate revisions can be coalesced, and clients receive keep-alives when the database is quiet. Sentinel supports at most sixteen event streams and four exports concurrently per server process. Excess requests receive HTTP 429.

```sh
curl -fsS 'http://127.0.0.1:8080/api/alerts?run_id=1&min_score=65&limit=25'
curl -N 'http://127.0.0.1:8080/api/stream'
curl -fsS 'http://127.0.0.1:8080/api/export/csv?incident_id=1' > incident-alerts.csv
```
