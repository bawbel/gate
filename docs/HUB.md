# bawbel-hub

Self-hosted fleet manager for teams running more than one gate. Push-only by design:
the hub never connects to a gate. The hub side below is implemented. The gate-side push
client (`ingest/client.py`) is not wired into `serve`, so gates do not send records yet.

Also not implemented: per-gate identity and TLS. Ingest authenticates with the hub's
shared admin token (the one `hub serve` prints at startup), `gate_id` is taken from the
request path, and `hub serve` listens on plain HTTP. DESIGN.md 14.3 specifies a per-gate
mTLS client certificate. Enrollment tokens are single-use but do not expire. `enroll`
returns a `gate_id` and the gate keeps nothing from it, so ingest accepts a `gate_id` that
enrollment never issued.

- Ingest service (`POST /v1/gates/{gate_id}/records`): verifies the hash chain per
  session and stores records idempotently by `(gate_id, session_id, seq)`. A batch
  with a broken chain is rejected with HTTP 409 `chain_mismatch`; nothing from it is
  stored. A gate's own audit file is rejected once it holds a second session: the gate's
  writer chains records across sessions, and the hub verifies each session from the
  genesis value, so the first record of the second session gets that 409
  ([#159](https://github.com/bawbel/gate/issues/159)). A file with one session is accepted.
- Fleet state store: SQLite, fully rebuildable from raw records.
- Single-use enrollment tokens: `bawbel-gate hub token new`, then
  `bawbel-gate enroll --hub URL --token TOKEN`.
- Fleet posture API: `GET /v1/fleet/state` returns per-gate allow/approve/deny
  counts, trifecta trips, and drift events.
