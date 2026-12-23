# audit-tamper fixtures

One valid audit log and seven altered copies of it, for trying `bawbel-gate audit verify` on a
log that has been changed. The data is synthetic: nine records in two sessions, written with the
gate's own `AuditWriter` by `generate.py`. No gate session produced it.

```bash
bawbel-gate audit verify tests/fixtures/audit-tamper/edited-record.jsonl
```

Records are numbered by `seq`. Session `s1` is records 1 to 5 and session `s2` is records 6 to
9. Record 3 is a denied call (`create_pull_request`, reason `no_grant`). Records 5 and 9 are
`SESSION_END`.

## Results

| File | What changed | Exit | First line printed | Why |
|---|---|---|---|---|
| `valid.jsonl` | Nothing. | 0 | `ok: 9 records, chain intact` | Each record names the hash of the record before it, and each hash matches its record. |
| `edited-record.jsonl` | `deny` is edited to `allow` in record 3. Its hash is left as it was. | 1 | `FAIL: seq 3: hash mismatch` | The hash stored in record 3 is not the hash of the edited record. |
| `removed-middle-record.jsonl` | Record 3 is removed. | 1 | `FAIL: seq 4: prev mismatch` | Record 4 names the hash of record 3, and the line before it is now record 2. |
| `swapped-records.jsonl` | Records 2 and 3 change places. | 1 | `FAIL: seq 3: prev mismatch` | The second line is now record 3, and it names the hash of record 2, not of record 1. |
| `cut-off-end.jsonl` | The last two records are removed. | 0 | `ok: 7 records, chain intact` | A record names the record before it, never the one after it. A file that stops early is a shorter chain that is still valid. |
| `emptied.jsonl` | The file holds no bytes. | 0 | `ok: 0 records, chain intact` | With no records there is no link to check. `audit verify` reports zero records and exits 0. |
| `rewritten.jsonl` | Record 3 says `allow`, and every hash from record 3 on is recomputed. Records 1 and 2 are as they were. | 0 | `ok: 9 records, chain intact` | The chain uses no key. Whoever can write the file can compute every hash, so the rewritten file is a valid chain. |
| `rolled-back.jsonl` | The first five records: the log as it was when session `s1` ended. | 0 | `ok: 5 records, chain intact` | The same as `cut-off-end.jsonl`, except that this file ends at a `SESSION_END`, so it reads as a log whose last session closed normally. |

Exit 1 prints the first line on stderr, with the two hashes that disagree after a `prev
mismatch`. Exit 0 prints it on stdout.

## Four are not detected

Four of the seven altered files are not detected. `audit verify` exits 0 on each of them:
`cut-off-end.jsonl`, `emptied.jsonl`, `rewritten.jsonl` and `rolled-back.jsonl`. It reports the
file as intact because the file is a valid chain. Nothing in the file says that records are
missing or that it was rewritten.

Each of the four changes the head, the hash of the last record. The emptied file has none. A
head of `valid.jsonl` that was recorded outside the log, where the party who can write the log
cannot rewrite it, is absent from each of the four: the README comparison
`grep -Fc '"hash":"<head>"' FILE` counts 0 on each of them. How to record a head and compare it
is in the section "Verifying a log you did not write" of the
[README](https://github.com/bawbel/gate#verifying-a-log-you-did-not-write).

A record cut off in the middle of a line is detected, and it is not one of these files:
`tests/test_audit_third_party_verify.py` pins it.

## Regenerate

```bash
python3 tests/fixtures/audit-tamper/generate.py
```

Run it from the root of the repository, with the package installed. Every timestamp, session id
and digest in the log is a constant, so each run writes the same bytes, with LF line endings on
every platform. A copy of a file with CRLF line endings, which a checkout on Windows can make,
gets the same exit code and first line. `tests/test_audit_tamper_fixtures.py` regenerates the
files, compares them with the files in this directory, runs `audit verify` on each file, and
checks the exit code and the first line printed against the table above.
