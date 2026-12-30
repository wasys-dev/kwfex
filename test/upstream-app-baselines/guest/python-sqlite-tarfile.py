# SPDX-License-Identifier: MIT
import hashlib
import pathlib
import sqlite3
import sys
import tarfile
import tempfile
import time

phase = sys.argv[1]
assert phase in ("cold", "warm")
started = time.perf_counter()
root = pathlib.Path(tempfile.mkdtemp(prefix="c3-python-sqlite-tarfile-"))
database = root / "baseline.sqlite"
archive = root / "baseline.tar.gz"
restored = root / "restored.sqlite"
connection = sqlite3.connect(database)
mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()[0]
assert mode.lower() == "wal"
connection.execute("PRAGMA synchronous=FULL")
connection.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY, bucket INTEGER NOT NULL, value INTEGER NOT NULL)")
rows = [(index, index % 20, index * 17 % 10007) for index in range(2000)]
assert sum(row[2] for row in rows) == 33983000
with connection:
    connection.executemany("INSERT INTO sample(id, bucket, value) VALUES (?, ?, ?)", rows)
connection.execute("CREATE INDEX sample_bucket_value ON sample(bucket, value)")
query_plan = " ".join(row[3] for row in connection.execute(
    "EXPLAIN QUERY PLAN SELECT count(*), sum(value) FROM sample WHERE bucket = 7"
))
assert "sample_bucket_value" in query_plan
actual = connection.execute(
    "SELECT count(*), sum(value) FROM sample WHERE bucket = 7"
).fetchone()
expected_rows = [row for row in rows if row[1] == 7]
assert actual == (100, sum(row[2] for row in expected_rows))
assert connection.execute("SELECT count(*), sum(value) FROM sample").fetchone() == (
    2000, 33983000
)
assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
connection.close()
database_sha = hashlib.sha256(database.read_bytes()).hexdigest()
with tarfile.open(archive, "w:gz", compresslevel=6) as output:
    output.add(database, arcname="baseline.sqlite")
with tarfile.open(archive, "r:gz") as source:
    member = source.getmember("baseline.sqlite")
    extracted = source.extractfile(member)
    assert extracted is not None
    restored.write_bytes(extracted.read())
restored_sha = hashlib.sha256(restored.read_bytes()).hexdigest()
assert restored_sha == database_sha
verification = sqlite3.connect(restored)
assert verification.execute("PRAGMA integrity_check").fetchone() == ("ok",)
verification.close()
output_sha = hashlib.sha256(
    f"{database_sha}\n{actual[0]}\n{actual[1]}\n{mode.lower()}\n".encode()
).hexdigest()
elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
print(
    f"C3_BASELINE_OK workload=python-sqlite-tarfile phase={phase} "
    f"elapsed_ms={elapsed_ms} sha256={output_sha} database_sha256={database_sha} "
    f"rows_total={len(rows)} bucket7_count={len(expected_rows)} "
    f"bucket7_sum={actual[1]} index=used integrity=ok journal=wal"
)
