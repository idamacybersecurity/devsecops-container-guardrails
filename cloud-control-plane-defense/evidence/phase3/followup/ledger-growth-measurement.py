import sqlite3, uuid, hashlib, os, tempfile, datetime
from detector import sqs_consumer as m

path = os.path.join(tempfile.mkdtemp(), "ledger.sqlite3")
con = sqlite3.connect(path)
m._prepare_event_ledger(con)
cols = [r[1] for r in con.execute("PRAGMA table_info(processed_events)")]
print("columns:", cols)
now = datetime.datetime.now(datetime.timezone.utc).isoformat()

def row():
    eid = str(uuid.uuid4())
    vals = {
        "event_id": eid,
        "fingerprint": hashlib.sha256(eid.encode()).hexdigest(),
        "processed_at": now,
    }
    return [vals.get(c, "x") for c in cols]

N = 100000
con.executemany(
    "INSERT INTO processed_events (%s) VALUES (%s)"
    % (",".join(cols), ",".join("?" * len(cols))),
    [row() for _ in range(N)],
)
con.commit()
con.close()
size = os.path.getsize(path)
print("rows:", N, "bytes:", size, "bytes/row:", round(size / N, 1))
print("estimated MB per 1,000,000 events:", round(size / N * 1_000_000 / 1024 / 1024, 1))
