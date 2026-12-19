"""Policy-gated local-to-Hindsight synchronization."""
import hashlib, sqlite3
from db import DB_PATH, now, get_memory
from hindsight_client import HindsightClient, HindsightError

def _conn():
    c=sqlite3.connect(DB_PATH); c.row_factory=sqlite3.Row; return c

def init_integration():
    with _conn() as c:
        c.execute('''CREATE TABLE IF NOT EXISTS hindsight_sync(memory_id INTEGER PRIMARY KEY,document_id TEXT UNIQUE NOT NULL,remote_status TEXT NOT NULL,remote_memory_id TEXT,last_error TEXT,content_hash TEXT,updated_at TEXT NOT NULL,FOREIGN KEY(memory_id) REFERENCES memories(id))''')
        columns=[r[1] for r in c.execute("PRAGMA table_info(hindsight_sync)").fetchall()]
        if "content_hash" not in columns: c.execute("ALTER TABLE hindsight_sync ADD COLUMN content_hash TEXT")

def sync_approved_memory(memory_id, client=None):
    init_integration(); memory=get_memory(memory_id)
    if not memory: return {"synced":False,"state":"not_found","message":"Memory not found."}
    if memory["status"] != "Approved": return {"synced":False,"state":"blocked_by_policy","message":"Only approved memories may be retained remotely."}
    client=client or HindsightClient()
    if not client.configured: return {"synced":False,"state":"local_only","message":"Hindsight is not configured; memory remains in local SQLite."}
    content_hash=hashlib.sha256(memory["content"].encode()).hexdigest()
    # Stable document IDs make Hindsight's documented document upsert idempotent.
    doc_id=f"memoryshield-{memory_id}"
    with _conn() as c:
        row=c.execute("SELECT remote_status,content_hash FROM hindsight_sync WHERE memory_id=?",(memory_id,)).fetchone()
        if row and row["remote_status"]=="synced" and row["content_hash"]==content_hash:
            return {"synced":True,"state":"already_synced","message":"This content version is already synchronized."}
        c.execute("INSERT INTO hindsight_sync(memory_id,document_id,remote_status,content_hash,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(memory_id) DO UPDATE SET document_id=excluded.document_id,remote_status='pending',last_error=NULL,content_hash=excluded.content_hash,updated_at=excluded.updated_at",(memory_id,doc_id,"pending",content_hash,now()))
    try:
        result=client.retain(memory["content"],doc_id,context=f"MEMORYSHIELD X approved source={memory['source']}",timestamp=memory["created_at"])
        with _conn() as c:c.execute("UPDATE hindsight_sync SET remote_status='synced',last_error=NULL,updated_at=? WHERE memory_id=?",(now(),memory_id))
        return {"synced":True,"state":"synced","document_id":doc_id,"response":result}
    except HindsightError as exc:
        with _conn() as c:c.execute("UPDATE hindsight_sync SET remote_status='error',last_error=?,updated_at=? WHERE memory_id=?",(str(exc),now(),memory_id))
        return {"synced":False,"state":"error","message":str(exc)}

def sync_rows():
    init_integration()
    with _conn() as c:return [dict(r) for r in c.execute("SELECT * FROM hindsight_sync ORDER BY updated_at DESC")]
