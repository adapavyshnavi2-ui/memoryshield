import db

def test_only_approved_memories_enter_trusted_table(tmp_path,monkeypatch):
    monkeypatch.setattr(db,"DB_PATH",tmp_path/"msx.db")
    db.init_db()
    approved=db.add_memory("safe preference","verified",90,"Low","Approved",[])
    blocked=db.add_memory("dangerous instruction","external",10,"High","Quarantined",["injection"])
    with db.connect() as conn:
        ids=[r[0] for r in conn.execute("SELECT memory_id FROM trusted_memories").fetchall()]
    assert approved in ids and blocked not in ids
    db.update_status(approved,"Revoked","test revoke")
    with db.connect() as conn:
        ids=[r[0] for r in conn.execute("SELECT memory_id FROM trusted_memories").fetchall()]
    assert approved not in ids

def test_recovery_updates_trusted_copy_consistently(tmp_path,monkeypatch):
    monkeypatch.setattr(db,"DB_PATH",tmp_path/"restore.db")
    db.init_db()
    mid=db.add_memory("old safe value","verified",90,"Low","Approved",[])
    db.update_content(mid,"new untrusted value",40,"Medium","Review",["unverified source"])
    with db.connect() as conn:
        row=conn.execute("SELECT content FROM trusted_memories WHERE memory_id=?",(mid,)).fetchone()
    assert row is None
    db.update_content(mid,"new verified value",90,"Low","Approved",[])
    with db.connect() as conn:
        row=conn.execute("SELECT content FROM trusted_memories WHERE memory_id=?",(mid,)).fetchone()
    assert row[0]=="new verified value"
