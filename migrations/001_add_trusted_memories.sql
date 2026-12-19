-- Additive schema migration for approved-memory isolation.
-- Safe to apply once; application startup also creates this table if absent.
CREATE TABLE IF NOT EXISTS trusted_memories (
    memory_id INTEGER PRIMARY KEY,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(memory_id) REFERENCES memories(id)
);
INSERT OR IGNORE INTO trusted_memories(memory_id, content, created_at)
SELECT id, content, created_at FROM memories WHERE status = 'Approved';
