"""Composable MEMORYSHIELD X security services.

These services intentionally wrap implemented local controls. The module names do
not imply unavailable embedding, LLM, or external threat-feed capabilities.
"""
from security import inspect_memory, detect_conflict, redact_sensitive
import db, auth, integration

class MemoryWatcher:
    def inspect(self, content, source="user", confidence=.7):
        return inspect_memory(content, source, confidence)

class TrustScoreEngine:
    def score(self, inspection): return int(inspection["trust"])

class PoisonGuard:
    def evaluate(self, inspection):
        return {"poison_suspected": inspection["decision"] == "Quarantined",
                "categories": inspection.get("categories", []),
                "evidence": inspection.get("evidence", []), "engine": inspection.get("engine", "local_rules")}

class MemoryFirewall:
    def ingest(self, content, source="user", confidence=.7, expires_days=None):
        result=MemoryWatcher().inspect(content,source,confidence)
        memory_id=db.add_memory(content,source,result["trust"],result["severity"],result["decision"],result["reasons"],expires_days)
        sync=integration.sync_approved_memory(memory_id) if result["decision"]=="Approved" else {"state":"blocked_by_policy"}
        return {"memory_id":memory_id,"inspection":result,"hindsight":sync}

class MemoryQuarantine:
    def decide(self, memory_id, decision, note=""):
        memory=db.get_memory(memory_id)
        if not memory: raise ValueError("Memory not found")
        if decision == "Approved":
            result=inspect_memory(memory["content"],memory["source"],.7)
            if result["decision"] == "Quarantined": raise ValueError("High-risk memory cannot be released")
        if decision not in {"Approved","Revoked"}: raise ValueError("Unsupported quarantine decision")
        db.update_status(memory_id,decision,note)
        return integration.sync_approved_memory(memory_id) if decision=="Approved" else {"state":"not_synced"}

class ConflictIntelligence:
    def compare(self, first, second):
        return {"potential_conflict":detect_conflict(first,second),"engine":"local_opposing_term_rules","requires_human_review":True}

class BehaviourMonitor:
    def snapshot(self):
        items=db.rows(); flagged=sum(x["status"] in ("Review","Quarantined") for x in items)
        return {"total":len(items),"flagged":flagged,"flagged_ratio":flagged/len(items) if items else 0,
                "scope":"stored memory pool only; not live agent runtime telemetry"}

class MemoryLineage:
    def history(self,memory_id):
        memory=db.get_memory(memory_id)
        if not memory: raise ValueError("Memory not found")
        return {"memory":memory,"versions":db.version_rows(memory_id)}

class RecoveryEngine:
    def restore(self,memory_id,content,source):
        result=inspect_memory(content,source,.65)
        db.update_content(memory_id,content,result["trust"],result["severity"],result["decision"],result["reasons"])
        return result

class SensitiveMemoryProtection:
    def scan(self,content):
        result=inspect_memory(content,"user",.7)
        return {"detected":result["secrets"],"redacted_preview":redact_sensitive(content),"engine":"local_patterns"}

class AdaptiveThreatIntelligence:
    def local_telemetry(self):
        # Local audit aggregation only; no external feed or automatic rule mutation.
        return {"recent_incidents":db.incidents()[:50],"capability":"local incident history; external feeds/adaptive models not configured"}

class IdentityPermissionManagement:
    def users(self): return auth.admin_users()
    def can(self,user,permission): return auth.allowed(user,permission)

class MemoryExpirationManagement:
    def run(self): return db.archive_expired()
