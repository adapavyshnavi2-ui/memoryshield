"""Local authentication: PBKDF2-SHA256, signed expiring sessions and role checks."""
import base64, hashlib, hmac, secrets, sqlite3, time
from pathlib import Path
from config import settings
from db import DB_PATH, now

ROLES = {"Admin": {"*"}, "Operator": {"memory:read", "memory:write", "memory:review", "quarantine:manage", "recovery:manage", "simulation:run", "audit:read"},
         "Analyst": {"memory:read", "threat:read", "lineage:read", "audit:read", "simulation:run"},
         "Viewer": {"memory:read", "dashboard:read", "audit:read"}}
ITERATIONS = 310_000

def _conn():
    c=sqlite3.connect(DB_PATH); c.row_factory=sqlite3.Row; return c

def init_auth():
    with _conn() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,must_change INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL,last_login TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires_at REAL NOT NULL,created_at TEXT NOT NULL,FOREIGN KEY(user_id) REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS login_attempts(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT NOT NULL,attempted_at REAL NOT NULL,success INTEGER NOT NULL);''')

def _hash_password(password, salt=None):
    if len(password) < 12: raise ValueError("Password must be at least 12 characters.")
    salt=salt or secrets.token_bytes(16)
    dk=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"

def _verify(password, encoded):
    try:
        _,iterations,salt,expected=encoded.split("$")
        actual=hashlib.pbkdf2_hmac("sha256",password.encode(),base64.b64decode(salt),int(iterations))
        return hmac.compare_digest(base64.b64encode(actual).decode(),expected)
    except Exception: return False

def user_count():
    init_auth()
    with _conn() as c: return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]

def create_initial_admin(username,password):
    init_auth()
    username=(username or "").strip().lower()
    if len(username)<3: raise ValueError("Username must contain at least 3 characters.")
    if user_count(): raise ValueError("Initial administrator already exists.")
    with _conn() as c: c.execute("INSERT INTO users(username,password_hash,role,active,must_change,created_at) VALUES(?,?, 'Admin',1,1,?)",(username.strip().lower(),_hash_password(password),now()))

def authenticate(username,password):
    init_auth(); username=username.strip().lower(); current=time.time()
    with _conn() as c:
        attempts=c.execute("SELECT COUNT(*) FROM login_attempts WHERE username=? AND attempted_at>? AND success=0",(username,current-900)).fetchone()[0]
        if attempts >= 8: return None, "Too many failed attempts. Try again in 15 minutes."
        user=c.execute("SELECT * FROM users WHERE username=?",(username,)).fetchone()
        ok=bool(user and user["active"] and _verify(password,user["password_hash"]))
        c.execute("INSERT INTO login_attempts(username,attempted_at,success) VALUES(?,?,?)",(username,current,int(ok)))
        if not ok: return None, "Invalid credentials or inactive account."
        token=secrets.token_urlsafe(36); token_hash=hashlib.sha256(token.encode()).hexdigest()
        c.execute("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)",(token_hash,user["id"],current+settings.session_ttl_minutes*60,now()))
        c.execute("UPDATE users SET last_login=? WHERE id=?",(now(),user["id"]))
        return {"token":token,"id":user["id"],"username":user["username"],"role":user["role"],"must_change":bool(user["must_change"])},None

def get_session(token):
    if not token:return None
    digest=hashlib.sha256(token.encode()).hexdigest()
    with _conn() as c:
        row=c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?",(digest,time.time())).fetchone()
        if not row or not row["active"]: return None
        data=dict(row); data.pop("password_hash",None); return data

def logout(token):
    if token:
        with _conn() as c:c.execute("DELETE FROM sessions WHERE token_hash=?",(hashlib.sha256(token.encode()).hexdigest(),))

def change_password(user_id,old_password,new_password):
    with _conn() as c:
        row=c.execute("SELECT password_hash FROM users WHERE id=?",(user_id,)).fetchone()
        if not row or not _verify(old_password,row["password_hash"]): return False
        c.execute("UPDATE users SET password_hash=?,must_change=0 WHERE id=?",(_hash_password(new_password),user_id)); c.execute("DELETE FROM sessions WHERE user_id=?",(user_id,))
        return True

def admin_users():
    with _conn() as c:return [dict(r) for r in c.execute("SELECT id,username,role,active,must_change,created_at,last_login FROM users ORDER BY id")]


def admin_create_user(username,password,role):
    if role not in ROLES: raise ValueError("Unknown role")
    username=username.strip().lower()
    if not username or len(username)<3: raise ValueError("Username must contain at least 3 characters")
    with _conn() as c:
        c.execute("INSERT INTO users(username,password_hash,role,active,must_change,created_at) VALUES(?,?,?,1,1,?)",(username,_hash_password(password),role,now()))

def admin_set_user(user_id,role,active):
    if role not in ROLES: raise ValueError("Unknown role")
    with _conn() as c:
        c.execute("UPDATE users SET role=?,active=? WHERE id=?",(role,int(active),user_id))
        if not active:c.execute("DELETE FROM sessions WHERE user_id=?",(user_id,))

def admin_reset_password(user_id,new_password):
    with _conn() as c:
        c.execute("UPDATE users SET password_hash=?,must_change=1 WHERE id=?",(_hash_password(new_password),user_id)); c.execute("DELETE FROM sessions WHERE user_id=?",(user_id,))

def allowed(user,permission):
    if not user:return False
    perms=ROLES.get(user["role"],set())
    return "*" in perms or permission in perms
