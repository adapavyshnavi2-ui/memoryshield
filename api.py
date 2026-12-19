"""FastAPI security gateway. All protected operations enforce backend RBAC."""
from fastapi import FastAPI, Depends, HTTPException, Header
from contextlib import asynccontextmanager
from pydantic import BaseModel, Field
from typing import Optional
import db, auth, integration
from security import inspect_memory
from hindsight_client import HindsightClient
from config import settings
from orm import init_orm
from security_modules import MemoryFirewall, MemoryQuarantine

def startup():
    db.init_db(); db.seed_demo(); auth.init_auth(); integration.init_integration(); init_orm()

@asynccontextmanager
async def lifespan(application):
    startup()
    yield

app=FastAPI(title="MEMORYSHIELD X API",version="2.0.0",description="Trust-gated AI memory security API",lifespan=lifespan)

def current_user(authorization: Optional[str]=Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "): raise HTTPException(401,"Bearer session token required")
    user=auth.get_session(authorization[7:])
    if not user: raise HTTPException(401,"Session invalid or expired")
    return user

def require(permission):
    def guard(user=Depends(current_user)):
        if user["must_change"]: raise HTTPException(403,"Password change required before using the API")
        if not auth.allowed(user,permission): raise HTTPException(403,"Insufficient role permissions")
        return user
    return guard

class SetupIn(BaseModel): username:str=Field(min_length=3,max_length=64); password:str=Field(min_length=12,max_length=256)
class LoginIn(BaseModel): username:str; password:str
class PasswordIn(BaseModel): old_password:str; new_password:str=Field(min_length=12,max_length=256)
class MemoryIn(BaseModel): content:str=Field(min_length=1,max_length=12000); source:str=Field(default="user",max_length=120); confidence:float=Field(default=.7,ge=0,le=1); expires_days:int|None=Field(default=None,ge=1,le=3650)
class PasswordResetIn(BaseModel): new_password:str=Field(min_length=12,max_length=256)
class DecisionIn(BaseModel): status:str=Field(pattern="^(Approved|Revoked)$"); note:str=Field(default="",max_length=500)
class RecallIn(BaseModel): query:str=Field(min_length=1,max_length=2000); budget:str=Field(default="mid",pattern="^(low|mid|high)$")

@app.get("/health")
def health(): return {"status":"ok","hindsight":HindsightClient().health()["state"]}
@app.post("/auth/setup")
def setup(data:SetupIn):
    try:auth.create_initial_admin(data.username,data.password); return {"created":True,"must_change_password":True}
    except ValueError as e:raise HTTPException(409,str(e))
@app.post("/auth/login")
def login(data:LoginIn):
    user,error=auth.authenticate(data.username,data.password)
    if error:raise HTTPException(429 if "Too many" in error else 401,error)
    return user
@app.post("/auth/logout")
def logout(user=Depends(current_user),authorization=Header(default=None)):
    auth.logout(authorization[7:]); return {"logged_out":True}
@app.post("/auth/change-password")
def change_password(data:PasswordIn,user=Depends(current_user)):
    if not auth.change_password(user["id"],data.old_password,data.new_password):raise HTTPException(400,"Current password is incorrect")
    return {"changed":True,"message":"Sign in again using the new password."}
@app.get("/auth/users")
def users(user=Depends(require("*"))):return auth.admin_users()
class UserCreateIn(BaseModel): username:str=Field(min_length=3,max_length=64); password:str=Field(min_length=12,max_length=256); role:str=Field(pattern="^(Admin|Operator|Analyst|Viewer)$")
@app.post("/auth/users")
def create_user(data:UserCreateIn,user=Depends(require("*"))):
    try: auth.admin_create_user(data.username,data.password,data.role); return {"created":True,"must_change_password":True}
    except Exception as exc: raise HTTPException(409,str(exc))
@app.post("/auth/users/{user_id}/reset-password")
def reset_password(user_id:int,data:PasswordResetIn,user=Depends(require("*"))):
    auth.admin_reset_password(user_id,data.new_password);return {"reset":True,"must_change_password":True}
@app.post("/auth/users/{user_id}/status")
def user_status(user_id:int,active:bool,role:str,user=Depends(require("*"))):
    auth.admin_set_user(user_id,role,active);return {"updated":True}
@app.get("/memories")
def memories(user=Depends(require("memory:read"))):return db.rows()
@app.post("/memories")
def ingest(data:MemoryIn,user=Depends(require("memory:write"))):
    return MemoryFirewall().ingest(data.content,data.source,data.confidence,data.expires_days)
@app.post("/memories/{memory_id}/decision")
def decide(memory_id:int,data:DecisionIn,user=Depends(require("quarantine:manage"))):
    m=db.get_memory(memory_id)
    if not m:raise HTTPException(404,"Memory not found")
    try: sync=MemoryQuarantine().decide(memory_id,data.status,data.note or f"Decision by {user['username']}")
    except ValueError as exc: raise HTTPException(409,str(exc))
    return {"updated":True,"hindsight":sync}
@app.get("/hindsight/health")
def hindsight_health(user=Depends(require("memory:read"))):return HindsightClient().health()
@app.post("/hindsight/recall")
def hindsight_recall(data:RecallIn,user=Depends(require("memory:read"))):
    try:return HindsightClient().recall(data.query,data.budget)
    except Exception as e:raise HTTPException(502,str(e))
@app.get("/audit")
def audit(user=Depends(require("audit:read"))):return db.audit_rows(500)
@app.get("/integration/sync")
def sync_status(user=Depends(require("memory:read"))):return integration.sync_rows()
