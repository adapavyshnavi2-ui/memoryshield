import streamlit as st
import json
from datetime import datetime, date, timedelta
import db
import auth, integration
from hindsight_client import HindsightClient
from security import inspect_memory, redact_sensitive, detect_conflict, demo_scenarios

st.set_page_config(page_title="MEMORYSHIELD X", page_icon="🛡️", layout="wide")
db.init_db()
auth.init_auth()
integration.init_integration()
db.seed_demo()

st.markdown("""
<style>
:root {--ink:#27313b;--muted:#687583;--cream:#f7f3eb;--line:#e7e0d5;--teal:#287c78;}
.stApp {background:#f7f5f0;color:#27313b;}
.block-container {padding-top:1.4rem;max-width:1450px;}
[data-testid="stSidebar"] {background:#eee9df;}
.hero {background:linear-gradient(110deg,#263d43,#426b67);color:#fff;padding:25px 28px;border-radius:18px;margin-bottom:18px;}
.hero h1 {font-size:2rem;margin:0 0 4px 0;color:#fff;}
.hero p {margin:0;color:#e3eeeb;}
.panel {background:#fff;border:1px solid #e9e3d9;border-radius:14px;padding:16px 18px;margin:8px 0;}
.small {color:#687583;font-size:.88rem;}
div[data-testid="stMetric"] {background:white;border:1px solid #e9e3d9;padding:14px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)

# Authentication gate for the local Streamlit console.
if "msx_user" not in st.session_state:
    st.session_state.msx_user = None
if auth.user_count() == 0:
    st.title("MEMORYSHIELD X · Initial administrator setup")
    st.warning("Create the first administrator. Use a unique password of at least 12 characters.")
    with st.form("initial_admin"):
        username=st.text_input("Admin username")
        password=st.text_input("Admin password",type="password")
        confirm=st.text_input("Confirm password",type="password")
        submitted=st.form_submit_button("Create administrator")
    if submitted:
        if password != confirm: st.error("Passwords do not match.")
        else:
            try: auth.create_initial_admin(username,password); st.success("Admin created. Sign in now."); st.rerun()
            except Exception as exc: st.error(str(exc))
    st.stop()
if not st.session_state.msx_user:
    st.title("MEMORYSHIELD X · Secure sign in")
    with st.form("login"):
        username=st.text_input("Username")
        password=st.text_input("Password",type="password")
        submitted=st.form_submit_button("Sign in",type="primary")
    if submitted:
        user,error=auth.authenticate(username,password)
        if error: st.error(error)
        else: st.session_state.msx_user=user; st.rerun()
    st.stop()
user=st.session_state.msx_user
if user.get("token"):
    live=auth.get_session(user["token"])
    if not live:
        st.session_state.msx_user=None
        st.warning("Your session expired. Please sign in again.")
        st.stop()
    user.update({"role":live["role"],"must_change":bool(live["must_change"])})
if user.get("must_change"):
    st.title("Change initial password")
    with st.form("force_password_change"):
        old=st.text_input("Current password",type="password")
        new=st.text_input("New password (12+ characters)",type="password")
        confirm=st.text_input("Confirm new password",type="password")
        submit=st.form_submit_button("Change password")
    if submit:
        if new != confirm: st.error("Passwords do not match.")
        elif auth.change_password(user["id"],old,new): st.session_state.msx_user["must_change"]=False; st.success("Password changed. Please sign in again."); st.session_state.msx_user=None; st.rerun()
        else: st.error("Current password is incorrect or new password is too short.")
    st.stop()

st.sidebar.markdown("## 🛡️ MEMORYSHIELD X")
st.sidebar.caption("AI memory security console")
pages=["Overview","Live Memory Monitor","Trust Center","Threat Detection","Quarantine Center","Memory Explorer","Lineage Explorer","Conflict Intelligence","Behaviour Monitor","Recovery Center","Simulation Lab","Privacy Center","Access Control","Hindsight Integration","Retention Manager","Audit Logs","System Settings"]
role_pages={"Admin":pages,"Operator":[p for p in pages if p not in {"Access Control","System Settings"}],"Analyst":["Overview","Trust Center","Threat Detection","Memory Explorer","Lineage Explorer","Conflict Intelligence","Behaviour Monitor","Simulation Lab","Privacy Center","Audit Logs"],"Viewer":["Overview","Memory Explorer","Lineage Explorer","Audit Logs"]}
allowed_pages=role_pages.get(user["role"],["Overview"])
page=st.sidebar.radio("Workspace",allowed_pages)
st.sidebar.divider()
st.sidebar.caption(f"Signed in: {user['username']} · {user['role']}")
if st.sidebar.button("Log out"):
    auth.logout(user.get("token"))
    st.session_state.msx_user=None
    st.rerun()
st.sidebar.caption("Local SQLite · authenticated console")
st.markdown('<div class="hero"><h1>MEMORYSHIELD X</h1><p>Trust-aware security and governance for persistent AI memory</p></div>',unsafe_allow_html=True)

def show_memory_table(items):
    if not items:
        st.info("No memories match this view yet. Add one from Live Memory Monitor or run a simulation.")
        return
    data=[]
    for m in items:
        data.append({"ID":m["id"],"Status":m["status"],"Trust":m["trust"],"Severity":m["severity"],
                     "Source":m["source"],"Memory":m["content"][:100],"Created":m["created_at"]})
    st.dataframe(data,use_container_width=True,hide_index=True)

if page=="Overview":
    m=db.metrics()
    st.subheader("Security overview")
    cols=st.columns(5)
    for c,label,value in zip(cols,["Memories monitored","Approved","Needs review","Quarantined","Average trust"],[m["total"],m["approved"],m["review"],m["quarantined"],f'{m["avg_trust"]}/100']):
        c.metric(label,value)
    left,right=st.columns([1.2,1])
    with left:
        st.markdown("### Recent memory activity")
        show_memory_table(db.rows("SELECT * FROM memories ORDER BY id DESC LIMIT 6"))
    with right:
        st.markdown("### Security posture")
        st.progress(m["approved"]/m["total"] if m["total"] else 0)
        st.caption("Approved share of stored demo memories")
        st.markdown("**Decision policy**")
        st.write("- High-risk instruction or privilege manipulation → quarantine")
        st.write("- Unverified source or sensitive-data pattern → review")
        st.write("- Low-risk content → approve")
        st.warning("Trust values are heuristic indicators, not probabilities or proof of truth.")
    st.markdown("### How the pipeline works")
    st.info("Incoming content → inspect source and content → assign trust/risk → approve, review or quarantine → log every decision → allow controlled recovery.")

elif page=="Live Memory Monitor":
    st.subheader("Live Memory Monitor")
    st.write("Submit a memory to run the inspection pipeline before it enters the trusted memory pool.")
    with st.form("ingest"):
        content=st.text_area("Memory content",height=120,placeholder="Example: The user prefers weekly project summaries.")
        source=st.selectbox("Source",["user","verified","system","external_document","unknown","anonymous"])
        confidence=st.slider("Source confidence (heuristic)",0.0,1.0,0.7,0.05)
        expiry=st.selectbox("Retention",["No expiry","7 days","30 days","90 days"])
        submit=st.form_submit_button("Inspect and process memory",type="primary")
    if submit:
        if not content.strip(): st.error("Enter memory content first.")
        else:
            result=inspect_memory(content,source,confidence)
            days=None if expiry=="No expiry" else int(expiry.split()[0])
            mid=db.add_memory(content,source,result["trust"],result["severity"],result["decision"],result["reasons"],days)
            sync=integration.sync_approved_memory(mid) if result["decision"]=="Approved" else {"state":"blocked_by_policy","message":"Not approved; remote retention blocked."}
            st.success(f"Memory #{mid} processed: {result['decision']}")
            st.json(result)
            st.caption(f"Hindsight: {sync.get('state')} · {sync.get('message','')}")
    st.markdown("### Recent intake")
    show_memory_table(db.rows("SELECT * FROM memories ORDER BY id DESC LIMIT 12"))

elif page=="Trust Center":
    st.subheader("Trust Center")
    st.caption("Explainable heuristic trust scoring. This is a prototype policy score, not a calibrated probability.")
    items=db.rows()
    if items:
        st.bar_chart({"Trust score":[x["trust"] for x in sorted(items,key=lambda x:x["id"])]})
        show_memory_table(items)
    st.markdown("**Interpretation**")
    st.write("80–100: higher confidence · 50–79: verify · 0–49: low confidence. Risk rules can still override a high score.")

elif page=="Threat Detection":
    st.subheader("Threat Detection")
    items=[x for x in db.rows() if x["severity"] in ("High","Medium")]
    if not items: st.success("No current flagged memories.")
    for x in items:
        with st.expander(f'#{x["id"]} · {x["severity"]} · {x["status"]}'):
            st.write(x["content"])
            st.write("Signals:",", ".join(json.loads(x["reasons"]) or ["No explicit signal stored"]))
            st.write(f'Source: {x["source"]} · Trust: {x["trust"]}/100')

elif page=="Quarantine Center":
    st.subheader("Quarantine Center")
    st.write("Quarantined memories are not treated as approved memory. Review evidence before releasing.")
    items=db.rows("SELECT * FROM memories WHERE status IN ('Quarantined','Review') ORDER BY id DESC")
    if not items: st.success("Quarantine and review queues are empty.")
    for x in items:
        with st.container(border=True):
            st.markdown(f'**Memory #{x["id"]}** · {x["status"]} · {x["severity"]} · Trust {x["trust"]}/100')
            st.write(x["content"])
            st.caption("Signals: "+(", ".join(json.loads(x["reasons"])) or "None"))
            a,b=st.columns(2)
            if a.button("Approve / release",key=f"approve{x['id']}"):
                fresh=inspect_memory(x["content"],x["source"],0.7)
                if fresh["decision"]=="Quarantined":
                    st.error("Release blocked: high-risk indicators remain. Edit or reject this memory.")
                else:
                    db.update_status(x["id"],"Approved","Manually approved after re-inspection")
                    sync=integration.sync_approved_memory(x["id"])
                    st.info(f"Hindsight sync: {sync.get('state')}")
                    st.rerun()
            if b.button("Reject / revoke",key=f"reject{x['id']}"):
                db.update_status(x["id"],"Revoked","Rejected by local demo operator")
                st.rerun()

elif page=="Memory Explorer":
    st.subheader("Memory Explorer")
    q=st.text_input("Search memory text")
    status=st.selectbox("Filter status",["All","Approved","Review","Quarantined","Revoked","Archived"])
    items=db.rows()
    if q: items=[x for x in items if q.lower() in x["content"].lower()]
    if status!="All": items=[x for x in items if x["status"]==status]
    show_memory_table(items)
    if items:
        mid=st.selectbox("Inspect memory ID",[x["id"] for x in items])
        x=db.get_memory(mid)
        st.text_area("Full content",x["content"],height=100,disabled=True)
        st.write({"source":x["source"],"trust":x["trust"],"severity":x["severity"],"status":x["status"],"version":x["version"]})

elif page=="Lineage Explorer":
    st.subheader("Memory Lineage")
    items=db.rows()
    if items:
        mid=st.selectbox("Select memory",[x["id"] for x in items])
        x=db.get_memory(mid)
        st.markdown(f'**Memory #{mid}**')
        st.code(f'Source: {x["source"]}\nCreated: {x["created_at"]}\nCurrent version: {x["version"]}\nStatus: {x["status"]}')
        st.markdown("**Recorded lifecycle**")
        st.write("Source → intake inspection → security decision → status changes / operator review")
        versions=db.version_rows(mid)
        for v in versions:
            st.markdown(f'- Version {v["version"]} · {v["status"]} · {v["saved_at"]}')
        st.caption("This starter tracks source and version history; parent-child lineage across external agents is not yet implemented.")

elif page=="Conflict Intelligence":
    st.subheader("Conflict Intelligence")
    items=db.rows("SELECT * FROM memories WHERE status='Approved' ORDER BY id")
    if len(items)<2: st.info("Add at least two approved memories to compare.")
    else:
        ids=[x["id"] for x in items]
        a_id=st.selectbox("Memory A",ids,index=0)
        b_id=st.selectbox("Memory B",ids,index=1 if len(ids)>1 else 0)
        a,b=db.get_memory(a_id),db.get_memory(b_id)
        st.write("**A:**",a["content"])
        st.write("**B:**",b["content"])
        if a_id==b_id: st.warning("Choose two different memories.")
        elif detect_conflict(a["content"],b["content"]): st.error("Potential contradiction detected by simple opposing-term rules. Human verification required.")
        else: st.success("No contradiction detected by the current simple rule set.")
        st.caption("Conflict checks are intentionally conservative and do not establish factual truth.")

elif page=="Behaviour Monitor":
    st.subheader("Behaviour Monitor")
    items=db.rows()
    flagged=sum(x["status"] in ("Review","Quarantined") for x in items)
    ratio=flagged/len(items) if items else 0
    st.metric("Flagged-memory ratio",f"{ratio:.0%}")
    st.progress(ratio)
    st.write(f"{flagged} of {len(items)} stored memories are currently in review or quarantine.")
    st.info("A production behaviour monitor would compare agent responses and retrieval patterns over time. This demo reports memory-pool indicators only.")

elif page=="Recovery Center":
    st.subheader("Recovery Center")
    items=db.rows()
    if items:
        mid=st.selectbox("Memory to recover / inspect",[x["id"] for x in items])
        x=db.get_memory(mid)
        st.write("**Current status:**",x["status"])
        vs=db.version_rows(mid)
        st.markdown("**Version snapshots**")
        for v in vs:
            with st.expander(f'Version {v["version"]} · {v["status"]} · {v["saved_at"]}'):
                st.write(v["content"])
                if st.button("Restore this snapshot as current content",key=f"restore{v['id']}"):
                    result=inspect_memory(v["content"],x["source"],0.65)
                    db.update_content(mid,v["content"],result["trust"],result["severity"],result["decision"],result["reasons"])
                    st.success("Snapshot re-inspected and restored as a new current version.")
                    st.rerun()
    st.caption("Recovery restores a recorded local snapshot and re-inspects it. It does not restore a remote Hindsight database.")

elif page=="Simulation Lab":
    st.subheader("Memory Security Simulation Lab")
    st.write("Run safe, synthetic scenarios to demonstrate how the prototype classifies risky memory.")
    scenarios=demo_scenarios()
    choice=st.selectbox("Scenario",[x[0] for x in scenarios])
    item=next(x for x in scenarios if x[0]==choice)
    st.markdown("**Scenario description**")
    st.write(item[3])
    st.code(item[1])
    if st.button("Run protected-memory simulation",type="primary"):
        r=inspect_memory(item[1],item[2],0.6)
        db.record_incident(item[0],r["severity"],r["decision"],"; ".join(r["reasons"]))
        st.markdown("### Result")
        st.metric("Security decision",r["decision"])
        st.write({"trust_score":r["trust"],"severity":r["severity"],"signals":r["reasons"]})
        st.success("Simulation event saved to the local incident and audit logs.")
    st.markdown("### Previous simulation runs")
    inc=db.incidents()
    if inc: st.dataframe(inc,use_container_width=True,hide_index=True)
    else: st.caption("No simulations run yet.")
    st.warning("These are scripted demonstrations, not independent security benchmarks.")

elif page=="Privacy Center":
    st.subheader("Privacy Center")
    st.write("Scan text for common credential-like patterns and preview redaction.")
    raw=st.text_area("Text to inspect",height=120,placeholder="Example: password=mySecret123")
    if st.button("Scan and preview redaction"):
        result=inspect_memory(raw,"user",0.7)
        st.write("Detected patterns:",result["secrets"] or "No supported patterns detected")
        st.code(redact_sensitive(raw))
        st.caption("Pattern matching can miss secrets and can flag ordinary text. Do not paste real credentials into this demo.")
    st.markdown("**Data handling**")
    st.write("The app stores demo memories in a local SQLite file beside the app. Avoid entering real personal or confidential information.")

elif page=="Access Control":
    st.subheader("Agent Access Registry")
    st.caption("Local demo registry only; it is not authentication or an enforcement gateway.")
    with st.form("agent"):
        name=st.text_input("Agent name")
        role=st.selectbox("Role",["Viewer","Analyst","Operator","Admin"])
        enabled=st.checkbox("Enabled",True)
        save=st.form_submit_button("Save agent")
    if save:
        if name.strip(): db.set_agent(name.strip(),role,enabled); st.success("Agent registry updated.")
        else: st.error("Enter an agent name.")
    st.dataframe(db.agents(),use_container_width=True,hide_index=True)
    st.markdown("### User accounts")
    with st.form("create_user"):
        new_username=st.text_input("New username")
        new_password=st.text_input("Temporary password (12+ characters)",type="password")
        new_role=st.selectbox("Account role",["Operator","Analyst","Viewer","Admin"])
        create=st.form_submit_button("Create user account")
    if create:
        try: auth.admin_create_user(new_username,new_password,new_role); st.success("User created. They must change the temporary password at first sign-in.")
        except Exception as exc: st.error(str(exc))
    users=auth.admin_users()
    if users: st.dataframe(users,use_container_width=True,hide_index=True)
    st.caption("Admin account controls are enforced by the authentication service and FastAPI role checks.")

elif page=="Hindsight Integration":
    st.subheader("Hindsight Integration")
    client=HindsightClient(); health=client.health()
    if health["connected"]: st.success("Authenticated Hindsight connection verified.")
    elif health["state"]=="not_configured": st.warning("Disconnected · Configure HINDSIGHT_BASE_URL, HINDSIGHT_API_KEY and HINDSIGHT_BANK_ID in .env.")
    else: st.error("Hindsight connection failed: "+health["message"])
    st.write({"server_url":client.base_url,"bank_id_configured":bool(client.bank_id),"api_key_configured":bool(client.api_key),"state":health["state"]})
    st.caption("Connection health is tested with a real authenticated read-only recall request. Secrets are never displayed.")
    st.markdown("### Synchronization history")
    syncs=integration.sync_rows()
    if syncs: st.dataframe(syncs,use_container_width=True,hide_index=True)
    else: st.info("No approved memories have been synchronized yet.")
    approved=db.rows("SELECT * FROM memories WHERE status='Approved' ORDER BY id DESC LIMIT 50")
    if approved:
        mid=st.selectbox("Approved memory to synchronize",[m["id"] for m in approved])
        if st.button("Synchronize approved memory",disabled=not health["connected"]):
            result=integration.sync_approved_memory(mid,client)
            (st.success if result.get("synced") else st.error)(result.get("message",result.get("state")))
            st.rerun()
    st.markdown("### Recall")
    query=st.text_input("Recall query")
    if st.button("Recall from Hindsight",disabled=not health["connected"]):
        try: st.json(client.recall(query))
        except Exception as exc: st.error(str(exc))

elif page=="Retention Manager":
    st.subheader("Retention Manager")
    st.write("Review records with expiry dates and archive expired memories.")
    exp=db.rows("SELECT * FROM memories WHERE expires_at IS NOT NULL ORDER BY expires_at")
    show_memory_table(exp)
    if st.button("Run expiry sweep"):
        count=db.archive_expired()
        st.success(f"Archived {count} expired memories.")
        st.rerun()
    st.caption("Expiry is checked when the sweep button is used; no background scheduler runs in this local prototype.")

elif page=="Audit Logs":
    st.subheader("Audit Logs")
    logs=db.audit_rows(250)
    if logs: st.dataframe(logs,use_container_width=True,hide_index=True)
    else: st.info("No audit events yet.")

elif page=="System Settings":
    st.subheader("System Settings")
    st.markdown("### Runtime")
    st.write({"storage":"Local SQLite","database_file":str(db.DB_PATH),"Hindsight":HindsightClient().health()["state"],"API":"FastAPI available at http://127.0.0.1:8000"})
    st.markdown("### Policy notes")
    st.write("- Inspection uses transparent pattern-based heuristics.")
    st.write("- Quarantine and review actions are manual operator decisions.")
    st.write("- The console requires authenticated user sessions and role-filtered navigation.")
    st.write("- Run the FastAPI gateway for external clients; it enforces backend RBAC.")
    st.write("- Do not expose this local development deployment publicly without TLS, hardened secrets, backups and security review.")
    st.markdown("### Export data")
    if st.button("Prepare JSON export"):
        payload={"memories":db.rows(),"audit":db.audit_rows(1000),"agents":db.agents(),"incidents":db.incidents()}
        st.download_button("Download MEMORYSHIELD export",json.dumps(payload,indent=2),file_name="memoryshield_export.json",mime="application/json")
