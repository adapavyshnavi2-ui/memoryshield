# MEMORYSHIELD X — upgraded local-first security platform

MEMORYSHIELD X is an upgraded version of the supplied Streamlit/SQLite prototype. It preserves the original memory monitor, trust center, threat view, quarantine, explorer, lineage snapshots, conflict checks, behaviour indicators, recovery, seven simulation scenarios, privacy scan, agent registry, retention sweep and audit history. It adds authenticated access, a FastAPI gateway, a policy-gated Hindsight REST adapter, trusted-memory separation, sync history, SQLAlchemy models and automated tests.

> **Security status:** This is a buildathon/research prototype, not a production-certified security product. Local detection is explainable rule-based detection. No embedding model, semantic NLP model, or LLM threat classifier is bundled or claimed. The optional semantic-analyzer hook is an extension point. Human review is required for uncertain and consequential content.

## Architecture

```text
Streamlit console (authenticated local UI)
        |                         FastAPI REST gateway
        +--------------------+--------------------+
                             |
                 Memory Firewall / inspection
             local rules → trust/risk → policy decision
                             |
             +---------------+----------------+
             |               |                |
        Quarantine      SQLite staging    Approved trusted
        / review        + audit + lineage  memory records
                                              |
                                     Hindsight adapter
                                  retain / recall / health
```

- `app.py`: existing Streamlit console and role-filtered navigation.
- `api.py`: FastAPI endpoints with backend-enforced role checks.
- `db.py`: SQLite local data layer; creates staging, trusted-memory, version, incident and audit tables.
- `auth.py`: PBKDF2-HMAC-SHA256 password hashes, expiring opaque sessions, failed-login throttling, roles and account administration.
- `security.py`: transparent local threat rules, sensitive-pattern scanning, trust score and decision explanation.
- `hindsight_client.py`: official Hindsight HTTP API retain/recall adapter. It does not claim connection until a real authenticated (or explicitly configured unauthenticated self-hosted) recall succeeds.
- `integration.py`: approval gate, stable document IDs, content hashes, synchronization state and failure diagnostics.
- `security_modules.py`: composable Memory Watcher, TrustScore Engine, PoisonGuard, Memory Firewall, Quarantine, Conflict Intelligence, Behaviour Monitor, Lineage, Recovery, Sensitive Memory Protection, local threat telemetry, identity permissions and retention services.
- `orm.py`: SQLAlchemy 2.x model foundation and configurable database URL. The active legacy-compatible data layer currently uses SQLite; production PostgreSQL cutover still requires migration and integration validation.
- `config.py`: environment-based configuration.

## Requirements

- Python 3.10+
- Internet access for installing Python packages
- Hindsight server and bank only if remote memory retain/recall is required

## Windows setup

1. Extract the ZIP.
2. Run `run_windows.bat`.
3. On first launch create the initial administrator with a password of at least 12 characters.
4. Sign in and immediately change the temporary/initial password.
5. The app opens on the Overview page with inspected demo records.

To run the REST API in a second terminal, run `run_api_windows.bat`. API docs are at `http://127.0.0.1:8000/docs`.

## macOS / Linux setup

```bash
chmod +x run_mac_linux.sh run_api_mac_linux.sh
./run_mac_linux.sh
```

In a second terminal:

```bash
./run_api_mac_linux.sh
```

API docs: `http://127.0.0.1:8000/docs`.

## Environment configuration

The launch scripts copy `.env.example` to `.env`. Edit `.env` before configuring remote services. Never commit `.env` or share API keys.

```dotenv
SESSION_TTL_MINUTES=60
DATABASE_URL=sqlite:///./memoryshield.db
HINDSIGHT_ENABLED=false
HINDSIGHT_AUTH_REQUIRED=true
HINDSIGHT_BASE_URL=http://localhost:8888
HINDSIGHT_API_PREFIX=/v1/default
HINDSIGHT_API_KEY=
HINDSIGHT_BANK_ID=
HINDSIGHT_TIMEOUT_SECONDS=8
MAX_MEMORY_CHARS=12000
```

For Hindsight, set `HINDSIGHT_ENABLED=true`, the correct server URL and bank ID. Set an API key when your deployment requires bearer authentication. For a self-hosted deployment that explicitly does not require API authentication, set `HINDSIGHT_AUTH_REQUIRED=false`. Do not leave auth disabled on a publicly reachable server.

The integration uses the documented retain endpoint `POST /v1/default/banks/{bank_id}/memories` with an `items` array and recall endpoint `POST /v1/default/banks/{bank_id}/memories/recall`. Each retained item receives a stable `document_id` (`memoryshield-{local_id}`) so repeat synchronization upserts the same Hindsight document instead of creating a new one. Only locally approved memories are sent. Review/quarantined/rejected memories remain local. Connection diagnostics perform a read-only recall; disconnected mode remains local-only.

Official API documentation:
- https://hindsight.ai/oss/api-reference
- https://docs.hindsight.ai/cloud/retain/
- https://docs.hindsight.ai/cloud/recall/
- https://docs.hindsight.ai/oss/developer/api/documents

## Authentication and roles

- First user setup is a one-time initial administrator flow.
- Passwords use PBKDF2-HMAC-SHA256 with a random 128-bit salt and 310,000 iterations. Passwords are never stored in plaintext.
- Initial/admin-reset passwords require a password change at next sign-in.
- Sessions expire after `SESSION_TTL_MINUTES`; logout revokes the session.
- Eight failed attempts in a 15-minute window trigger a username-based cooldown.
- Roles: Admin, Operator, Analyst, Viewer. API permissions are checked server-side.
- Admin can create users, change roles/status and reset passwords. This local reset flow is administrator-mediated; email-based self-service reset is not configured.

## API quick reference

All protected API routes require `Authorization: Bearer <session-token>`. Obtain a token from `/auth/login` after initial setup and mandatory password change.

| Method | Route | Permission / purpose |
|---|---|---|
| GET | `/health` | API process health (no credentials) |
| POST | `/auth/setup` | One-time initial admin setup |
| POST | `/auth/login` | Authenticate and issue session token |
| POST | `/auth/logout` | Revoke current session |
| POST | `/auth/change-password` | Change own password |
| GET/POST | `/auth/users` | Admin list/create accounts |
| POST | `/auth/users/{id}/reset-password` | Admin password reset |
| POST | `/auth/users/{id}/status` | Admin role/activation update |
| GET/POST | `/memories` | Read / inspect and ingest memories |
| POST | `/memories/{id}/decision` | Operator/Admin approve or revoke after policy checks |
| GET | `/hindsight/health` | Real Hindsight connection diagnostics |
| POST | `/hindsight/recall` | Recall remote memories |
| GET | `/integration/sync` | Synchronization state |
| GET | `/audit` | Audit events |

FastAPI publishes the full interactive OpenAPI specification at `/docs` while the API is running.

## Data and migration notes

- SQLite database is created as `memoryshield.db` beside the application. It is ignored by Git and is not shipped with personal runtime data.
- `trusted_memories` contains approved content only. Staging memories, review items and quarantined records remain in the main intake table with explicit status.
- Version snapshots and audit events are stored locally.
- `orm.py` defines SQLAlchemy models and supports a PostgreSQL `DATABASE_URL` at the ORM layer. The existing UI/service data access is still SQLite-specific; do not switch `DATABASE_URL` to PostgreSQL and assume full migration is complete.
- `migrations/001_add_trusted_memories.sql` documents the additive trusted-memory schema change. Current startup is idempotent and creates missing tables automatically.
- Back up `memoryshield.db` before upgrades. Do not delete it if you want to preserve local records.

## Tests

Install dependencies, then run:

```bash
pytest -q
python -m py_compile app.py api.py auth.py db.py security.py integration.py hindsight_client.py orm.py
```

The test suite covers local threat decisions, secret redaction, role checks, session revocation, quarantine blocking and idempotent Hindsight synchronization using a fake test client. Built-in seed records are also represented in `sample_data/demo_memories.json`. It does not constitute a live Hindsight integration test or penetration test.

## Honest feature boundaries

- Detection is local rules/heuristics only in this build. The engine label identifies `local_rules`; no AI model is falsely claimed.
- Semantic contradiction analysis, embeddings, LLM threat review, adaptive threat intelligence feeds and autonomous behaviour baselining are not implemented.
- Behaviour Monitor shows memory-pool risk indicators, not live agent runtime traces.
- Lineage records local source, timestamps and versions; cross-agent distributed lineage is not implemented.
- Recovery restores local snapshots; it does not roll back Hindsight remote state.
- Retention expiry runs when the operator triggers the sweep; no background scheduler is enabled.
- SQLite is not tamper-proof against a host administrator. Use disk encryption, backups, TLS, secret management and a security review before deployment.
- Simulation Lab scenarios are scripted demonstrations, not measured benchmarks or proof of attack prevention.
