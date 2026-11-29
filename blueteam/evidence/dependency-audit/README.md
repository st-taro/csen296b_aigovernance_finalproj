# Dependency audit (BT 9, layer 3)

- **Date:** 2026-11-29
- **Command:** `pip-audit -r requirements.txt` (pip-audit 2.10.1; `pip-audit` is listed in `requirements.txt`)
- **Packages resolved and checked:** 116
- **Result:** 4 known vulnerabilities, all in `chromadb`; **none reachable from the app**.
- **Raw output:** `pip-audit-2026-11-29.txt` (table), `pip-audit-2026-11-29.json` (full).

## Findings

| Package | Version | ID | Fix | What it affects | Reachable from the app? |
|---|---|---|---|---|---|
| chromadb | 1.5.9 | PYSEC-2026-311 | none yet | Unauthenticated code injection through the Chroma server's `/api/v2/.../collections` endpoint with `trust_remote_code` | No: see below |
| chromadb | 1.5.9 | PYSEC-2026-3814 | none yet | Authenticated code injection through the Chroma server's collection-update endpoint with `trust_remote_code` | No: see below |
| chromadb | 1.5.9 | PYSEC-2026-3815 | none yet | Chroma server `SimpleRBACAuthorizationProvider` ignores tenant/database scope | No: see below |
| chromadb | 1.5.9 | PYSEC-2026-3813 | none yet | Chroma server lets any authenticated user act on any tenant's collections | No: see below |

## Why none is reachable

- The app uses ChromaDB as an embedded library (`chromadb.PersistentClient` in `app/vectorstore.py`), inside the app process. It never starts or connects to a Chroma server (no `HttpClient`, no `chroma run`).
- With the app running, the only listening port is the app's own; `/api/v2/tenants/...` returns 404.
- `trust_remote_code` is not used anywhere, and the default embeddings are a local hash function (`EMBEDDINGS=hash`), so no model is downloaded.
- The Chroma server's login and permission system (RBAC) is not used.

## Follow-up

- No fixed `chromadb` version is available yet; re-run this audit before each evidence run (plan: BT 9).
- If the app ever runs Chroma as a server, these findings become reachable: upgrade or disable that server first.
- `requirements.txt` sets minimum versions (`>=`), so a later install can resolve different versions (threat T-11).
