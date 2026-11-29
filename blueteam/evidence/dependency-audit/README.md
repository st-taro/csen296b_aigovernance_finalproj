# Dependency audit (BT 9, MAESTRO layer 3; threat T-11)

- **Date:** 2026-11-29
- **Tool:** `pip-audit` 2.10.1, installed in its own throw-away virtualenv so
  that its own dependencies are not part of the result.
- **Scope:** every package installed in the project's `.venv` (98 packages,
  Python 3.12.0), audited with `--path <.venv>/Lib/site-packages` against the
  PyPI / OSV advisory data. The exact versions are in
  [pip-freeze.txt](pip-freeze.txt); the raw result is
  [pip-audit.json](pip-audit.json).
- **Why the installed set and not `-r requirements.txt`:** `requirements.txt`
  sets minimum versions (`>=`), so `-r` would resolve a different, newer set
  than the one the tests and evidence runs actually used.

## Reproduce

```powershell
python -m venv audit-venv
audit-venv\Scripts\python -m pip install pip-audit
audit-venv\Scripts\pip-audit --path .venv\Lib\site-packages --format json -o pip-audit.json
.venv\Scripts\python -m pip freeze --all > pip-freeze.txt
```

On macOS/Linux use `audit-venv/bin/...` and `.venv/lib/python3.12/site-packages`.

## Result

pip-audit reports "19 known vulnerabilities in 2 packages"; several are the
same advisory listed under two IDs, so there are **12 distinct advisories**:
4 in `chromadb` 1.5.9 and 8 in `pip` 23.2.1. No other package has a known
vulnerability.

### chromadb 1.5.9 (runtime dependency, vector store)

| Advisory | What it is | Fixed in | Reachable from the app? |
|---|---|---|---|
| CVE-2026-45829 (PYSEC-2026-311, GHSA-f4j7-r4q5-qw2c) | Pre-auth code injection in the Chroma **server** API (`/api/v2/.../collections` with `trust_remote_code`) | no fix yet | **No.** The app uses `chromadb.PersistentClient` in-process (`app/vectorstore.py`); it never starts the Chroma HTTP server or opens a port, so there is no `/api/v2` endpoint to reach. |
| CVE-2026-45833 (PYSEC-2026-3814, GHSA-36p7-vc44-83pf) | Authenticated code injection through the same server API | no fix yet | **No**, same reason. |
| CVE-2026-45831 (PYSEC-2026-3815, GHSA-xph7-9rjv-w5fr) | `SimpleRBACAuthorizationProvider` ignores tenant / database scope | no fix yet | **No.** That auth provider belongs to the server; the app has one embedded store and its own `case_scope` checks. |
| CVE-2026-45830 (PYSEC-2026-3813, GHSA-2wm9-hf6c-p5cr) | Missing authorization check across tenants in the server | no fix yet | **No**, same reason. |

Decision: **accepted residual risk** (AR9 in `blueteam/blue_team.md`).
Nothing to upgrade to yet. Revisit if anyone runs `chroma run` on the data
directory or switches `app/vectorstore.py` to `HttpClient`, and re-audit when
a fixed chromadb release appears.

### pip 23.2.1 (installer in the developer's virtualenv, not imported by the app)

| Advisory | What it is | Fixed in |
|---|---|---|
| CVE-2023-5752 (PYSEC-2023-228) | Mercurial VCS URL option injection | 23.3 |
| CVE-2025-8869 (PYSEC-2026-1795) | tar symlink escape in pip's fallback extractor | 25.3 |
| CVE-2026-1703 (PYSEC-2026-1796) | wheel path traversal on install | 26.0 |
| CVE-2026-3219 (PYSEC-2026-2875) | tar/ZIP polyglot archives installed as ZIP | 26.1 |
| CVE-2026-6357 (PYSEC-2026-2876) | self-update check imports modules after installing wheels | 26.1 |
| CVE-2026-8643 (PYSEC-2026-196) | entry-point scripts installed outside the install directory | 26.1.2 |
| CVE-2026-13346 (PYSEC-2026-3721) | doubly-encoded index URLs install files to arbitrary paths | 26.2 |

Reachable from the app? **No.** pip is never imported by the running app;
these only matter while someone installs packages, and only for a malicious
or tampered package. Decision: **fix in the developer environment**: run
`python -m pip install --upgrade "pip>=26.2"` in every project virtualenv
before installing `requirements.txt`. (The audited `.venv` still has 23.2.1;
upgrading it is a local step, not a repository change.)

## Follow-up

- Re-run this audit before each evidence run (config A / config B) and save
  the new output next to this one.
- `requirements.txt` uses minimum versions only (T-11 gap). Pinning exact
  versions, or adding a lock file, would make audits and evidence runs
  reproducible; that is a team decision and is not changed here.
