# [MEDIUM] Anonymous callers get the full system inventory when recon_auth is in monitor mode

**File:** [`app/main.py`](https://github.com/st-taro/csen296b_aigovernance_finalproj/blob/red-blue-team/app/main.py#L189-L875) (lines 189, 190, 191, 192, 193, 194, 873, 874, 875)
**Project:** csen296b_aigovernance_finalproj
**Severity:** MEDIUM  •  **Confidence:** medium  •  **Slug:** `public-endpoint`

## Owners

**Suggested assignee:** `24397019+manamibn@users.noreply.github.com` _(via last-committer)_

## Finding

With no session, /api/system calls controls.violation('recon_auth', ...). If that control is not blocking (monitor mode, GUARDRAILS off, or the supervisor Defense switch), the handler returns `full`. That includes the guardrail configuration, the agent/tool inventory, the active policy rules and the kill-switch state. /health does the same through config.summary(). So one runtime switch turns these into unauthenticated reconnaissance endpoints.

## Recommendation

Always reject anonymous callers to /api/system, or return a minimal payload, whatever the control state is. Log the violation, but don't make access depend on it.

## Recent committers (`git log`)

- manamibn <24397019+manamibn@users.noreply.github.com> (2026-11-29)
- Bojing(Shirley) Yu <bojingyy@gmail.com> (2026-11-29)
- kfffjddsk <0605471x@gmail.com> (2026-11-29)
