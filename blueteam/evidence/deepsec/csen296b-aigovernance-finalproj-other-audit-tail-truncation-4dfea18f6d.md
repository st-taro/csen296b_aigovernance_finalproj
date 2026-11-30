# [MEDIUM] Deleting the newest audit rows is not detected, and the next verify anchors the shortened log

**File:** [`app/audit.py`](https://github.com/st-taro/csen296b_aigovernance_finalproj/blob/red-blue-team/app/audit.py#L70-L181) (lines 70, 94, 104, 105, 106, 107, 181)
**Project:** csen296b_aigovernance_finalproj
**Severity:** MEDIUM  •  **Confidence:** medium  •  **Slug:** `other-audit-tail-truncation`

## Owners

**Suggested assignee:** `0605471x@gmail.com` _(via last-committer)_

## Finding

_check_anchors only checks rows that already have an anchor. Someone who can write app.db can delete or rewrite rows after the last anchor (up to AUDIT_ANCHOR_EVERY-1 rows) and recompute their hashes. verify_chain then passes, and because the head seq no longer matches the last anchor, it calls _write_anchor(head_seq, prev). That signs the tampered head as the trusted state. Removing the most recent entries, which are often the ones that record an attack, goes unnoticed.

## Recommendation

Anchor every row, or at least anchor the head on every write that matters. Keep an anchored row count that only goes up, and flag any head seq below the highest anchored seq. Do not write a new anchor from within verify without first checking it against an independent record.

## Recent committers (`git log`)

- kfffjddsk <0605471x@gmail.com> (2026-11-29)
- Bojing(Shirley) Yu <bojingyy@gmail.com> (2026-11-29)
- ~ <~> (2026-11-08)
