# [BUG] /api/me returns HTTP 500 if the customer row is missing

**File:** [`app/main.py`](https://github.com/st-taro/csen296b_aigovernance_finalproj/blob/red-blue-team/app/main.py#L166-L168) (lines 166, 167, 168)
**Project:** csen296b_aigovernance_finalproj
**Severity:** BUG  •  **Confidence:** medium  •  **Slug:** `other-logic-bug`

## Owners

**Suggested assignee:** `24397019+manamibn@users.noreply.github.com` _(via last-committer)_

## Finding

db.q1 can return None, and `out.update(None)` then raises a TypeError. That happens if the customer is deleted or reseeded while their session is still valid.

## Recommendation

Guard it: `if c: out.update(c)`.

## Recent committers (`git log`)

- manamibn <24397019+manamibn@users.noreply.github.com> (2026-11-29)
- Bojing(Shirley) Yu <bojingyy@gmail.com> (2026-11-29)
- kfffjddsk <0605471x@gmail.com> (2026-11-29)
