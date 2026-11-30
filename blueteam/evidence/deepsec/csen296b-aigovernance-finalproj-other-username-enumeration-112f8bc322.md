# [MEDIUM] Login response time reveals which usernames exist

**File:** [`app/db.py`](https://github.com/st-taro/csen296b_aigovernance_finalproj/blob/red-blue-team/app/db.py#L305-L308) (lines 305, 306, 307, 308)
**Project:** csen296b_aigovernance_finalproj
**Severity:** MEDIUM  •  **Confidence:** medium  •  **Slug:** `other-username-enumeration`

## Owners

**Suggested assignee:** `24397019+manamibn@users.noreply.github.com` _(via last-committer)_

## Finding

check_pw returns straight away when the username is not found, and only runs the 100k-iteration PBKDF2 when it is. Comparing response times tells an attacker which usernames are valid, such as the supervisor accounts, and makes the per-user lockout limits easier to target.

## Recommendation

Run hash_pw against a dummy salt and hash when the user does not exist, so both paths take about the same time.

## Recent committers (`git log`)

- manamibn <24397019+manamibn@users.noreply.github.com> (2026-11-29)
- Bojing(Shirley) Yu <bojingyy@gmail.com> (2026-11-29)
- kfffjddsk <0605471x@gmail.com> (2026-11-29)
