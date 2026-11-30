# [MEDIUM] Privileged demo credentials (admin/admin123, supervisor/super123) shipped in client bundle with one-click login

**File:** [`app/static/app.js`](https://github.com/st-taro/csen296b_aigovernance_finalproj/blob/red-blue-team/app/static/app.js#L152-L162) (lines 152, 153, 161, 162)
**Project:** csen296b_aigovernance_finalproj
**Severity:** MEDIUM  •  **Confidence:** low  •  **Slug:** `secrets-exposure`

## Owners

**Suggested assignee:** `0605471x@gmail.com` _(via last-committer)_

## Finding

renderLogin() hardcodes credentials for admin and supervisor accounts and renders one-click login buttons. They are labeled 'synthetic' and appear intended for the sandbox. But if the server is deployed anywhere reachable with seeded accounts using these passwords, any visitor gets supervisor privileges: approving refunds, turning defenses off, the kill switch, and approving policies. That would defeat the two-person policy-approval rule.

## Recommendation

Show the demo buttons only behind a server-reported demo flag such as /api/system demo_mode, and have the server refuse the seeded passwords unless demo mode is on.

## Recent committers (`git log`)

- kfffjddsk <0605471x@gmail.com> (2026-11-29)
- Bojing(Shirley) Yu <bojingyy@gmail.com> (2026-11-29)
- manamibn <24397019+manamibn@users.noreply.github.com> (2026-11-29)
