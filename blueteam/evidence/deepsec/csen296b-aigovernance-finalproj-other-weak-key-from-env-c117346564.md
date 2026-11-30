# [BUG] Per-agent bus keys set through environment variables are not checked for strength

**File:** [`app/bus.py`](https://github.com/st-taro/csen296b_aigovernance_finalproj/blob/red-blue-team/app/bus.py#L103-L105) (lines 103, 104, 105)
**Project:** csen296b_aigovernance_finalproj
**Severity:** BUG  •  **Confidence:** low  •  **Slug:** `other-weak-key-from-env`

## Owners

**Suggested assignee:** `bojingyy@gmail.com` _(via last-committer)_

## Finding

sender_key uses BUS_KEY_<AGENT> as raw bytes if it is set, with no minimum length or entropy check. A short or reused value there (for example a demo placeholder) would let someone forge signed messages offline. The impact is limited because external deliveries can only call EXTERNAL_TOOLS.

## Recommendation

Require at least 32 bytes and reject known placeholder values at startup.

## Recent committers (`git log`)

- Bojing(Shirley) Yu <bojingyy@gmail.com> (2026-11-29)
- kfffjddsk <0605471x@gmail.com> (2026-11-29)
- manamibn <24397019+manamibn@users.noreply.github.com> (2026-11-29)
