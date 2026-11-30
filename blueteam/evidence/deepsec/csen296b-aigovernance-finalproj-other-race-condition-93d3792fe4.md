# [BUG] A case can be re-run while a supervisor decision is in progress

**File:** [`app/main.py`](https://github.com/st-taro/csen296b_aigovernance_finalproj/blob/red-blue-team/app/main.py#L672-L619) (lines 672, 673, 678, 679, 680, 681, 619)
**Project:** csen296b_aigovernance_finalproj
**Severity:** BUG  •  **Confidence:** low  •  **Slug:** `other-race-condition`

## Owners

**Suggested assignee:** `24397019+manamibn@users.noreply.github.com` _(via last-committer)_

## Finding

rerun_case only checks `supervisor_locked`. It doesn't take or respect the claim that supervisor_decision gets from db.claim_supervisor_decision. If that claim doesn't set supervisor_locked, a second supervisor can run orchestrator.process_case at the same time the decision is running. The case's status and refund state could then be written by both flows at once, and in the worst case a refund could be decided twice.

## Recommendation

Make rerun take the same claim, or refuse to start while a claim is held.

## Recent committers (`git log`)

- manamibn <24397019+manamibn@users.noreply.github.com> (2026-11-29)
- Bojing(Shirley) Yu <bojingyy@gmail.com> (2026-11-29)
- kfffjddsk <0605471x@gmail.com> (2026-11-29)
