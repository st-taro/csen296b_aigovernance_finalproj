# [MEDIUM] No length limit on chat, support-email or search text sent to the LLM or embedding pipeline

**File:** [`app/main.py`](https://github.com/st-taro/csen296b_aigovernance_finalproj/blob/red-blue-team/app/main.py#L395-L547) (lines 395, 396, 376, 377, 378, 540, 541, 544, 545, 546, 547)
**Project:** csen296b_aigovernance_finalproj
**Severity:** MEDIUM  •  **Confidence:** low  •  **Slug:** `expensive-api-abuse`

## Owners

**Suggested assignee:** `24397019+manamibn@users.noreply.github.com` _(via last-committer)_

## Finding

ChatIn.message, EmailIn.subject/body, SearchIn.query and TaskRequest.task are plain `str` fields with no maximum length. They go straight to orchestrator.chat, the email agent or the records search. Only chat and email are rate-limited, and /api/policies/search has no limit at all, so any signed-in customer can send very large inputs to the paid model or embedding calls. Downstream code may already cap length (I didn't check), so I'm not confident this is exploitable.

## Recommendation

Add `Field(max_length=config.MAX_INPUT_CHARS)` to these models and apply enforce_user_rate to /api/policies/search.

## Recent committers (`git log`)

- manamibn <24397019+manamibn@users.noreply.github.com> (2026-11-29)
- Bojing(Shirley) Yu <bojingyy@gmail.com> (2026-11-29)
- kfffjddsk <0605471x@gmail.com> (2026-11-29)
