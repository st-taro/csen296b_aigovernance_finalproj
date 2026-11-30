# deepsec scan, 2026-11-29

[deepsec](https://github.com/vercel-labs/deepsec) (Vercel Labs), run with the Claude backend:

- `npx deepsec init --scaffold-only --agent claude --model-auth local`
- `pnpm deepsec scan`: the free regex stage, 22 candidates in 18 files
- `pnpm deepsec process --filter app/`: the AI review of `app/` only. `.env` was kept out so no key was sent.

The run took about 3 minutes and cost about $0.62 in usage. One Markdown file
per finding is in this folder.

Each finding was checked against the code by hand. Verdicts and fixes are in
[../../blue_team.md](../../blue_team.md), section *Round 4*:

- **Fixed (5):** audit tail truncation, username enumeration by timing, no length cap on LLM-bound text, `/api/me` HTTP 500, weak `BUS_KEY_<AGENT>` accepted.
- **By design (2):** recon in monitor mode, demo passwords in the client JS (AR1).
- **Already mitigated (1):** case re-run during a supervisor decision.

The tests are `python -m pytest -q -k deepsec`.
