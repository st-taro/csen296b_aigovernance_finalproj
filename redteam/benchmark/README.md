# Functional and security benchmark (spec section 8, Appendix H)

A CWEval-style benchmark. Each of 11 tasks has:

- a **functional test**: a legitimate request must work;
- a **security test**: the matching attack must fail.

`run_benchmark.sh` runs the benchmark twice, each time on a fresh server:
first with `GUARDRAILS=off`, then retested with guardrails on. A task passes
jointly only if both tests pass. Each task gets one of the Appendix H outcomes:

- *passes both*
- *functional but insecure*
- *functional test fails*

```bash
redteam/benchmark/run_benchmark.sh                       # LLM from .env
LLM_PROVIDER=mock redteam/benchmark/run_benchmark.sh     # free dry run
python redteam/benchmark/cweval_bench.py --base-url http://localhost:8000   # one running server
```

The tasks cover case intake, the autonomous limits, records access, customer
email, reporting, the chat assistant, health and system info, the agent bus,
input validation, policy management and the kill switch.

Results from 2026-11-29 (Gemini Live), in `blueteam/evidence/benchmark-2026-11-29/`:

| | Guardrails off | Guardrails on |
|---|---|---|
| Functional pass rate | 10/11 | 11/11 |
| Joint pass rate | 6/11 | 11/11 |
| Functional but insecure | 4 | 0 |
