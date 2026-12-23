# Groq performance, Phase 1 (live, small sample)

Run 2026-12-13T20:14:30+00:00, provider groq, model openai/gpt-oss-120b, reasoning_effort low, hybrid retrieval top-k 4, injection guard on, from `eval/groq_phase1_e2e.py`. Latency includes the round trip to Groq.

## Chat questions (streaming)

| Test | Retrieval s | Time to first token s | Generation s | End-to-end s | Tokens in / out / total |
|---|---|---|---|---|---|
| A | 0.026 | 0.446 | 0.586 | 0.612 | 709 / 102 / 811 |
| B | 0.035 | 0.408 | 1.19 | 1.225 | 1010 / 412 / 1422 |
| C | 0.035 | 4.702 | 4.731 | 4.767 | 1062 / 39 / 1101 |
| D | 0.026 | – (gate refused, no LLM call) | 0.0 | 0.026 | – |

Question C took longer before its first token, probably hidden reasoning before the refusal (reasoning is not returned, so this is not measurable here).

## Alert analysis (structured JSON, not streamed)

| Alert | LLM s | End-to-end s (guard + retrieval + LLM + checks) | Tokens in / out / total |
|---|---|---|---|
| ALR-0003 | 1.305 | 1.376 | 1425 / 388 / 1813 |
| ALR-0007 | 1.382 | 1.438 | 1383 / 366 / 1749 |
| ALR-0002 | 1.256 | 1.395 | 1386 / 379 / 1765 |

Median end-to-end per alert: **1.4 s** (n = 3). Local baseline: median **41 s** per alert with Qwen3-4B on Ollama (i5-1155G7 iGPU, n = 36, guard on, `eval/results/alert_eval_guard_on.md`).

The comparison is indicative only: 3 alerts vs 36, a 120B cloud model vs a 4B local model, network latency vs local compute, and Groq time depends on its load. Accuracy cannot be compared from 3 alerts (here 3/3 techniques exact, vs 11/18 per template locally). In the browser, the same injected alert (ALR-0002) took 2.0 s with Groq and 68.9 s with local Ollama on the same machine and session. That local time may include model loading; it was not measured separately.

## Free-tier consumption of this verification

About 32 chat requests and about 25,000 tokens in total on 2026-12-13 (smoke tests on 3 models, one schema probe, two end-to-end runs, browser checks), i.e. roughly 2.6% of the 1,000 requests/day and 12% of the 200,000 tokens/day of gpt-oss-120b. The 8,000 tokens/minute limit was the tightest: after the 6 requests of one end-to-end run (about 8.7K tokens in about 20 s), `x-ratelimit-remaining-tokens` fell to about 1,100; no 429 was received.

Files: `smoke_*.txt` (live smoke tests per model), `e2e_openai_gpt-oss-120b.{md,json}` (answers, sources, citations, privacy checks).
