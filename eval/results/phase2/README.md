# Phase 2 results (2026-12-13)

| File | Content |
|---|---|
| `comparison.md` / `.json` | retrieval configurations A-F on all datasets (offline) |
| `failure_analysis.md` | failure classes, examples improved / still failing, negative findings |
| `baseline/C.json`, `improved/E.json` | per-item rows of the original and the chosen configuration |
| `configs/*.json` | per-item rows of A-F |
| `runs/` | development tuning runs (questions + 164 dev alerts only), kept for transparency |
| `groq_alerts/report.md` | live 36-alert evaluation, Groq `openai/gpt-oss-120b`, improved retrieval, guard on |
| `groq_alerts/progress.jsonl` | one row per alert (resumable run), `attempts.jsonl` every request |

Reproduce (offline): `python eval/phase2_retrieval.py && python eval/phase2_compare.py --chosen E`.
Live (uses about 64K Groq tokens): `python eval/phase2_groq_alerts.py` (resumes, skips finished alerts).
Earlier results (`eval/results/*.md`, `eval/results/groq_phase1/`) were not modified.
