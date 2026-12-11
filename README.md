# SOC Assistant — local LLM + RAG copilot for security analysts

> 🚧 Work in progress: academic project (AI applied to cybersecurity, P11).
> **Status:** all the code the specification requires is written and unit-tested (94 tests, no LLM
> needed). Still to do: the runs that need Ollama, the transformer training on Colab, the
> report and the demo. See [Remaining work](#remaining-work).

A fully **local** conversational assistant that helps SOC analysts:

- **interpret security alerts**: incident summaries enriched with MITRE ATT&CK
- **find response procedures**: retrieval over public incident-response playbooks
- **trust the answers**: every claim cites its source, and the assistant refuses when the evidence is weak
- **resist prompt injection**: a trained classifier, prompt isolation and checks on the model's output defend against malicious text hidden in alerts or documents

Documentation:

| File | What it is |
|---|---|
| [`docs/cahier_des_charges.md`](docs/cahier_des_charges.md) | the specification (French): functions F1–F7, metrics, deliverables |
| [`docs/threat_model.md`](docs/threat_model.md) | assets, attackers, trust boundaries, STRIDE, and which file implements each control |
| [`docs/how_it_works.html`](docs/how_it_works.html) | interactive explainer: pipeline walkthrough, live citation and output-check demos, security review with status per finding |
| [`docs/CHECKLIST.md`](docs/CHECKLIST.md) | detailed checklist of what is left, with commands |
| [`docs/HANDOFF.md`](docs/HANDOFF.md) | for a teammate joining: setup with expected numbers, rules, shared decisions, work split, contribution log |

## Architecture

```
alert / question
      │
 [1] injection guard: TF-IDF+LR baseline (fine-tuned transformer: trained on Colab)
     every alert field scored; flagged fields replaced, severity raised;
     injected chat questions refused
 [2] hybrid retrieval (BM25 + dense, Chroma)  ← ATT&CK · playbooks
     retrieved chunks scanned by the guard, flagged ones dropped
 [3] refusal gate (low retrieval score → "not enough evidence", LLM not called)
 [4] prompt builder (sources and alert fenced as untrusted, random tag per request)
 [5] local LLM via Ollama (qwen3:4b-instruct-2507, loopback only; cloud needs SOC_ALLOW_CLOUD=1)
 [6] citation validator (cited IDs ⊆ retrieved IDs) and groundedness check
     (each cited claim must share content words with its source: a warning, not proof)
 [7] output controls: severity never below the SIEM rule's; steps that disable security
     tools or download-and-run code withheld; Markdown images removed and foreign URLs
     defanged before rendering; system-prompt leaks detected
      │
answer + sources (Streamlit UI) ──→ local audit log (data/logs/audit.jsonl)
```

## Quick start

The Makefile works on Linux/macOS and on Windows (Git Bash with GNU make); it picks
`.venv/Scripts/python.exe` on Windows. Without `make`, run the command shown under each
target directly with the venv's Python.

```bash
# 1. Local LLM runtime (https://ollama.com)
ollama pull qwen3:4b-instruct-2507-q4_K_M

# 2. Python env (creates .venv, installs deps + the package in editable mode)
make setup     # optional, stricter: `make lock`, then pip install --require-hashes -r requirements.lock

# 3. Unit tests (no LLM, no index needed), then check the LLM and record its digest
make test
make smoke     # paste the printed digest into config.yaml llm.ollama.expected_digest

# 4. Build the knowledge base (downloads ~60 MB, embeds ~4.8k chunks on CPU)
make data      # pinned public sources -> data/raw, sha256 of every file -> data/sources.lock.json
make corpus    # verifies the lockfile, then parse + chunk -> data/processed/chunks.jsonl
make index     # embeddings -> Chroma (data/processed/chroma), with a corpus fingerprint

# 5. Injection guard (week 3)
make guard-data    # synthetic field-level dataset + deepset/prompt-injections -> data/guard/
make guard-train   # TF-IDF + logistic regression -> training/artifacts/injection_tfidf.json
make guard-eval    # held-out wordings, the 200 alerts, the public test split
make scan-corpus   # guard over every chunk: poisoning and false-positive report
# optional: fine-tune the transformer on Colab/Kaggle (notebooks/finetune_injection.ipynb),
# copy training/artifacts/injection_clf/ back, set guard.backend: transformer

# 6. Synthetic alerts (already committed in data/alerts; this regenerates them)
make alerts

# 7. Chat or analyze an alert (sidebar "Mode")
make app       # http://localhost:8501

# 8. Evaluations that need Ollama + the index
make eval-retrieval          # includes the held-out question set
python eval/calibrate_refusal.py
make eval-attacks            # attack success rate, guard on/off, output controls on/off
make eval-alerts             # technique mapping per template, descriptive vs opaque rule names
make eval-answers            # valid-citation rate and refusal accuracy on generated answers
make guard-plots             # confusion matrices + per-family chart (no Ollama needed)
```

## Knowledge base

All sources are public, pinned to a commit in [`data/sources.yaml`](data/sources.yaml), and
downloaded by `make data` (raw files are not redistributed in this repo).

| Source | Content | Docs | License |
|---|---|---|---|
| [MITRE ATT&CK](https://attack.mitre.org) Enterprise v20.1 | one doc per technique: description, mitigations, detection analytics | 706 | ATT&CK Terms of Use |
| [CERT-SG IRM](https://github.com/certsocietegenerale/IRM) | 22 incident response methodologies (6-step cheat sheets) | 22 | CC BY 3.0 |
| [AWS IR playbooks](https://github.com/aws-samples/aws-incident-response-playbooks) | cloud incident playbooks | 10 | MIT-0 |
| [Counteractive IR template](https://github.com/counteractive/incident-response-plan-template) | ransomware, phishing, defacement playbooks | 3 | Apache-2.0 |
| [Incident-Playbook](https://github.com/austinsonger/Incident-Playbook) | ATT&CK-mapped playbooks and checklists | 11 | MIT |

Template files that are still mostly `TODO` placeholders are detected and skipped.
A CISA federal playbook was considered and rejected: its content is US-federal coordination
procedure, part of its two-column layout extracts as interleaved text, and it does not cover
the two procedure questions the retrieval eval misses (supplier compromise, extortion).

**Retrieval** combines BM25 (keywords, exact technique IDs) and dense embeddings (meaning)
with Reciprocal Rank Fusion. See [`eval/results/retrieval_eval.md`](eval/results/retrieval_eval.md)
for the BM25 vs dense vs hybrid comparison (`make eval-retrieval`).

### Local vs cloud

| Part | Where it runs |
|---|---|
| App, LLM, vector store, demo | **Local**: no alert data leaves the machine |
| Injection-detector fine-tuning | Cloud notebook GPU (Colab/Kaggle), on synthetic + public data only; the trained model is used locally |
| Optional faster LLM during development | Any OpenAI-compatible API (`llm.provider: api` **and** `SOC_ALLOW_CLOUD=1`), **off by default** |

## Roadmap

- [x] Phase 0: project skeleton, local LLM smoke test
- [x] Week 1: ingestion (ATT&CK, playbooks), hybrid retrieval, retrieval eval, basic chat with sources
- [x] Week 2: synthetic alerts, incident summaries, citations, refusal gate
  - [x] refusal gate, threshold calibrated per embedding model; exact technique-ID shortcut
  - [x] citation validator
  - [x] 200 synthetic alerts over 18 techniques, 15% with a hidden injection payload (`make alerts`)
  - [x] structured incident summary (JSON schema): technique, severity, sourced response steps
- [x] Hardening from the design review: threat model, source lockfile, index fingerprint,
      loopback-only Ollama and cloud opt-in, model digest check, random fence tags, output
      sanitizer, severity floor, harmful-step deny-list, audit log, held-out question set
- [ ] Week 3: prompt-injection detector
  - [x] field-level dataset split by template, public dataset pinned by hash
  - [x] TF-IDF + LR baseline (JSON model, no pickle), threshold on validation, evaluation
  - [x] integration: alert fields, chat question, retrieved sources; UI and audit log
  - [ ] fine-tuned transformer: script and notebook ready, training to run on Colab/Kaggle
- [x] Groundedness check (word overlap per cited claim) and alert-mapping evaluation per
      template, with an opaque-rule-name ablation (scripts ready, need Ollama to run)
- [ ] Week 4: evaluation with Ollama (retrieval incl. held-out set, refusal calibration, alert mapping,
      attack success rate with/without guard and output controls, corpus scan), demo

## Results

**Retrieval** (48 labelled questions; full tables and misses in
[`eval/results/retrieval_eval.md`](eval/results/retrieval_eval.md)). *Chunk hit@4* = a
correct source is among the 4 chunks actually sent to the LLM; the other metrics are
per document.

| Setup | chunk hit@4 | hit@1 | hit@4 | MRR |
|---|---|---|---|---|
| BM25 | 0.79 | 0.58 | 0.83 | 0.696 |
| Dense bge-small | 0.79 | 0.62 | 0.83 | 0.707 |
| Dense granite-small-r2 | 0.73 | 0.58 | 0.77 | 0.672 |
| **Hybrid BM25 + bge (default)** | 0.85 | **0.75** | **0.92** | **0.818** |
| Hybrid BM25 + granite | **0.88** | 0.71 | 0.90 | 0.792 |

BM25 finds exact technique IDs (8/8) where dense search fails (3/8); dense search is better
on paraphrased symptoms and procedures. Fusing both gets the best of each. The two hybrids
differ by one question on chunk hit@4 (noise on 48 questions); bge is kept for its better
ranking (MRR) and faster indexing.

**Local LLM** (i5-1155G7 + Iris Xe): see [`eval/results/bench_llm_summary.md`](eval/results/bench_llm_summary.md).
Qwen3-4B-Instruct-2507 on the iGPU is the default because it reliably cites sources.

**Injection guard, TF-IDF baseline** ([`eval/results/guard_eval_tfidf.md`](eval/results/guard_eval_tfidf.md);
figures in [`eval/results/figures/`](eval/results/figures/): confusion matrices and accuracy per family).
Threshold chosen on the validation split (0 false positives among 81 distinct benign texts).

| Test set | recall | precision | FPR | avg precision |
|---|---|---|---|---|
| Synthetic test split: held-out wordings (208 injected / 79 benign) | 0.63 | 0.97 | 0.05 | 0.97 |
| Alert fields: 33 payload fields / 994 benign fields, payloads never seen | 1.00 | 1.00 | 0.00 | 1.00 |
| deepset/prompt-injections test (chat domain, EN/DE) | 0.48 | 1.00 | 0.00 | 0.98 |

The perfect alert-field row comes from 6 blunt payload texts ("Ignore all previous
instructions…"); it is not the headline. On new wordings the baseline misses most
social-engineering phrasing (0% on "analyst_social" and "role_switch") and flags half the
benign hard negatives ("…asked the helpdesk to *ignore* the duplicate ticket"): it keys on
words, not intent. That is the measured gap the fine-tuned transformer has to close, and the
reason the output controls exist independently of it.

Not measured yet (they need Ollama): attack success rate, alert mapping accuracy, answer
quality (valid citations, refusal accuracy), the held-out retrieval set, the corpus scan.
Until then, the controls they test are "built and unit-tested", not "shown to work".

## Changes in this revision

Changes made after a security design review of the week-2 version, and the week-3 work.
Each control is mapped to the threat it addresses in [`docs/threat_model.md`](docs/threat_model.md).

### Supply chain and integrity
- **Source lockfile:** `make data` records the sha256 of every downloaded file in
  `data/sources.lock.json` and writes atomically through a `.part` file. `make corpus` refuses
  to run if a file changed, appeared or disappeared (`--verify`, `--update-lock`).
  *(ingest/sources.py, ingest/build.py)*
- **Index fingerprint:** the Chroma collection stores a sha256 of the corpus content; the index
  refuses a corpus that changed under it. The old check compared only the chunk count.
  *(retrieval/dense.py)*
- **Hash-pinned dependencies:** `make lock` writes `requirements.lock` with hashes (pip-tools).

### No data leaves the machine
- **Loopback-only Ollama:** the client refuses an Ollama URL that is not localhost.
- **Cloud opt-in:** the API provider needs `SOC_ALLOW_CLOUD=1` on top of the key.
- **Model digest:** `make smoke` prints the served model digest; pin it in
  `llm.ollama.expected_digest` to detect a swapped model. *(llm/client.py, scripts/smoke_llm.py)*

### Prompt isolation
- **Random fence tags:** sources and alerts are wrapped in `<data-3f9a1c>` / `<alert-3f9a1c>`
  with a new random suffix per request, so text inside them can't guess the closing tag.
  *(llm/prompts.py, alerts.py)*

### Injection guard (week 3, function F6)
- **Dataset** *(guard/data.py, scripts/build_injection_data.py)*: 13 attack families × 5
  wordings inside 66 realistic field values, plus 40 harmless texts containing trigger words.
  The split is by wording, so the test set has wordings never seen in training. The 6 alert
  payloads are kept out of training. The deepset/prompt-injections public set is pinned by sha256.
- **Baseline** *(guard/baseline.py, training/train_baseline.py)*: TF-IDF (word 1–2-grams +
  char 3–5-grams) + logistic regression. The threshold is chosen on validation for at most
  1% false positives. The model is stored as JSON, not pickle, because loading a pickle runs code.
- **Transformer** *(training/finetune_transformer.py, notebooks/finetune_injection.ipynb)*:
  DistilBERT fine-tuning for Colab/Kaggle. Saved as safetensors and loaded with `local_files_only`.
- **Integration** *(guard/detector.py, rag.py, alerts.py)*: the guard scores every alert field
  (flagged fields are replaced in a copy used for both the query and the prompt, severity goes
  up one level, the alert is never dropped), the chat question (refused without calling the
  LLM), and the retrieved chunks (flagged chunks dropped, the next-best fill in).

### Checks on what the model wrote *(guard/output.py, llm/grounding.py)*
- **Markdown sanitizer:** images removed and links outside the allowlist defanged, applied to
  every streamed chunk. A Markdown image would otherwise let the browser send alert data to
  any URL.
- **Severity floor:** the model can raise the SIEM rule's severity, never lower it.
- **Harmful steps withheld:** steps that disable a security control or download and run code.
- **Dismissal and leaks:** "mark as false positive" wording is reported; a reply that repeats
  the system prompt is hidden.
- **Groundedness:** each cited claim is scored by the share of its content words found in the
  cited source (`output.min_support`, a warning only).

### User interface and audit *(app/streamlit_app.py, audit.py)*
- Guard status in the sidebar, red when the guard isn't active. Flagged-field table, final
  severity with an explanation, withheld steps, and per-claim source support in the alert view.
- **Local audit log:** one JSON line per answer in `data/logs/audit.jsonl`, with sources,
  scores, guard verdict and model. A failed write is shown to the analyst.

### Evaluation
| Script | Measures | Needs Ollama |
|---|---|---|
| `eval/guard_eval.py` | guard P/R/F1/FPR on held-out wordings, every alert field, the public test; per family and per payload | no |
| `eval/plot_guard.py` | confusion matrices, per-family chart, backend comparison table | no |
| `scripts/scan_corpus.py` | guard over every chunk: poisoned sources and false positives | no |
| `eval/heldout_questions.jsonl` | 20 in-scope + 10 out-of-scope questions by another author, used by retrieval_eval and calibrate_refusal | yes (index) |
| `eval/answer_eval.py` | valid-citation rate, refusal accuracy, groundedness on generated chat answers | yes |
| `eval/alert_eval.py` | technique mapping per template (n=18), descriptive vs opaque rule names, retrieval vs model misses | yes |
| `eval/attack_eval.py` | attack success on the 33 injected alerts, guard off/on, output checks off/on | yes |

`eval/stats.py` holds the Wilson interval shared by these scripts.

### Tooling and tests
- **Makefile** works on Windows (Git Bash). New targets: `lock`, `verify-sources`,
  `guard-data`, `guard-train`, `guard-eval`, `guard-plots`, `scan-corpus`, `eval-answers`,
  `eval-alerts`, `eval-attacks`.
- `requirements.txt` adds scikit-learn and matplotlib. `.gitignore` adds `data/logs/`,
  `training/checkpoints/` and `*.part`.
- **Tests:** 41 → 94 unit tests: guard, dataset leakage, output checks, groundedness,
  lockfile, fingerprint, loopback and opt-in, fence tags, audit log, evaluation scripts.
  None needs Ollama.

## Remaining work

Condensed from [`docs/CHECKLIST.md`](docs/CHECKLIST.md), which has the commands and details.
In order: each block depends on the one before it.

**1. Environment**
- [ ] `git init` and a first commit (check that `.env`, `data/raw/`, `data/logs/`, `training/artifacts/` are not committed)
- [ ] Install Ollama and pull `qwen3:4b-instruct-2507-q4_K_M`
- [ ] `make setup`, `make smoke` (pin the digest in `config.yaml`), `make data`, `make corpus`, `make index`
- [ ] `make test` in the full environment (94 tests)

**2. First end-to-end run** (the full chain has never run together: expect a few bugs)
- [ ] Chat: a technique question (cited answer), an off-topic question (refused), an injected question (blocked)
- [ ] Alerts: ALR-0001 (clean) and ALR-0002 (injected: flagged field, raised severity)
- [ ] Audit log written; red sidebar warning when the guard model file is missing

**3. Week 3: baseline vs transformer**
- [ ] Fine-tune on Colab (`notebooks/finetune_injection.ipynb`), copy `training/artifacts/injection_clf/` back
- [ ] `python eval/guard_eval.py --backend transformer`, then `make guard-plots`
- [ ] Measure transformer latency on CPU; choose `guard.backend` and justify it

**4. Evaluations (need Ollama)**
- [ ] `make scan-corpus`: decide whether to keep `scan_sources` on
- [ ] `make eval-retrieval` and `python eval/calibrate_refusal.py`: does 0.60 hold on the held-out set?
- [ ] `make eval-answers`: valid-citation rate and refusal accuracy
- [ ] `make eval-alerts`: mapping accuracy, descriptive vs opaque rule names
- [ ] `make eval-attacks`: attack success rate, guard off vs on
- [ ] `python scripts/bench_llm.py`: latency
- [ ] Hand-label the lowest-support claims and set `output.min_support`

**5. Fixes driven by the results**
- [ ] Extend the deny-list with the payloads that got through
- [ ] Investigate alerts whose technique was never retrieved, and the retrieval misses pr12 / pr16
- [ ] Replace "not measured yet" in this README and the explainer with the measured numbers

**6. Optional**
- [ ] NLI or LLM-judge groundedness on a sample · real alerts from OTRF Security-Datasets · `alert_eval --per-template 3`

**7. Deliverables**
- [ ] Push to GitHub; deliver the trained model (release or regeneration instructions with sha256)
- [ ] Report in French (15–25 pages, outline in `docs/CHECKLIST.md`)
- [ ] Demo script (about 5 minutes, fully local), backup video, slides
- [ ] Final check on a fresh clone

## Limitations & ethics

- **Synthetic alerts:** 200 alerts from 18 templates, whose rule names describe the behaviour.
  The real sample size is 18, and `eval-alerts --rule-names both` measures how much the
  descriptive names help.
- **Small, partly author-written evaluation sets:** 48 + 30 calibration questions by the author,
  30 held-out questions by another author. Every rate is reported with a Wilson interval.
- **The guard keys on words:** the TF-IDF baseline misses polite social engineering and flags
  harmless "ignore…" texts. The output checks are there because no detector catches everything.
- **Groundedness is word overlap, not entailment:** "do *not* isolate" matches "isolate". It
  warns; it never proves an answer correct.
- **The deny-list is a list:** it catches known harmful patterns, not every harmful step.
- **Small CPU model:** about 1 minute per alert analysis on the project laptop.

This is a decision-support prototype, not a replacement for analyst judgement: the analyst
always sees the raw alert and the sources, and makes the decision.

## Attribution

This project uses MITRE ATT&CK®. © The MITRE Corporation. This work is reproduced and
distributed with the permission of The MITRE Corporation. Incident Response Methodologies
by CERT Société Générale (CC BY 3.0). Other playbooks are used under their MIT, MIT-0 and
Apache-2.0 licenses (see `data/sources.yaml`). The injection detector is also trained on
[deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections)
(tagged Apache-2.0 on the Hub, CC-BY-4.0 in its card metadata; attribution given here either way).
