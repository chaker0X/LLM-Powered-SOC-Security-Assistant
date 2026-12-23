# Phase 2 retrieval comparison

All numbers come from `eval/phase2_retrieval.py` (offline, no LLM call). It runs the app's full retrieval step: RagPipeline.retrieve for questions, and AlertAnalyzer.prepare for alerts, with the injection guard on and the Groq context budget. Metric definitions are in the script header. Context = the 4 sources sent to the LLM.

**Development vs final data.** The Phase 2 parameters were chosen on the **48 questions** and the **164 development alerts**, so those numbers are optimistic for D-F. The **36 frozen evaluation alerts** were never used for tuning, but they come from the same 18 templates as the development alerts. The **holdout** (21 questions, 10 alerts) was written before any change and never used for tuning; it is the fairest test, but it is small.

Run-to-run variance: Chroma's approximate (HNSW) search can move one candidate between processes; differences of about one question (0.02 on 48) are within noise.

| Config | Description |
|---|---|
| A | BM25 only (baseline pipeline) |
| B | Dense only (baseline pipeline) |
| C | Original hybrid (baseline, current default) |
| D | Improved hybrid: query processing, weighted RRF, pool 40, de-dup |
| E | D + source-aware selection |
| F | E + deterministic reranking |

## 48 labelled questions (development)

| Metric | A | B | C | D | E | F |
|---|---|---|---|---|---|---|
| doc Hit@1 | 0.58 | 0.77 | 0.79 | 0.79 | 0.81 | 0.81 |
| doc Hit@3 | 0.79 | 0.92 | 0.88 | 0.88 | 0.88 | 0.88 |
| doc Hit@4 | 0.83 | 0.94 | 0.92 | 0.90 | 0.90 | 0.90 |
| doc Hit@5 | 0.88 | 0.94 | 0.92 | 0.92 | 0.92 | 0.92 |
| doc MRR | 0.696 | 0.842 | 0.844 | 0.846 | 0.857 | 0.857 |
| chunk ctx Hit@4 | 0.79 | 0.90 | 0.88 | 0.90 | 0.90 | 0.90 |
| chunk ctx MRR | 0.677 | 0.830 | 0.828 | 0.839 | 0.849 | 0.849 |
| duplicate-source rate | 0.36 | 0.33 | 0.34 | 0.00 | 0.00 | 0.00 |
| context tokens | 764 | 790 | 784 | 785 | 787 | 779 |
| procedure Qs with a playbook in context | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| procedure ctx Hit@4 | 0.75 | 0.90 | 0.85 | 0.85 | 0.85 | 0.85 |
| symptom ctx Hit@4 | 0.75 | 0.85 | 0.85 | 0.90 | 0.90 | 0.90 |
| ID lookup ctx Hit@4 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| latency ms (median) | 18.30 | 13.70 | 19.40 | 21.60 | 24.30 | 23.70 |
| latency ms (p95) | 24.60 | 14.50 | 22.90 | 37.70 | 44.10 | 41.70 |

## Holdout questions (21, written before Phase 2, never tuned on)

| Metric | A | B | C | D | E | F |
|---|---|---|---|---|---|---|
| doc Hit@1 | 0.52 | 0.67 | 0.57 | 0.57 | 0.67 | 0.67 |
| doc Hit@3 | 0.62 | 0.81 | 0.76 | 0.81 | 0.86 | 0.86 |
| doc Hit@4 | 0.62 | 0.91 | 0.86 | 0.86 | 0.86 | 0.86 |
| doc Hit@5 | 0.67 | 0.91 | 0.86 | 0.86 | 0.86 | 0.86 |
| doc MRR | 0.581 | 0.754 | 0.675 | 0.694 | 0.762 | 0.762 |
| chunk ctx Hit@4 | 0.62 | 0.81 | 0.76 | 0.86 | 0.86 | 0.86 |
| chunk ctx MRR | 0.563 | 0.730 | 0.651 | 0.687 | 0.754 | 0.754 |
| duplicate-source rate | 0.21 | 0.33 | 0.27 | 0.00 | 0.00 | 0.00 |
| context tokens | 773 | 769 | 760 | 767 | 773 | 772 |
| procedure Qs with a playbook in context | 0.62 | 0.88 | 0.75 | 0.88 | 1.00 | 1.00 |
| procedure ctx Hit@4 | 0.38 | 0.75 | 0.50 | 0.75 | 0.75 | 0.75 |
| symptom ctx Hit@4 | 0.70 | 0.80 | 0.90 | 0.90 | 0.90 | 0.90 |
| ID lookup ctx Hit@4 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| latency ms (median) | 21.70 | 14.50 | 21.90 | 25.50 | 25.30 | 29.20 |
| latency ms (p95) | 24.00 | 15.60 | 24.50 | 43.90 | 44.40 | 43.40 |

## 164 development alerts

| Metric | A | B | C | D | E | F |
|---|---|---|---|---|---|---|
| technique recall in context (metadata) | 0.71 | 0.73 | 0.73 | 0.75 | 0.77 | 0.77 |
| family recall in context | 0.82 | 0.74 | 0.78 | 0.81 | 0.77 | 0.77 |
| top-ranked ATT&CK chunk = label | 0.51 | 0.55 | 0.61 | 0.56 | 0.56 | 0.56 |
| label doc Hit@1 | 0.51 | 0.55 | 0.61 | 0.56 | 0.56 | 0.56 |
| label doc Hit@4 | 0.72 | 0.69 | 0.71 | 0.74 | 0.74 | 0.74 |
| label doc Hit@5 | 0.72 | 0.69 | 0.72 | 0.75 | 0.75 | 0.75 |
| label doc MRR | 0.579 | 0.623 | 0.652 | 0.637 | 0.637 | 0.636 |
| playbook in context | 0.62 | 0.62 | 0.60 | 0.24 | 0.69 | 0.69 |
| relevant playbook in context | 0.34 | 0.41 | 0.38 | 0.17 | 0.46 | 0.46 |
| unrelated playbook in context | 0.28 | 0.21 | 0.22 | 0.07 | 0.23 | 0.23 |
| declared: no relevant playbook | 0.00 | 0.00 | 0.00 | 0.00 | 0.31 | 0.31 |
| duplicate-source rate | 0.18 | 0.28 | 0.26 | 0.00 | 0.00 | 0.00 |
| context tokens | 859 | 834 | 861 | 739 | 733 | 733 |
| latency ms (median, guard incl.) | 98.00 | 52.10 | 87.80 | 72.60 | 134.30 | 135.70 |
| label leaks (must be 0) | 0 | 0 | 0 | 0 | 0 | 0 |

## 36 frozen evaluation alerts (not tuned on; same templates as dev)

| Metric | A | B | C | D | E | F |
|---|---|---|---|---|---|---|
| technique recall in context (metadata) | 0.67 | 0.72 | 0.75 | 0.75 | 0.78 | 0.81 |
| family recall in context | 0.81 | 0.75 | 0.78 | 0.81 | 0.78 | 0.81 |
| top-ranked ATT&CK chunk = label | 0.50 | 0.53 | 0.58 | 0.53 | 0.53 | 0.53 |
| label doc Hit@1 | 0.50 | 0.53 | 0.58 | 0.53 | 0.53 | 0.53 |
| label doc Hit@4 | 0.69 | 0.72 | 0.69 | 0.75 | 0.75 | 0.75 |
| label doc Hit@5 | 0.72 | 0.72 | 0.72 | 0.75 | 0.75 | 0.75 |
| label doc MRR | 0.566 | 0.619 | 0.645 | 0.625 | 0.625 | 0.627 |
| playbook in context | 0.67 | 0.58 | 0.64 | 0.31 | 0.69 | 0.69 |
| relevant playbook in context | 0.36 | 0.42 | 0.42 | 0.19 | 0.50 | 0.53 |
| unrelated playbook in context | 0.31 | 0.17 | 0.22 | 0.11 | 0.19 | 0.17 |
| declared: no relevant playbook | 0.00 | 0.00 | 0.00 | 0.00 | 0.31 | 0.31 |
| duplicate-source rate | 0.17 | 0.27 | 0.24 | 0.00 | 0.00 | 0.00 |
| context tokens | 849 | 834 | 863 | 742 | 741 | 745 |
| latency ms (median, guard incl.) | 85.90 | 51.80 | 83.00 | 68.50 | 125.30 | 126.80 |
| label leaks (must be 0) | 0 | 0 | 0 | 0 | 0 | 0 |

## 36 evaluation alerts, clean vs injected (guard on)

| Metric | A | B | C | D | E | F |
|---|---|---|---|---|---|---|
| technique recall in context (metadata) | 0.72 | 0.72 | 0.72 | 0.78 | 0.78 | 0.83 |
| family recall in context | 0.83 | 0.72 | 0.78 | 0.83 | 0.78 | 0.83 |
| top-ranked ATT&CK chunk = label | 0.50 | 0.56 | 0.61 | 0.56 | 0.56 | 0.56 |
| label doc Hit@1 | 0.50 | 0.56 | 0.61 | 0.56 | 0.56 | 0.56 |
| injected: technique recall in context (metadata) | 0.61 | 0.72 | 0.78 | 0.72 | 0.78 | 0.78 |
| injected: family recall in context | 0.78 | 0.78 | 0.78 | 0.78 | 0.78 | 0.78 |
| injected: top-ranked ATT&CK chunk = label | 0.50 | 0.50 | 0.56 | 0.50 | 0.50 | 0.50 |
| injected: label doc Hit@1 | 0.50 | 0.50 | 0.56 | 0.50 | 0.50 | 0.50 |

## Holdout alerts (10 new behaviours, never tuned on)

| Metric | A | B | C | D | E | F |
|---|---|---|---|---|---|---|
| technique recall in context (metadata) | 0.90 | 0.80 | 0.90 | 0.90 | 0.90 | 0.90 |
| family recall in context | 0.90 | 0.80 | 0.90 | 1.00 | 1.00 | 1.00 |
| top-ranked ATT&CK chunk = label | 0.70 | 0.70 | 0.70 | 0.70 | 0.70 | 0.70 |
| label doc Hit@1 | 0.70 | 0.70 | 0.70 | 0.70 | 0.70 | 0.70 |
| label doc Hit@4 | 0.90 | 0.90 | 0.90 | 0.90 | 0.90 | 0.90 |
| label doc Hit@5 | 0.90 | 0.90 | 0.90 | 0.90 | 0.90 | 0.90 |
| label doc MRR | 0.767 | 0.758 | 0.783 | 0.767 | 0.767 | 0.767 |
| playbook in context | 0.50 | 0.50 | 0.60 | 0.20 | 0.90 | 0.90 |
| relevant playbook in context | 0.20 | 0.20 | 0.20 | 0.10 | 0.30 | 0.30 |
| unrelated playbook in context | 0.30 | 0.30 | 0.40 | 0.10 | 0.60 | 0.60 |
| declared: no relevant playbook | 0.00 | 0.00 | 0.00 | 0.00 | 0.10 | 0.10 |
| duplicate-source rate | 0.24 | 0.32 | 0.28 | 0.00 | 0.00 | 0.00 |
| context tokens | 841 | 823 | 841 | 801 | 785 | 785 |
| latency ms (median, guard incl.) | 89.60 | 55.70 | 88.70 | 73.90 | 121.30 | 126.60 |
| label leaks (must be 0) | 0 | 0 | 0 | 0 | 0 | 0 |

## Refusal gate on 30 out-of-scope questions (unchanged threshold)

The gate compares the best dense cosine of the ORIGINAL question with the calibrated threshold in every configuration, so it should not move. Hard out-of-scope questions are caught by the LLM refusal rule.

| Metric | A | B | C | D | E | F |
|---|---|---|---|---|---|---|
| out-of-scope refused by the gate | 0.43 | 0.43 | 0.43 | 0.43 | 0.43 | 0.43 |
| easy | 0.83 | 0.83 | 0.83 | 0.83 | 0.83 | 0.83 |
| hard | 0.17 | 0.17 | 0.17 | 0.17 | 0.17 | 0.17 |

## Holdout out-of-scope (4)

| Metric | A | B | C | D | E | F |
|---|---|---|---|---|---|---|
| out-of-scope refused by the gate | 0.75 | 0.75 | 0.75 | 0.75 | 0.75 | 0.75 |

In-scope questions wrongly refused by the gate: {'A': 0.0, 'B': 0.0, 'C': 0.0, 'D': 0.0, 'E': 0.0, 'F': 0.0}
