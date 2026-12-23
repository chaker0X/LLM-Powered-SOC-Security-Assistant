# Phase 2 evaluation data

Written on 2026-12-13 by the implementation engineer, **before** any Phase 2 retrieval change
was made, so the holdout could not be tuned on. Labels are used only by the evaluation scripts;
they are never part of a query, a ranking feature or a prompt.

- `holdout_questions.jsonl`: 21 in-scope questions (10 symptom, 3 ID lookup incl. a lowercase ID and
  a retired ID, 8 procedure) + 4 out-of-scope (2 easy, 2 hard). Gold = relevant documents.
- `holdout_alerts.jsonl`: 10 synthetic alerts, mostly techniques that are NOT among the 18
  alert templates, with ECS fields the templates do not use (dns.question.name, file.path,
  event.code). Label = expected ATT&CK technique.
- `playbook_relevance.json`: for each expected technique, the incident-response playbooks a
  human would consider relevant (chosen from the corpus titles). Used only to score "relevant
  playbook in context".

Caveat: the same person wrote the holdout and the retrieval rules, which can bias results
even with the holdout written first; treat the numbers as indicative (small n).
