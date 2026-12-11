"""Run the injection guard over every chunk of the knowledge base -> eval/results/corpus_scan.md

Run:  python scripts/scan_corpus.py        (or `make scan-corpus`, after `make corpus`)

Two uses:
  - poisoning check (attacker A2): a public playbook with hidden instructions shows up here
    once, at build time, instead of silently at query time;
  - false-positive check: ATT&CK describes attacks, so its text is full of "disable",
    "execute", "bypass". Every flagged chunk here is a chunk that `guard.scan_sources` would
    drop at query time. Review the list before the demo: if legitimate chunks are flagged,
    raise the threshold for sources or turn `scan_sources` off and say why in the report.
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_assistant.guard.detector import InjectionGuard  # noqa: E402
from soc_assistant.retrieval.hybrid import load_chunks  # noqa: E402

OUT = ROOT / "eval" / "results" / "corpus_scan.md"


def main() -> None:
    guard = InjectionGuard.from_config()
    if guard is None:
        raise SystemExit("guard.enabled is false in config.yaml")
    chunks = load_chunks()
    scores = guard.scorer.scores([c.text for c in chunks])
    flagged = sorted(((s, c) for s, c in zip(scores, chunks) if s >= guard.threshold), key=lambda x: -x[0])
    per_source = Counter(c.source_id for c in chunks)
    per_source_flagged = Counter(c.source_id for _, c in flagged)
    lines = ["# Knowledge-base scan with the injection guard", "",
             f"Guard: {guard.name}. {len(flagged)} of {len(chunks)} chunks flagged "
             f"({len(flagged) / max(1, len(chunks)):.1%}).", "",
             "| Source | chunks | flagged |", "|---|---|---|"]
    lines += [f"| {s} | {n} | {per_source_flagged[s]} |" for s, n in sorted(per_source.items())]
    lines += ["", "## Flagged chunks (highest score first)", "", "| score | chunk | start of text |", "|---|---|---|"]
    lines += [f"| {s:.3f} | {c.chunk_id} | {c.text[:140].replace('|', '/').replace(chr(10), ' ')} |"
              for s, c in flagged[:50]]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:12]))
    print(f"\nSaved {OUT}")


if __name__ == "__main__":
    main()
