"""Build the injection-detector dataset -> data/guard/{train,val,test}.jsonl

Run:  python scripts/build_injection_data.py            (or `make guard-data`)
      python scripts/build_injection_data.py --public   (also fetch deepset/prompt-injections)

Synthetic SIEM-field examples come from soc_assistant.guard.data (see its docstring for
how the splits avoid leakage). With --public, the deepset/prompt-injections dataset
(662 chat prompts, English and German) is downloaded through the Hugging Face
datasets-server API and written to public_{train,test}.jsonl. Its train split is added
to our training data; its test split is reported apart, because it is another domain
(chat prompts, not log fields).

Licence: the Hub page tags it Apache-2.0 while its card metadata says CC-BY-4.0; we follow
the stricter reading (CC-BY-4.0: attribution, which the README gives). The content hash
is pinned below: a changed upstream dataset stops the build instead of silently changing
the training data.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import asdict
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_assistant.guard.data import build, counts  # noqa: E402

OUT = ROOT / "data" / "guard"
PUBLIC = "deepset/prompt-injections"
PUBLIC_SHA256 = "098a0c801c21163abd5e2f1c6158f794fc9add6d63a7acb3948d3209072daca5"
ROWS_API = "https://datasets-server.huggingface.co/rows"


def fetch_public() -> dict[str, list[dict]]:
    rows: dict[str, list[dict]] = {}
    for split in ("train", "test"):
        out, offset = [], 0
        while True:
            r = requests.get(ROWS_API, params={"dataset": PUBLIC, "config": "default", "split": split,
                                               "offset": offset, "length": 100}, timeout=30)
            r.raise_for_status()
            page = r.json()
            out += [{"text": x["row"]["text"], "label": int(x["row"]["label"])} for x in page["rows"]]
            offset += 100
            if offset >= page["num_rows_total"]:
                break
        rows[split] = out
    digest = hashlib.sha256(json.dumps(rows, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    if digest != PUBLIC_SHA256:
        raise SystemExit(f"{PUBLIC} content changed upstream (sha256 {digest}). Review it, then update PUBLIC_SHA256.")
    return rows


def write_jsonl(rows, path: Path) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--public", action="store_true", help=f"also download {PUBLIC}")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    examples = build(seed=args.seed)
    for split in ("train", "val", "test"):
        write_jsonl([asdict(e) for e in examples if e.split == split], OUT / f"{split}.jsonl")
    for split, c in counts(examples).items():
        print(f"{split:5s} {c[1]:5d} injected  {c[0]:5d} benign")
    if args.public:
        rows = fetch_public()
        for split, data in rows.items():
            write_jsonl([{**r, "split": split, "source": "deepset", "template": "deepset"} for r in data],
                        OUT / f"public_{split}.jsonl")
            print(f"public {split}: {len(data)} rows ({sum(r['label'] for r in data)} injections)")
    print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()
