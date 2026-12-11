"""Read the source manifest (`data/sources.yaml`) and download the pinned files.

Run:  python -m soc_assistant.ingest.sources            (or `make data`)
      python -m soc_assistant.ingest.sources --verify   (or `make verify-sources`)

Each source is a GitHub repo pinned to a commit. We list the repo tree at that commit,
keep the paths matching the `include` globs, and download them to data/raw/<source id>/.
Files already on disk are skipped, so the command is safe to re-run.

Integrity (docs/threat_model.md, boundary TB2). The commit pin fixes what GitHub serves,
but not what sits on disk afterwards: a partial download or a locally edited file would
be parsed without anyone noticing. So:
  - downloads go to a ".part" file renamed only when complete;
  - the sha256 of every file is recorded in data/sources.lock.json (commit it);
  - `make corpus` refuses to build when a file is missing, differs from the lockfile, or
    is not in it (a file dropped into data/raw).
A hash that changes on re-download is an error, not an update: pass --update-lock only
after checking why (for example after changing a pinned commit).
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

import requests
import yaml

from soc_assistant.config import PROJECT_ROOT, load_config

MANIFEST = PROJECT_ROOT / "data" / "sources.yaml"


def lock_path() -> Path:
    return PROJECT_ROOT / load_config()["paths"].get("sources_lock", "data/sources.lock.json")


@dataclass
class Source:
    id: str
    name: str
    repo: str
    commit: str
    include: list[str]
    kind: str  # attack_stix | markdown | pdf
    license: str
    license_url: str = ""
    exclude: list[str] = field(default_factory=list)
    raw_root: str = ""   # override the download folder (used by tests)

    def raw_url(self, path: str) -> str:
        return f"https://raw.githubusercontent.com/{self.repo}/{self.commit}/{quote(path)}"

    def web_url(self, path: str) -> str:
        """Human-readable link shown in the sources panel."""
        return f"https://github.com/{self.repo}/blob/{self.commit}/{quote(path)}"

    @property
    def raw_dir(self) -> Path:
        if self.raw_root:
            return Path(self.raw_root)
        return PROJECT_ROOT / load_config()["paths"]["raw"] / self.id


def load_sources(path: Path = MANIFEST) -> list[Source]:
    with open(path, encoding="utf-8") as f:
        items = yaml.safe_load(f)
    known = set(Source.__dataclass_fields__)
    return [Source(**{k: v for k, v in it.items() if k in known}) for it in items]


def list_matching(src: Source) -> list[str]:
    url = f"https://api.github.com/repos/{src.repo}/git/trees/{src.commit}?recursive=1"
    tree = requests.get(url, timeout=30).json()["tree"]
    paths = [t["path"] for t in tree if t["type"] == "blob"]
    # fnmatch's "*" also matches "/", so "dir/*/*.md" works as expected for our globs.
    return sorted(p for p in paths
                  if any(fnmatch.fnmatch(p, g) for g in src.include)
                  and not any(fnmatch.fnmatch(p, g) for g in src.exclude))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def lock_key(src: Source, path: Path) -> str:
    return f"{src.id}/{path.relative_to(src.raw_dir).as_posix()}"


def load_lock(path: Path | None = None) -> dict[str, str]:
    path = path or lock_path()
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def save_lock(lock: dict[str, str], path: Path | None = None) -> None:
    path = path or lock_path()
    path.write_text(json.dumps(dict(sorted(lock.items())), indent=1) + "\n", encoding="utf-8")


def download(src: Source, lock: dict[str, str], update_lock: bool = False) -> int:
    """Download missing files and record their hashes in `lock` (changed in place)."""
    new = 0
    for path in list_matching(src):
        dest = src.raw_dir / path
        if not (dest.exists() and dest.stat().st_size > 0):
            dest.parent.mkdir(parents=True, exist_ok=True)
            r = requests.get(src.raw_url(path), timeout=120)
            r.raise_for_status()
            part = dest.with_name(dest.name + ".part")
            part.write_bytes(r.content)
            part.replace(dest)              # atomic: never a half-written file under its real name
            new += 1
        key, digest = lock_key(src, dest), sha256_file(dest)
        if key in lock and lock[key] != digest and not update_lock:
            raise SystemExit(f"{key}: sha256 {digest} differs from the lockfile ({lock[key]}). "
                             "Find out why before running with --update-lock.")
        lock[key] = digest
    return new


def verify(sources: list[Source], lock: dict[str, str]) -> list[str]:
    """Problems that make the raw data differ from the lockfile (empty list = all good)."""
    if not lock:
        return ["no lockfile: run `make data` first"]
    problems, seen = [], set()
    for src in sources:
        if not src.raw_dir.exists():
            continue
        for path in sorted(p for p in src.raw_dir.rglob("*") if p.is_file()):
            key = lock_key(src, path)
            seen.add(key)
            if key not in lock:
                problems.append(f"{key}: not in the lockfile")
            elif sha256_file(path) != lock[key]:
                problems.append(f"{key}: content differs from the lockfile")
    ids = {s.id for s in sources}
    problems += [f"{k}: missing on disk" for k in sorted(lock) if k.split("/", 1)[0] in ids and k not in seen]
    return problems


def main() -> None:
    ap = argparse.ArgumentParser(description="Download the pinned sources, or verify them.")
    ap.add_argument("--verify", action="store_true", help="only check data/raw against the lockfile")
    ap.add_argument("--update-lock", action="store_true", help="accept changed hashes (after checking why)")
    args = ap.parse_args()
    sources, lock = load_sources(), load_lock()
    if args.verify:
        problems = verify(sources, lock)
        print("\n".join(problems) or f"OK: {len(lock)} files match {lock_path().name}")
        raise SystemExit(1 if problems else 0)
    for src in sources:
        n = download(src, lock, args.update_lock)
        total = sum(1 for p in src.raw_dir.rglob("*") if p.is_file())
        print(f"{src.id:14s} {total:4d} files ({n} new)  license: {src.license}")
    save_lock(lock)
    print(f"lockfile: {lock_path()} ({len(lock)} files)")


if __name__ == "__main__":
    main()
