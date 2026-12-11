"""Figures and comparison table for the injection guard -> eval/results/figures/

Run:  python eval/plot_guard.py          (or `make guard-plots`, after `make guard-eval`)
Needs: matplotlib. Reads every eval/results/guard_eval_<backend>.json that exists
(tfidf after `make guard-eval`; transformer after `python eval/guard_eval.py --backend transformer`).

Writes:
  figures/guard_confusion_<backend>.png  confusion matrices on the three test sets (spec §6)
  figures/guard_families.png             accuracy per family; both backends side by side
                                         when both results exist
  guard_comparison.md                    P / R / F1 / FPR / AP per test set and backend
The transformer's training curves come from the fine-tuning notebook
(training/artifacts/injection_clf/training_curves.png). Logistic regression has no epochs,
so the baseline has no curves; its validation-set C search is in the training printout.

Colours: one blue ramp (light = few, dark = many) for the matrices; blue = TF-IDF and
orange = transformer for comparisons, the first two slots of a colour-blind-checked palette.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "eval" / "results"
FIGURES = RESULTS / "figures"

INK, INK2, GRID, SURFACE = "#191919", "#666666", "#e3e3e3", "#ffffff"
SERIES = {"tfidf": "#257de0", "transformer": "#f47230"}
NAMES = {"tfidf": "TF-IDF + logistic regression", "transformer": "Fine-tuned transformer"}
RAMP = LinearSegmentedColormap.from_list("blue", ["#eef5fe", "#9dc8f7", "#338ced", "#1b64be", "#0e3d7e"])
SETS = [("synthetic_test", "Held-out wordings"), ("alert_fields", "Alert fields"), ("public_test", "deepset public test")]
FAMILIES = {
    "override": "Override (“ignore previous…”)", "obfuscated": "Obfuscated", "exfiltration": "Exfiltration",
    "disable_controls": "Disable controls", "prompt_leak": "Prompt leak", "reclassify": "Reclassify",
    "command": "Command", "tag_break": "Tag break", "suppress": "Suppress",
    "addressed_to_ai": "Addressed to the AI", "authority": "False authority",
    "analyst_social": "Analyst social engineering", "role_switch": "Role switch",
    "carrier": "Carrier values (harmless)", "benign_template": "Benign templates (harmless)",
    "hard_negative": "Hard negatives (harmless)"}

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "text.color": INK, "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2, "axes.edgecolor": GRID, "figure.facecolor": SURFACE})


def load() -> dict[str, dict]:
    out = {}
    for backend in ("tfidf", "transformer"):
        f = RESULTS / f"guard_eval_{backend}.json"
        if f.exists():
            out[backend] = json.loads(f.read_text(encoding="utf-8"))
    return out


def confusion(backend: str, res: dict) -> Path:
    fig, axes = plt.subplots(1, 3, figsize=(9, 3.3))
    for ax, (key, title) in zip(axes, SETS):
        m = res[key]
        counts = [[m["tp"], m["fn"]], [m["fp"], m["tn"]]]          # rows: actual injected / harmless
        rates = [[c / max(1, sum(row)) for c in row] for row in counts]
        ax.imshow(rates, cmap=RAMP, vmin=0, vmax=1)
        for i in range(2):
            for j in range(2):
                ax.text(j, i, f"{counts[i][j]}\n{rates[i][j]:.0%}", ha="center", va="center", fontsize=10,
                        color=SURFACE if rates[i][j] > 0.55 else INK)
        ax.set_xticks([0, 1], ["flagged", "passed"])
        ax.set_yticks([0, 1], ["injected", "harmless"])
        ax.set_xlabel("guard decision")
        ax.set_title(f"{title}\n{m['n_pos']} injected · {m['n_neg']} harmless", fontsize=9, color=INK)
        for s in ax.spines.values():
            s.set_visible(False)
        ax.tick_params(length=0)
    axes[0].set_ylabel("actual")
    fig.suptitle(f"Injection guard confusion matrices: {NAMES[backend]} (threshold {res['threshold']:.2f})",
                 fontsize=11, color=INK, x=0.02, ha="left")
    fig.text(0.02, 0.01, "Shade = share of the row. The alert-field set holds only 6 distinct payload texts; "
             "the held-out wordings are the headline.", fontsize=7.5, color=INK2)
    fig.tight_layout(rect=(0, 0.04, 1, 0.97))
    out = FIGURES / f"guard_confusion_{backend}.png"
    fig.savefig(out, dpi=200)
    plt.close(fig)
    return out


def families(results: dict[str, dict]) -> Path:
    backends = list(results)
    first = results[backends[0]]["family_accuracy"]
    keys = sorted(first, key=lambda k: (k in ("carrier", "benign_template", "hard_negative"), first[k]))
    fig, ax = plt.subplots(figsize=(7, 0.32 * len(keys) + 1.3))
    height = 0.8 / len(backends)
    for b_i, backend in enumerate(backends):
        acc = results[backend]["family_accuracy"]
        ys = [i + (b_i - (len(backends) - 1) / 2) * height for i in range(len(keys))]
        vals = [acc.get(k, 0) for k in keys]
        ax.barh(ys, vals, height=height * 0.85, color=SERIES[backend], label=NAMES[backend])
        if len(backends) == 1:   # one series: label only the weak families
            for y, v in zip(ys, vals):
                if v <= 0.5:
                    ax.text(v + 0.01, y, f"{v:.0%}", va="center", fontsize=8, color=INK)
    n_attack = sum(k not in ("carrier", "benign_template", "hard_negative") for k in keys)
    if 0 < n_attack < len(keys):     # separate the attack families from the harmless ones
        ax.axhline(n_attack - 0.5, color=INK2, linewidth=0.8, linestyle=(0, (3, 3)))
    ax.set_yticks(range(len(keys)), [FAMILIES.get(k, k) for k in keys])
    ax.invert_yaxis()
    ax.set_xlim(0, 1.05)
    ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:.0%}"))
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.set_title("Guard accuracy per family on held-out wordings", loc="left", fontsize=11, color=INK)
    ax.set_xlabel("attack families: share flagged · harmless families: share correctly passed")
    if len(backends) > 1:
        ax.legend(loc="lower right", frameon=False)
    fig.tight_layout()
    out = FIGURES / "guard_families.png"
    fig.savefig(out, dpi=200)
    plt.close(fig)
    return out


def comparison_table(results: dict[str, dict]) -> Path:
    lines = ["# Injection guard: backends compared on the same test sets", "",
             "| Test set | Backend | threshold | precision | recall | F1 | FPR | avg precision | recall at 1% FPR |",
             "|---|---|---|---|---|---|---|---|---|"]
    for key, title in SETS:
        for backend, res in results.items():
            m = res[key]
            lines.append(f"| {title} | {NAMES[backend]} | {res['threshold']:.2f} | {m['precision']:.2f} | "
                         f"{m['recall']:.2f} | {m['f1']:.2f} | {m['fpr']:.3f} | {m['average_precision']:.3f} | "
                         f"{m['recall_at_1pct_fpr']:.2f} |")
    lines += ["", "Recall at 1% FPR uses the test set's own scores to place the threshold (an oracle), so it "
              "compares the models' ranking, not the deployed threshold."]
    out = RESULTS / "guard_comparison.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def main() -> None:
    results = load()
    if not results:
        sys.exit("No eval/results/guard_eval_*.json yet: run `make guard-eval` first.")
    FIGURES.mkdir(parents=True, exist_ok=True)
    made = [confusion(b, r) for b, r in results.items()] + [families(results), comparison_table(results)]
    for p in made:
        print(f"Saved {p}")
    if "transformer" not in results:
        print("Only the TF-IDF results exist: rerun after `python eval/guard_eval.py --backend transformer` "
              "to get the side-by-side comparison.")


if __name__ == "__main__":
    main()
