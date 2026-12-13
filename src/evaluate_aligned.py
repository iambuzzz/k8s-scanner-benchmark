"""Step 4: score scanners per Rahman et al. category with the label-aligned mapping.

Reads results/detections.csv (written by evaluate.py) and data/corpus.csv.
Writes results/aligned_metrics.csv: one row per category x tool x mode, plus two ensembles in
comprehensive mode: "any" (at least one tool fires) and "majority" (at least 2 of the tools that have a rule).

usage: python src/evaluate_aligned.py
"""
import csv
from collections import defaultdict
from pathlib import Path

from evaluate import f3, wilson
from mapping import MODES, TOOLS
from mapping_aligned import CATEGORIES, matches

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results"


def main():
    corpus = {r["id"]: r for r in csv.DictReader(open(ROOT / "data" / "corpus.csv")) if r["status"] == "ok"}
    fired = defaultdict(set)
    for r in csv.DictReader(open(OUT / "detections.csv")):
        fired[(r["tool"], r["mode"], r["id"])] = set(r["fired"].split())

    rows = []

    def add(cat, tool, mode, pred, labels, has_rule):
        tp = sum(1 for i in labels if labels[i] and pred[i])
        fp = sum(1 for i in labels if not labels[i] and pred[i])
        fn = sum(1 for i in labels if labels[i] and not pred[i])
        prec = tp / (tp + fp) if tp + fp else None
        rec = tp / (tp + fn) if tp + fn else None
        rlo, rhi = wilson(tp, tp + fn)
        plo, phi = wilson(tp, tp + fp)
        rows.append({"category": cat, "tool": tool, "mode": mode, "has_rule": has_rule,
                     "positives": sum(labels.values()), "alerts": tp + fp, "TP": tp, "FP": fp, "FN": fn,
                     "precision": f3(prec), "precision_lo": f3(plo), "precision_hi": f3(phi),
                     "recall": f3(rec), "recall_lo": f3(rlo), "recall_hi": f3(rhi)})

    for cat, (cols, rules, _note) in CATEGORIES.items():
        labels = {i: int(any(int(r[c]) > 0 for c in cols)) for i, r in corpus.items()}
        preds = {}
        for tool in TOOLS:
            for mode in MODES:
                pred = {i: matches(rules[tool], fired[(tool, mode, i)]) for i in corpus}
                preds[(tool, mode)] = pred
                add(cat, tool, mode, pred, labels, "yes" if rules[tool] else "no")
        with_rule = [t for t in TOOLS if rules[t]]
        if with_rule:
            anyp = {i: any(preds[(t, "comprehensive")][i] for t in with_rule) for i in corpus}
            need = 2 if len(with_rule) >= 2 else 1
            maj = {i: sum(preds[(t, "comprehensive")][i] for t in with_rule) >= need for i in corpus}
            add(cat, "any tool", "comprehensive", anyp, labels, "yes")
            add(cat, f"≥{need} tools", "comprehensive", maj, labels, "yes")

    with open(OUT / "aligned_metrics.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    print(f"{'category':<42}{'pos':>4}  " + "  ".join(f"{t:>16}" for t in TOOLS + ["any tool"]))
    for cat in CATEGORIES:
        cells = []
        for t in TOOLS + ["any tool"]:
            r = next(x for x in rows if x["category"] == cat and x["tool"] == t and x["mode"] == "comprehensive")
            cells.append("no rule" if r["has_rule"] == "no" else f"{r['TP']}/{r['FP']}/{r['FN']}")
        pos = next(x for x in rows if x["category"] == cat)["positives"]
        print(f"{cat:<42}{pos:>4}  " + "  ".join(f"{c:>16}" for c in cells))
    print("cells are TP/FP/FN, comprehensive mode")


if __name__ == "__main__":
    main()
