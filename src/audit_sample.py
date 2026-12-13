"""Step 7a: draw the manual-audit sample of false positives.

A "false positive" here is an alert (manifest, category, tool; label-aligned rules, comprehensive mode)
on a manifest whose Rahman et al. label for that category is 0. Because the labels are SLI-KUBE output,
some of these may be real issues. Two raters judge each sampled alert independently.

Sample: up to PER_CELL alerts per (tool, category) cell, uniform at random, fixed seed. Small cells are
taken whole. Rows are shuffled so raters do not see them grouped by tool.

Writes results/audit/audit_sheet.csv (one copy per rater: audit_rater_A.csv, audit_rater_B.csv) and
results/audit/README.md with the rating instructions.

usage: tools/venv/bin/python src/audit_sample.py
"""
import csv
import random
from collections import defaultdict
from pathlib import Path

from alert_ranking import build_alerts
from evaluate import load_json, parse
from mapping import normalize_id
from mapping_aligned import CATEGORIES, matches

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results" / "audit"
RAW = ROOT / "results" / "raw"
PER_CELL = 5
SEED = 42


def matched_rules(tool, cat, manifest_id):
    """Rule IDs (with the tool's own titles) that made this alert."""
    fired = parse(tool, load_json(RAW / f"{tool}_comprehensive" / f"{manifest_id}.json"))
    specs = CATEGORIES[cat][1][tool]
    out = [f"{rid}: {title}" for rid, title in fired.items() if matches(specs, {normalize_id(tool, rid)})]
    return " | ".join(sorted(set(out))) or "(see raw output)"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    corpus = {r["id"]: r for r in csv.DictReader(open(ROOT / "data" / "corpus.csv")) if r["status"] == "ok"}
    cells = defaultdict(list)
    for a in build_alerts():
        if a["label"] == 0:
            cells[(a["tool"], a["category"])].append(a)

    rng = random.Random(SEED)
    sample = []
    for key in sorted(cells):
        pool = sorted(cells[key], key=lambda a: a["id"])
        sample += pool if len(pool) <= PER_CELL else rng.sample(pool, PER_CELL)
    rng.shuffle(sample)

    rows = []
    for n, a in enumerate(sample, 1):
        c = corpus[a["id"]]
        rows.append({
            "item": n, "manifest_id": a["id"], "local_file": c["file"], "github_url": c["blob_url"],
            "tool": a["tool"], "category": a["category"],
            "rules_that_fired": matched_rules(a["tool"], a["category"], a["id"]),
            "dataset_label": "0 (no issue)",
            "rating": "", "notes": "",
        })
    fields = list(rows[0])
    for name in ("audit_sheet.csv", "audit_rater_A.csv", "audit_rater_B.csv"):
        with open(OUT / name, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            w.writerows(rows)

    per_tool = defaultdict(int)
    for r in rows:
        per_tool[r["tool"]] += 1
    print(f"{len(rows)} alerts sampled from {len(cells)} tool x category cells "
          f"({sum(len(v) for v in cells.values())} false positives in total)")
    print("per tool:", dict(per_tool))


if __name__ == "__main__":
    main()
