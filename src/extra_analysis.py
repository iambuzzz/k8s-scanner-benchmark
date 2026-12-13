"""Step 5: coverage and mapping-sensitivity numbers used in the paper.

coverage.csv           per tool (comprehensive mode): files the tool actually evaluated
mapping_sensitivity.csv per tactic x tool: alerts under the tactic mapping, and how many of those files
                       were flagged only by rules unrelated to the tactic's label (no label-aligned rule fired)

usage: python src/extra_analysis.py
"""
import csv
import json
from collections import defaultdict
from pathlib import Path

from evaluate import load_json
from mapping import GROUND_TRUTH, TACTICS, TOOLS
from mapping_aligned import CATEGORIES, matches

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "results" / "raw"
OUT = ROOT / "results"


def evaluated(tool, data, meta):
    """True if the tool evaluated at least one check on the file (pass or fail)."""
    if data is None:
        return False
    if tool == "trivy":
        return any(((r.get("MisconfSummary") or {}).get("Successes", 0) +
                    (r.get("MisconfSummary") or {}).get("Failures", 0)) > 0 for r in data.get("Results") or [])
    if tool == "checkov":
        blocks = data if isinstance(data, list) else [data]
        return any((b.get("summary") or {}).get("passed", 0) + (b.get("summary") or {}).get("failed", 0) > 0
                   for b in blocks)
    if tool == "kubescape":
        return meta.get("rc") == 0 and bool(data.get("results"))
    if tool == "kubelinter":
        # KubeLinter reports only failures. A file is evaluated if it produced findings, or if it finished
        # cleanly; "no valid objects found" means nothing was linted.
        if data.get("Reports"):
            return True
        return meta.get("rc") == 0 and "no valid objects" not in meta.get("stderr", "")
    return False


def main():
    corpus = {r["id"]: r for r in csv.DictReader(open(ROOT / "data" / "corpus.csv")) if r["status"] == "ok"}
    cov = []
    for tool in TOOLS:
        n = 0
        for i in corpus:
            raw = RAW / f"{tool}_comprehensive" / f"{i}.json"
            meta = json.loads(raw.with_suffix(".meta.json").read_text())
            n += evaluated(tool, load_json(raw), meta)
        cov.append({"tool": tool, "files": len(corpus), "evaluated": n, "share": f"{n / len(corpus):.3f}"})

    fired = defaultdict(set)
    for r in csv.DictReader(open(OUT / "detections.csv")):
        if r["mode"] == "comprehensive":
            fired[(r["tool"], r["id"])] = set(r["fired"].split())
    hits = defaultdict(dict)
    for r in csv.DictReader(open(OUT / "detections.csv")):
        if r["mode"] == "comprehensive":
            hits[r["tool"]][r["id"]] = {t: int(r[t]) for t in TACTICS}

    # label-aligned rules for each tactic = rules of every category whose label column belongs to the tactic
    aligned = {t: {tool: [] for tool in TOOLS} for t in TACTICS}
    for t, cols in GROUND_TRUTH.items():
        for cat, (ccols, rules, _) in CATEGORIES.items():
            if set(ccols) & set(cols):
                for tool in TOOLS:
                    aligned[t][tool] += rules[tool]

    sens = []
    for t in TACTICS:
        for tool in TOOLS:
            flagged = [i for i in corpus if hits[tool][i][t]]
            unrelated = [i for i in flagged if not matches(aligned[t][tool], fired[(tool, i)])]
            sens.append({"tactic": t, "tool": tool, "alerts_tactic_mapping": len(flagged),
                         "only_unrelated_rules": len(unrelated),
                         "unrelated_share": f"{len(unrelated) / len(flagged):.3f}" if flagged else ""})

    for name, rows in [("coverage", cov), ("mapping_sensitivity", sens)]:
        with open(OUT / f"{name}.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    for r in cov:
        print(r)
    for r in sens:
        print(f"{r['tactic']:<21}{r['tool']:<11}{r['alerts_tactic_mapping']:>5}{r['only_unrelated_rules']:>5}  {r['unrelated_share']}")


if __name__ == "__main__":
    main()
