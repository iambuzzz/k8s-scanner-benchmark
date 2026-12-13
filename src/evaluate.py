"""Step 3: parse raw scanner output, score it against the ground truth, and compare with the paper.

Writes to results/:
  detections.csv      one row per (manifest, tool, mode): fired rule IDs and per-tactic hits
  metrics.csv         TP/FP/FN/TN, precision, recall, F1 + Wilson 95% intervals per tool x mode x tactic
  mcnemar.csv         default vs comprehensive mode, per tool x tactic (exact McNemar test)
  compare_g42.csv     our TP/FP/FN next to G42 Table III, with the difference
  mapping_audit.csv   every mapped rule with the title the tool itself reports, and how often it fired

usage: python src/evaluate.py
"""
import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

from mapping import MODES, RULES, TACTICS, TOOLS, ground_truth, normalize_id, tactic_hits

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "results" / "raw"
OUT = ROOT / "results"

# G42 Table III: (TP, FP, FN) per tactic, tool, mode
G42 = {
    "Initial Access": {"checkov": [(66, 552, 56), (66, 552, 56)], "trivy": [(72, 352, 50), (72, 352, 50)],
                       "kubelinter": [(0, 0, 122), (46, 287, 76)], "kubescape": [(1, 8, 121), (1, 8, 121)]},
    "Persistence": {"checkov": [(1, 436, 0), (1, 436, 0)], "trivy": [(1, 339, 0), (1, 339, 0)],
                    "kubelinter": [(0, 3, 1), (0, 3, 1)], "kubescape": [(0, 7, 1), (0, 7, 1)]},
    "Privilege Escalation": {"checkov": [(13, 437, 4), (13, 437, 4)], "trivy": [(13, 410, 4), (13, 410, 4)],
                             "kubelinter": [(13, 353, 4), (13, 372, 4)], "kubescape": [(13, 315, 4), (13, 313, 4)]},
    "Lateral Movement": {"checkov": [(4, 0, 1), (4, 0, 1)], "trivy": [(4, 4, 1), (4, 4, 1)],
                         "kubelinter": [(2, 0, 3), (2, 0, 3)], "kubescape": [(2, 1, 3), (2, 1, 3)]},
    "Credential Access": {"checkov": [(24, 497, 13), (24, 497, 13)], "trivy": [(0, 0, 37), (0, 2, 37)],
                          "kubelinter": [(0, 6, 37), (0, 15, 37)], "kubescape": [(1, 18, 36), (1, 18, 36)]},
    "Impact": {"checkov": [(13, 337, 6), (13, 337, 6)], "trivy": [(12, 345, 7), (12, 345, 7)],
               "kubelinter": [(13, 278, 6), (13, 278, 6)], "kubescape": [(12, 237, 7), (12, 235, 7)]},
}


def load_json(path):
    try:
        text = path.read_text().strip()
    except FileNotFoundError:
        return None
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # some tools print a log line before the JSON body
        start = min((i for i in (text.find("{"), text.find("[")) if i >= 0), default=-1)
        return json.loads(text[start:]) if start >= 0 else None


def parse(tool, data):
    """-> dict rule_id -> title, for failed checks only."""
    fired = {}
    if data is None:
        return fired
    if tool == "trivy":
        for res in data.get("Results") or []:
            for m in res.get("Misconfigurations") or []:
                if m.get("Status", "FAIL") == "FAIL":
                    fired[m.get("ID") or m.get("AVDID")] = m.get("Title", "")
            for s in res.get("Secrets") or []:
                fired["SECRET"] = f"secret scanner: {s.get('RuleID', '')}"
    elif tool == "checkov":
        for block in data if isinstance(data, list) else [data]:
            for f in (block.get("results") or {}).get("failed_checks") or []:
                fired[f["check_id"]] = f.get("check_name", "")
    elif tool == "kubescape":
        names = {c.get("controlID"): c.get("name", "")
                 for c in ((data.get("summaryDetails") or {}).get("controls") or {}).values()} \
            if isinstance((data.get("summaryDetails") or {}).get("controls"), dict) else {}
        for r in data.get("results") or []:
            for c in r.get("controls") or []:
                if (c.get("status") or {}).get("status") == "failed":
                    fired[c["controlID"]] = c.get("name") or names.get(c["controlID"], "")
    elif tool == "kubelinter":
        for r in data.get("Reports") or []:
            fired[r["Check"]] = (r.get("Diagnostic") or {}).get("Message", "")[:80]
    return fired


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def mcnemar_exact(b, c):
    """Two-sided exact McNemar p-value on discordant pairs b, c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def f3(x):
    return "" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:.3f}"


def main():
    corpus = [r for r in csv.DictReader(open(ROOT / "data" / "corpus.csv")) if r["status"] == "ok"]
    gt = {r["id"]: ground_truth(r) for r in corpus}

    hits = {}                      # (tool, mode, id) -> {tactic: 0/1}
    titles = defaultdict(dict)     # tool -> normalized id -> title
    fire_count = Counter()         # (tool, mode, normalized id) -> manifests
    missing = Counter()
    det_rows = []
    for tool in TOOLS:
        for mode in MODES:
            for r in corpus:
                raw = RAW / f"{tool}_{mode}" / f"{r['id']}.json"
                if not raw.with_suffix(".meta.json").exists():
                    missing[(tool, mode)] += 1
                fired = parse(tool, load_json(raw))
                for rid, title in fired.items():
                    nid = normalize_id(tool, rid)
                    titles[tool].setdefault(nid, title)
                    fire_count[(tool, mode, nid)] += 1
                h = tactic_hits(tool, fired)
                hits[(tool, mode, r["id"])] = h
                det_rows.append({"id": r["id"], "tool": tool, "mode": mode,
                                 "fired": " ".join(sorted(normalize_id(tool, x) for x in fired)),
                                 **{t: h[t] for t in TACTICS}})
    if missing:
        print("WARNING: scans not finished:", dict(missing))

    with open(OUT / "detections.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["id", "tool", "mode", "fired"] + TACTICS)
        w.writeheader()
        w.writerows(det_rows)

    metrics, compare, mcn = [], [], []
    for tactic in TACTICS:
        pos = sum(g[tactic] for g in gt.values())
        for tool in TOOLS:
            for mi, mode in enumerate(MODES):
                tp = fp = fn = tn = 0
                for r in corpus:
                    y, d = gt[r["id"]][tactic], hits[(tool, mode, r["id"])][tactic]
                    tp += y and d
                    fp += (not y) and d
                    fn += y and not d
                    tn += (not y) and not d
                prec = tp / (tp + fp) if tp + fp else None
                rec = tp / (tp + fn) if tp + fn else None
                f1 = 2 * prec * rec / (prec + rec) if prec and rec else (0.0 if prec is not None else None)
                rlo, rhi = wilson(tp, tp + fn)
                plo, phi = wilson(tp, tp + fp)
                metrics.append({"tactic": tactic, "tool": tool, "mode": mode, "positives": pos,
                                "TP": tp, "FP": fp, "FN": fn, "TN": tn,
                                "precision": f3(prec), "precision_lo": f3(plo), "precision_hi": f3(phi),
                                "recall": f3(rec), "recall_lo": f3(rlo), "recall_hi": f3(rhi), "F1": f3(f1)})
                etp, efp, efn = G42[tactic][tool][mi]
                compare.append({"tactic": tactic, "tool": tool, "mode": mode,
                                "TP": tp, "G42_TP": etp, "FP": fp, "G42_FP": efp, "FN": fn, "G42_FN": efn,
                                "match": "yes" if (tp, fp, fn) == (etp, efp, efn) else "NO",
                                "dTP": tp - etp, "dFP": fp - efp, "dFN": fn - efn})
            # default vs comprehensive: discordant detections over all manifests
            b = sum(hits[(tool, "default", i)][tactic] and not hits[(tool, "comprehensive", i)][tactic] for i in gt)
            c = sum(hits[(tool, "comprehensive", i)][tactic] and not hits[(tool, "default", i)][tactic] for i in gt)
            mcn.append({"tactic": tactic, "tool": tool, "only_default": b, "only_comprehensive": c,
                        "p_value": f"{mcnemar_exact(b, c):.4g}"})

    for name, rows in [("metrics", metrics), ("compare_g42", compare), ("mcnemar", mcn)]:
        with open(OUT / f"{name}.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)

    audit = []
    for tool in TOOLS:
        for tactic in TACTICS:
            for rid in RULES[tool][tactic]:
                nid = normalize_id(tool, rid)
                audit.append({"tool": tool, "tactic": tactic, "rule": rid,
                              "title_reported_by_tool": titles[tool].get(nid, "(never fired)"),
                              "fired_default": fire_count[(tool, "default", nid)],
                              "fired_comprehensive": fire_count[(tool, "comprehensive", nid)]})
    with open(OUT / "mapping_audit.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(audit[0]))
        w.writeheader()
        w.writerows(audit)

    n_match = sum(r["match"] == "yes" for r in compare)
    print(f"{len(corpus)} manifests. Cells matching G42 Table III exactly: {n_match}/{len(compare)}")
    for r in compare:
        if r["match"] != "yes":
            print(f"  {r['tactic']:<21} {r['tool']:<10} {r['mode']:<13} ours TP/FP/FN "
                  f"{r['TP']}/{r['FP']}/{r['FN']}  G42 {r['G42_TP']}/{r['G42_FP']}/{r['G42_FN']}")


if __name__ == "__main__":
    main()
