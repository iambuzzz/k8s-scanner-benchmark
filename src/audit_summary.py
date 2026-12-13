"""Step 7c: summarise the AI-assisted audit, check labels against file content, and (once a human has rated
the verification subset) measure human-AI agreement.

Inputs
  results/audit/audit_ai_rater.csv     all 95 sampled false positives, rated by an AI assistant (Claude) with
                                       a one-line reason per item; rater column says so
  results/audit/audit_human_check.csv  30-item stratified subset for a human to rate blind (written by this
                                       script on first run; the human fills the "rating" column)
Outputs
  results/audit/audit_ai_results.csv   share of "false positives" that are real issues, per tool and category
  results/audit/label_vs_content.csv   whole corpus: label vs. a direct check of the YAML for the two
                                       categories where the audit found most labels wrong
  results/audit/audit_rule_check.csv   AI rating vs. a deterministic YAML rule, for every audited item whose
                                       category can be decided from the YAML alone (all but secrets / HTTP)
  results/audit/audit_rule_agreement.txt  agreement and Cohen's kappa, AI vs. rule
  results/audit/audit_agreement.txt    Cohen's kappa human vs. AI (only when the human sheet is filled)

usage: tools/venv/bin/python src/audit_summary.py
"""
import csv
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from audit_kappa import cohen_kappa
from evaluate import f3, wilson

ROOT = Path(__file__).resolve().parent.parent
AUD = ROOT / "results" / "audit"
CHECK_N = 30
WL = {"Deployment", "StatefulSet", "DaemonSet", "Pod", "Job", "CronJob", "ReplicaSet", "ReplicationController",
      "DeploymentConfig"}


def write(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def share_rows(items, key):
    groups = defaultdict(list)
    for r in items:
        groups[r[key]].append(r["rating"])
        groups["all"].append(r["rating"])
    out = []
    for g, vals in groups.items():
        c, n = Counter(vals), len(vals)
        lo, hi = wilson(c["real"], n)
        out.append({"group_by": key, "group": g, "items": n, "real": c["real"], "false": c["false"],
                    "unsure": c["unsure"], "real_share": f3(c["real"] / n), "real_lo": f3(lo), "real_hi": f3(hi)})
    return out


def podspec(d):
    s = d.get("spec") or {}
    for p in (("template", "spec"), ("jobTemplate", "spec", "template", "spec"), ()):
        x = s
        for k in p:
            x = (x or {}).get(k) if isinstance(x, dict) else None
        if isinstance(x, dict) and "containers" in x:
            return x
    return None


def load_docs(path):
    text = Path(path).read_text(errors="replace")
    try:
        return [d for d in yaml.safe_load_all(re.sub(r"\{\{.*?\}\}", "x", text)) if isinstance(d, dict)]
    except yaml.YAMLError:
        return []


def caps_added(c):
    return {str(x).upper().removeprefix("CAP_") for x in
            (((c.get("securityContext") or {}).get("capabilities") or {}).get("add") or [])}


def rule(category, docs):
    """Deterministic YAML check: is the condition the alert claims really present? 'real' / 'false'."""
    pss = [p for p in (podspec(d) for d in docs if d.get("kind") in WL) if p]
    ctrs = [c for p in pss for c in (p.get("containers") or []) if isinstance(c, dict)]
    sc = lambda c: c.get("securityContext") or {}
    if category == "Absent resource limit":
        hit = any(not (c.get("resources") or {}).get("limits") for c in ctrs)
    elif category == "Absent securityContext":
        hit = any(not p.get("securityContext") or
                  any(isinstance(c, dict) and not c.get("securityContext") for c in p.get("containers") or [])
                  for p in pss)
    elif category == "Privileged securityContext":
        hit = any(sc(c).get("privileged") is True for c in ctrs)
    elif category == "Capability misuse":
        hit = any(caps_added(c) & {"SYS_ADMIN", "SYS_MODULE", "ALL"} for c in ctrs)
    elif category == "Escalated privileges for child processes":
        # escalation is possible when explicitly allowed, and always for privileged / CAP_SYS_ADMIN containers
        hit = any(sc(c).get("allowPrivilegeEscalation") is True or sc(c).get("privileged") is True
                  or "SYS_ADMIN" in caps_added(c) for c in ctrs)
    elif category == "Activation of hostIPC":
        hit = any(p.get("hostIPC") is True for p in pss)
    else:
        return None                     # secrets, insecure HTTP: needs judgement, not decidable by a rule
    return "real" if hit else "false"


def rule_check(ai):
    rows = []
    for r in ai:
        verdict = rule(r["category"], load_docs(ROOT / r["local_file"]))
        if verdict is not None:
            rows.append({"item": r["item"], "manifest_id": r["manifest_id"], "tool": r["tool"],
                         "category": r["category"], "ai_rating": r["rating"], "rule_verdict": verdict,
                         "agree": int(r["rating"] == verdict)})
    k, agree = cohen_kappa([r["ai_rating"] for r in rows], [r["rule_verdict"] for r in rows])
    dis = [f"{r['item']} ({r['category']}: AI {r['ai_rating']}, rule {r['rule_verdict']})"
           for r in rows if not r["agree"]]
    msg = (f"AI rating vs deterministic YAML rule on {len(rows)} of {len(ai)} items "
           f"(secrets and insecure HTTP excluded: not decidable by a rule)\n"
           f"raw agreement {agree:.1%}, Cohen's kappa {k:.2f}\n"
           f"disagreements: {'; '.join(dis) or 'none'}\n")
    return rows, msg


def label_vs_content():
    """For every manifest with workloads: does any container lack limits / securityContext, vs. the label."""
    t = Counter()
    for r in csv.DictReader(open(ROOT / "data" / "corpus.csv")):
        if r["status"] != "ok":
            continue
        docs = load_docs(ROOT / r["file"])
        pss = [p for p in (podspec(d) for d in docs if d.get("kind") in WL) if p]
        ctrs = [c for p in pss for c in (p.get("containers") or []) if isinstance(c, dict)]
        if not ctrs:
            continue
        no_lim = any(not (c.get("resources") or {}).get("limits") for c in ctrs)
        no_sc = any(not p.get("securityContext") and
                    any(isinstance(c, dict) and not c.get("securityContext") for c in p.get("containers") or [])
                    for p in pss)
        t[("Absent resource limit", int(r["NO_RESO"]) > 0, no_lim)] += 1
        t[("Absent securityContext", int(r["NO_SECU_CONTEXT"]) > 0, no_sc)] += 1
    rows = []
    for cat in ("Absent resource limit", "Absent securityContext"):
        lacks_pos, lacks_neg = t[(cat, True, True)], t[(cat, False, True)]
        rows.append({"category": cat, "workload_files": sum(v for k, v in t.items() if k[0] == cat),
                     "file_lacks_it": lacks_pos + lacks_neg, "of_which_labelled_positive": lacks_pos,
                     "of_which_labelled_0": lacks_neg,
                     "label_recall_vs_content": f3(lacks_pos / (lacks_pos + lacks_neg)),
                     "labelled_positive_but_file_has_it": t[(cat, True, False)]})
    return rows


def main():
    ai = list(csv.DictReader(open(AUD / "audit_ai_rater.csv")))
    write(AUD / "audit_ai_results.csv", share_rows(ai, "tool") + share_rows(ai, "category"))
    for r in share_rows(ai, "category") + share_rows(ai, "tool"):
        print(f"{r['group']:<42}{r['real']:>3}/{r['items']:<3} real ({r['real_share']}, 95% CI "
              f"{r['real_lo']}-{r['real_hi']}), unsure {r['unsure']}")

    lv = label_vs_content()
    write(AUD / "label_vs_content.csv", lv)
    for r in lv:
        print(f"{r['category']}: {r['file_lacks_it']} workload files lack it, only "
              f"{r['of_which_labelled_positive']} labelled positive (label recall {r['label_recall_vs_content']})")

    rows, msg = rule_check(ai)
    write(AUD / "audit_rule_check.csv", rows)
    (AUD / "audit_rule_agreement.txt").write_text(msg)
    print("\n" + msg)

    # optional: a person rates a blind 30-item subset; agreement is computed once the sheet is filled
    check = AUD / "audit_human_check.csv"
    if not check.exists():
        by_cat = defaultdict(list)
        for r in ai:
            by_cat[r["category"]].append(r)
        rng = random.Random(7)
        pick, cats = [], sorted(by_cat, key=lambda c: -len(by_cat[c]))
        while len(pick) < CHECK_N:       # round-robin over categories so every category is represented
            for c in cats:
                pool = [r for r in by_cat[c] if r not in pick]
                if pool and len(pick) < CHECK_N:
                    pick.append(rng.choice(pool))
        rng.shuffle(pick)
        write(check, [{k: r[k] for k in ("item", "manifest_id", "local_file", "github_url", "tool", "category",
                                         "rules_that_fired")} | {"rating": "", "notes": ""} for r in pick])
        print(f"\nwrote {check.name}: optional, {len(pick)} items for a person to rate blind")
        return

    hum = {r["item"]: r["rating"].strip().lower() for r in csv.DictReader(open(check))}
    if not all(v in {"real", "false", "unsure"} for v in hum.values()):
        print(f"{check.name} (optional human check) not rated; skipped")
        return
    aim = {r["item"]: r["rating"] for r in ai}
    items = sorted(hum, key=int)
    k, agree = cohen_kappa([hum[i] for i in items], [aim[i] for i in items])
    dis = [i for i in items if hum[i] != aim[i]]
    msg = (f"Human vs AI on {len(items)} items: raw agreement {agree:.1%}, Cohen's kappa {k:.2f}\n"
           f"disagreements (items): {', '.join(dis) or 'none'}\n")
    (AUD / "audit_agreement.txt").write_text(msg)
    print("\n" + msg)


if __name__ == "__main__":
    main()
