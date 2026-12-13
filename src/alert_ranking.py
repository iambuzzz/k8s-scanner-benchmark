"""Step 6: ML alert ranking. Can a model trained on scanner output push false alarms down the list?

Unit of analysis: one *alert* = (manifest, category, tool), meaning the tool fired at least one of its
label-aligned rules (mapping_aligned.CATEGORIES) for that category on that manifest, comprehensive mode.
An alert is a true alarm if the Rahman et al. label for the category is > 0, else a false alarm.

Features (all available at scan time, no label information):
  - which tool raised it, which category it is
  - agreement: how many *other* tools that have a rule for the category fired on the same file
  - tool noise on the file: total rules this tool fired, and the mean over all four tools
  - manifest structure: documents, lines, workload objects, containers, Helm templating, object kinds
Category-specific content checks (e.g. "has resources.limits") are deliberately NOT features: they would
just re-implement SLI-KUBE, the tool that produced the labels.

Evaluation (no leakage across repositories):
  outer: StratifiedGroupKFold(5) grouped by GitHub repository, repeated with 5 seeds
  inner: on the training repositories only, GroupKFold(4) out-of-fold scores pick the highest threshold
         that keeps >= 90% of true alarms; that threshold is then applied to the unseen test repositories.
Baselines: keep every alert; keep alerts that >= 2 tools agree on.

Writes results/ranking_metrics.csv, ranking_per_tool.csv, ranking_per_category.csv,
ranking_features.csv, results/figures/ranking_curve.{png,pdf}.

Variant --trusted-labels: drops "Absent resource limit" and "Absent securityContext". The manual audit
(RANKING_AND_AUDIT.md) found that labels in these two categories miss about 96-98% of files that lack the
setting, so a model trained on them learns to suppress real issues. Outputs then get the suffix _trusted.

usage: tools/venv/bin/python src/alert_ranking.py [--trusted-labels]
"""
import csv
import re
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
import yaml
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import GroupKFold, StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from evaluate import f3, wilson
from mapping import TOOLS
from mapping_aligned import CATEGORIES, matches

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results"
MODE = "comprehensive"
TARGET_RECALL = 0.90
SEEDS = [0, 1, 2, 3, 4]
WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "Pod", "Job", "CronJob", "ReplicaSet",
             "ReplicationController", "DeploymentConfig"}
KINDS = ["Service", "ConfigMap", "Secret", "Ingress", "Role", "ClusterRole", "ServiceAccount", "Namespace"]


def containers(obj):
    """Containers of a workload object, wherever its pod spec sits."""
    spec = obj.get("spec") or {}
    for path in (("template", "spec"), ("jobTemplate", "spec", "template", "spec"), ()):
        s = spec
        for k in path:
            s = (s or {}).get(k) if isinstance(s, dict) else None
        if isinstance(s, dict) and isinstance(s.get("containers"), list):
            return len(s["containers"]) + len(s.get("initContainers") or [])
    return 0


def manifest_features(path, rel_path):
    text = path.read_text(errors="replace")
    templ = int("{{" in text)
    docs, parse_err = [], 0
    try:
        # Helm placeholders break YAML; blank them so the structure can still be read
        docs = [d for d in yaml.safe_load_all(re.sub(r"\{\{.*?\}\}", "x", text)) if isinstance(d, dict)]
    except yaml.YAMLError:
        parse_err = 1
    kinds = [str(d.get("kind", "")) for d in docs]
    feats = {
        "n_lines": len(text.splitlines()),
        "n_docs": len(docs),
        "n_workloads": sum(k in WORKLOADS for k in kinds),
        "n_containers": sum(containers(d) for d in docs if d.get("kind") in WORKLOADS),
        "helm_template": templ,
        "helm_path": int("/templates/" in rel_path or "/charts/" in rel_path),
        "yaml_error": parse_err,
    }
    for k in KINDS:
        feats[f"kind_{k}"] = int(k in kinds)
    return feats


def build_alerts():
    corpus = {r["id"]: r for r in csv.DictReader(open(ROOT / "data" / "corpus.csv")) if r["status"] == "ok"}
    fired = defaultdict(set)
    for r in csv.DictReader(open(OUT / "detections.csv")):
        if r["mode"] == MODE:
            fired[(r["tool"], r["id"])] = set(r["fired"].split())
    mfeat = {i: manifest_features(ROOT / r["file"], r["rel_path"]) for i, r in corpus.items()}

    rows = []
    for cat, (cols, rules, _note) in CATEGORIES.items():
        with_rule = [t for t in TOOLS if rules[t]]
        for i, r in corpus.items():
            hit = {t: matches(rules[t], fired[(t, i)]) for t in with_rule}
            label = int(any(int(r[c]) > 0 for c in cols))
            noise = {t: len(fired[(t, i)]) for t in TOOLS}
            for t in with_rule:
                if not hit[t]:
                    continue
                others = [u for u in with_rule if u != t]
                agree = sum(hit[u] for u in others)
                rows.append({
                    "id": i, "repo": r["rel_path"].split("/")[0], "tool": t, "category": cat, "label": label,
                    "agree_n": agree, "agree_frac": agree / len(others) if others else 0.0,
                    "tool_rules_fired": noise[t], "mean_rules_fired": float(np.mean(list(noise.values()))),
                    **mfeat[i],
                })
    return rows


def design(rows):
    cats = list(CATEGORIES)
    num = ["agree_n", "agree_frac", "tool_rules_fired", "mean_rules_fired", "n_lines", "n_docs", "n_workloads",
           "n_containers", "helm_template", "helm_path", "yaml_error"] + [f"kind_{k}" for k in KINDS]
    names = num + [f"tool={t}" for t in TOOLS] + [f"cat={c}" for c in cats]
    X = np.array([[float(r[c]) for c in num] + [float(r["tool"] == t) for t in TOOLS]
                  + [float(r["category"] == c) for c in cats] for r in rows])
    X[:, num.index("n_lines")] = np.log1p(X[:, num.index("n_lines")])
    X[:, num.index("tool_rules_fired")] = np.log1p(X[:, num.index("tool_rules_fired")])
    y = np.array([r["label"] for r in rows])
    groups = np.array([r["repo"] for r in rows])
    return X, y, groups, names


def _lr(seed):
    return make_pipeline(StandardScaler(), LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000))


def _rf(seed):
    return RandomForestClassifier(n_estimators=300, min_samples_leaf=3, class_weight="balanced_subsample",
                                  random_state=seed, n_jobs=-1)


ALL = lambda n: True
PRIOR_ONLY = lambda n: n.startswith(("tool=", "cat="))
# name -> (model factory, which features it may use). The "prior only" model sees only tool and category:
# it shows how much is gained just by learning which tool/category pairs are usually wrong.
MODELS = {
    "prior only (tool + category, RF)": (_rf, PRIOR_ONLY),
    "logistic regression": (_lr, ALL),
    "random forest": (_rf, ALL),
}


def threshold_for_recall(scores, y, target):
    """Highest threshold whose recall on (scores, y) is still >= target."""
    pos = np.sort(scores[y == 1])[::-1]
    if len(pos) == 0:
        return -np.inf
    k = int(np.ceil(target * len(pos)))          # need the top-k positives kept
    return pos[k - 1]


def inner_threshold(make, X, y, g, seed):
    n_groups = len(set(g))
    oof = np.full(len(y), np.nan)
    for tr, va in GroupKFold(n_splits=min(4, n_groups)).split(X, y, g):
        if len(set(y[tr])) < 2:
            continue
        oof[va] = make(seed).fit(X[tr], y[tr]).predict_proba(X[va])[:, 1]
    ok = ~np.isnan(oof)
    return threshold_for_recall(oof[ok], y[ok], TARGET_RECALL)


def run_cv(X, y, g, make, seed):
    """-> out-of-fold scores, and keep/drop decision with thresholds chosen on training repos only."""
    scores, keep = np.zeros(len(y)), np.zeros(len(y), dtype=bool)
    for tr, te in StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed).split(X, y, g):
        thr = inner_threshold(make, X[tr], y[tr], g[tr], seed)
        model = make(seed).fit(X[tr], y[tr])
        scores[te] = model.predict_proba(X[te])[:, 1]
        keep[te] = scores[te] >= thr
    return scores, keep


def summarise(name, keep, y, extra=None):
    tp_all, fp_all = int((y == 1).sum()), int((y == 0).sum())
    tp, fp = int((keep & (y == 1)).sum()), int((keep & (y == 0)).sum())
    rlo, rhi = wilson(tp, tp_all)
    div = lambda a, b: a / b if b else None
    return {"method": name, "alerts_in": len(y), "true_alarms_in": tp_all, "false_alarms_in": fp_all,
            "alerts_kept": tp + fp, "true_kept": tp, "false_kept": fp,
            "true_alarm_recall": f3(div(tp, tp_all)), "recall_lo": f3(rlo), "recall_hi": f3(rhi),
            "false_alarm_reduction": f3(1 - fp / fp_all if fp_all else None), "precision_after": f3(tp / (tp + fp) if tp + fp else None),
            **(extra or {})}


UNTRUSTED = {"Absent resource limit", "Absent securityContext"}
SUFFIX = ""


def main():
    global SUFFIX
    rows = build_alerts()
    if "--trusted-labels" in sys.argv:
        SUFFIX = "_trusted"
        rows = [r for r in rows if r["category"] not in UNTRUSTED]
    X, y, g, names = design(rows)
    print(f"{len(rows)} alerts from {len(set(r['id'] for r in rows))} files, {len(set(g))} repositories; "
          f"{y.sum()} true alarms ({y.mean():.1%}), {len(y) - y.sum()} false alarms")

    out, per_tool, per_cat = [], [], []
    out.append(summarise("baseline: keep all alerts", np.ones(len(y), bool), y, {"seeds": 0}))
    agree = X[:, names.index("agree_n")] >= 1
    out.append(summarise("baseline: >= 2 tools agree", agree, y, {"seeds": 0}))

    curves = {}
    for mname, (make, use) in MODELS.items():
        Xm = X[:, [j for j, n in enumerate(names) if use(n)]]
        res = []
        for seed in SEEDS:
            scores, keep = run_cv(Xm, y, g, make, seed)
            res.append((scores, keep))
        # rows report seed 0; the *_mean / *_sd columns summarise all seeds
        reds = [1 - (k & (y == 0)).sum() / (y == 0).sum() for _, k in res]
        recs = [(k & (y == 1)).sum() / (y == 1).sum() for _, k in res]
        aps = [average_precision_score(y, s) for s, _ in res]
        aucs = [roc_auc_score(y, s) for s, _ in res]
        keep0 = res[0][1]
        out.append(summarise(mname, keep0, y, {
            "seeds": len(SEEDS),
            "reduction_mean": f3(np.mean(reds)), "reduction_sd": f3(np.std(reds)),
            "recall_mean": f3(np.mean(recs)), "recall_sd": f3(np.std(recs)),
            "PR_AUC_mean": f3(np.mean(aps)), "ROC_AUC_mean": f3(np.mean(aucs)),
            "PR_AUC_chance": f3(y.mean())}))
        curves[mname] = res[0][0]
        for t in TOOLS:
            m = np.array([r["tool"] == t for r in rows])
            if m.sum() and y[m].sum():
                per_tool.append(summarise(mname, keep0[m], y[m], {"tool": t}))
        for c in CATEGORIES:
            m = np.array([r["category"] == c for r in rows])
            if m.sum():
                per_cat.append(summarise(mname, keep0[m], y[m], {"category": c}))

    for t in TOOLS:
        m = np.array([r["tool"] == t for r in rows])
        if m.sum() and y[m].sum():
            per_tool.append(summarise("baseline: keep all alerts", np.ones(m.sum(), bool), y[m], {"tool": t}))

    def write(name, data):
        keys = []
        for d in data:
            keys += [k for k in d if k not in keys]
        with open(OUT / name, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            w.writerows(data)

    write(f"ranking_metrics{SUFFIX}.csv", out)
    write(f"ranking_per_tool{SUFFIX}.csv", per_tool)
    write(f"ranking_per_category{SUFFIX}.csv", per_cat)

    # feature importance, fitted on all alerts (descriptive only, not an evaluation)
    lr = _lr(0).fit(X, y)
    rf = _rf(0).fit(X, y)
    coef = lr[-1].coef_[0]
    imp = sorted(zip(names, coef, rf.feature_importances_), key=lambda x: -x[2])
    write(f"ranking_features{SUFFIX}.csv", [{"feature": n, "logreg_coef_std": f3(c), "rf_importance": f3(i)}
                                   for n, c, i in imp])

    figure(curves, y, agree)

    print(f"\n{'method':<34}{'kept':>6}{'true kept':>11}{'recall':>8}{'FP cut':>8}{'prec':>7}")
    for d in out:
        print(f"{d['method']:<34}{d['alerts_kept']:>6}{d['true_kept']:>7}/{d['true_alarms_in']:<3}"
              f"{d['true_alarm_recall']:>8}{d['false_alarm_reduction']:>8}{d['precision_after']:>7}"
              + (f"   (5 seeds: FP cut {d['reduction_mean']}±{d['reduction_sd']}, recall {d['recall_mean']}"
                 f"±{d['recall_sd']}, PR-AUC {d['PR_AUC_mean']} vs chance {d['PR_AUC_chance']},"
                 f" ROC-AUC {d['ROC_AUC_mean']})" if d.get("seeds") else ""))
    print("\ntop features (RF importance):", ", ".join(f"{n} {i:.2f}" for n, _, i in imp[:6]))


def figure(curves, y, agree):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(5.2, 3.6))
    n_fp = (y == 0).sum()
    styles = {"random forest": ("#1f5aa6", "-"), "logistic regression": ("#7a7a7a", "--"),
              "prior only (tool + category, RF)": ("#e08e0b", ":")}
    for name, s in curves.items():
        thr = np.unique(s)[::-1]
        rec = [((s >= t) & (y == 1)).sum() / y.sum() for t in thr]
        red = [1 - ((s >= t) & (y == 0)).sum() / n_fp for t in thr]
        ax.plot(rec, red, label=name, color=styles[name][0], linestyle=styles[name][1], lw=1.8)
    ax.scatter([(agree & (y == 1)).sum() / y.sum()], [1 - (agree & (y == 0)).sum() / n_fp],
               color="#c0392b", zorder=3, label="≥ 2 tools agree")
    ax.axvline(TARGET_RECALL, color="#bbbbbb", lw=0.8)
    ax.axhline(0.40, color="#bbbbbb", lw=0.8)
    ax.set_xlabel("True alarms kept (recall)")
    ax.set_ylabel("False alarms removed")
    ax.set_xlim(0, 1.02)
    ax.set_ylim(0, 1.02)
    ax.legend(frameon=False, fontsize=8, loc="lower left")
    ax.set_title("Alert ranking, repository-grouped CV", fontsize=10)
    fig.tight_layout()
    for ext in ("png", "pdf"):
        fig.savefig(OUT / "figures" / f"ranking_curve{SUFFIX}.{ext}", dpi=200)


if __name__ == "__main__":
    main()
