"""Step 8: figures for the final report and presentation (audit, label check, ranking features, coverage).

Reads only result CSVs written by earlier steps; writes PNG + PDF to results/figures/.
usage: tools/venv/bin/python src/report_figures.py
"""
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
RES, FIG = ROOT / "results", ROOT / "results" / "figures"
NAVY, ORANGE, GREY, GREEN = "#203864", "#ED7D31", "#B8BDC7", "#1E7B34"
plt.rcParams.update({"font.family": "serif", "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
                     "font.size": 11, "axes.spines.top": False, "axes.spines.right": False})


def rows(path):
    return list(csv.DictReader(open(path)))


def save(fig, name):
    fig.tight_layout()
    for ext in ("png", "pdf"):
        fig.savefig(FIG / f"{name}.{ext}", dpi=200)
    plt.close(fig)


def audit():
    short = {"Absent securityContext": "Absent securityContext", "Privileged securityContext": "Privileged container",
             "Absent resource limit": "Absent resource limit",
             "Escalated privileges for child processes": "Escalated privileges", "Hard-coded secret": "Hard-coded secret"}
    data = {r["group"]: r for r in rows(RES / "audit" / "audit_ai_results.csv") if r["group_by"] == "category"}
    cats = [c for c in short if c in data]
    real = [int(data[c]["real"]) for c in cats]
    false = [int(data[c]["false"]) for c in cats]
    unsure = [int(data[c]["unsure"]) for c in cats]
    fig, ax = plt.subplots(figsize=(7, 3.5))
    y = range(len(cats))[::-1]
    ax.barh(y, real, color=NAVY, label="real issue (label wrong)")
    ax.barh(y, unsure, left=real, color=GREY, label="unsure")
    ax.barh(y, false, left=[a + b for a, b in zip(real, unsure)], color=ORANGE, label="false alarm")
    for yi, r, n in zip(y, real, [a + b + c for a, b, c in zip(real, false, unsure)]):
        ax.text(n + 0.3, yi, f"{r}/{n} real", va="center", fontsize=10)
    ax.set_yticks(list(y), [short[c] for c in cats])
    ax.set_xlabel("Audited 'false positive' alerts")
    ax.set_xlim(0, 25)
    ax.legend(loc="upper center", bbox_to_anchor=(0.45, -0.22), ncol=3, frameon=False, fontsize=9)
    save(fig, "audit_by_category")


def labels():
    data = rows(RES / "audit" / "label_vs_content.csv")
    fig, ax = plt.subplots(figsize=(6, 3.2))
    x = range(len(data))
    lacks = [int(r["file_lacks_it"]) for r in data]
    pos = [int(r["of_which_labelled_positive"]) for r in data]
    ax.bar([i - 0.2 for i in x], lacks, 0.4, color=GREY, label="workload files that lack the setting (YAML check)")
    ax.bar([i + 0.2 for i in x], pos, 0.4, color=NAVY, label="of these, labelled positive in the dataset")
    for i, (a, b) in enumerate(zip(lacks, pos)):
        ax.text(i - 0.2, a + 6, str(a), ha="center")
        ax.text(i + 0.2, b + 6, f"{b} ({b / a:.1%})", ha="center", color=NAVY)
    ax.set_xticks(list(x), [r["category"] for r in data])
    ax.set_ylabel("Files")
    ax.set_ylim(0, max(lacks) * 1.35)
    ax.legend(loc="upper left", frameon=False, fontsize=9)
    save(fig, "label_vs_content")


def features():
    data = rows(RES / "ranking_features_trusted.csv")[:10]
    names = [r["feature"].replace("cat=Escalated privileges for child processes", "category = escalation")
             .replace("cat=Hard-coded secret", "category = secret") for r in data]
    nice = {"mean_rules_fired": "rules fired on file (all tools)", "n_lines": "file length (lines)",
            "agree_n": "other tools agreeing (count)", "agree_frac": "other tools agreeing (share)",
            "n_docs": "YAML documents", "tool_rules_fired": "rules fired by this tool", "n_workloads": "workloads",
            "kind_Secret": "contains a Secret object"}
    names = [nice.get(n, n) for n in names]
    imp = [float(r["rf_importance"]) for r in data]
    fig, ax = plt.subplots(figsize=(6, 3.4))
    ax.barh(range(len(imp))[::-1], imp, color=NAVY)
    ax.set_yticks(range(len(imp))[::-1], names)
    ax.set_xlabel("Random-forest importance (main run)")
    save(fig, "ranking_features")



def architecture():
    from matplotlib.patches import FancyBboxPatch
    fig, ax = plt.subplots(figsize=(10, 4.2))
    ax.set_xlim(0, 10); ax.set_ylim(0.4, 4.6); ax.axis("off")

    def node(x, y, title, sub, hi=False, w=1.42, h=0.82):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                    fc="#FDF0E6" if hi else "#EEF2F8", ec=ORANGE if hi else NAVY, lw=1.3))
        ax.text(x + w / 2, y + h * 0.63, title, ha="center", va="center", fontsize=10.5, weight="bold", color=NAVY)
        ax.text(x + w / 2, y + h * 0.3, sub, ha="center", va="center", fontsize=8.5)

    def arrow(x1, y1, x2, y2):
        ax.annotate("", (x2, y2), (x1, y1), arrowprops=dict(arrowstyle="-|>", color=NAVY, lw=1.3))

    ax.text(0.05, 4.35, "A. Benchmark pipeline", fontsize=11, weight="bold", color=NAVY)
    top = [("Replication pkg", "labels + URLs"), ("build_corpus", "1,251 manifests"), ("run_scanners", "4 tools x 2 modes"),
           ("Parse JSON", "normalize_id()"), ("Rule mapping", "label-aligned"), ("evaluate", "P, R, Wilson CI")]
    for i, (a, b) in enumerate(top):
        node(0.05 + i * 1.66, 3.3, a, b)
        if i:
            arrow(0.05 + i * 1.66 - 0.23, 3.71, 0.05 + i * 1.66 - 0.01, 3.71)
    ax.text(0.05, 2.55, "B. Label audit", fontsize=11, weight="bold", color=NAVY)
    bot1 = [("audit_sample", "95 'false positives'"), ("Rating", "rubric + reasons"), ("YAML rule check", "kappa, corpus scan")]
    for i, (a, b) in enumerate(bot1):
        node(0.05 + i * 1.66, 1.5, a, b)
        if i:
            arrow(0.05 + i * 1.66 - 0.23, 1.91, 0.05 + i * 1.66 - 0.01, 1.91)
    ax.text(6.75, 2.55, "C. Alert ranking", fontsize=11, weight="bold", color=NAVY)
    bot2 = [("Alert table", "34 features"), ("RF / LogReg", "grouped CV", True), ("Keep / drop", "90% recall thr.")]
    for i, t in enumerate(bot2):
        node(5.03 + i * 1.66, 1.5, t[0], t[1], hi=len(t) > 2)
        if i:
            arrow(5.03 + i * 1.66 - 0.23, 1.91, 5.03 + i * 1.66 - 0.01, 1.91)
    arrow(5.0 + 0.71, 3.28, 0.05 + 0.71, 2.34)     # detections -> audit
    arrow(5.0 + 0.71, 3.28, 5.03 + 0.71, 2.34)     # detections -> ranking
    arrow(3.37 + 1.42, 1.91, 5.02, 1.91)
    ax.text(4.9, 1.2, "trusted\ncategories", ha="center", fontsize=8, style="italic")
    ax.text(0.05, 0.6, "Outputs: metrics.csv, aligned_metrics.csv, coverage.csv, mcnemar.csv, audit/*.csv, "
            "ranking_*.csv, figures/*  (all regenerated by the scripts in src/)", fontsize=9, style="italic")
    save(fig, "architecture")


if __name__ == "__main__":
    architecture()
    audit()
    labels()
    features()
    print("figures written to", FIG)
