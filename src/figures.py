"""Step 6: figures for the paper and slides (PNG + PDF) in results/figures/.

usage: tools/venv/bin/python src/figures.py
"""
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
FIG = RES / "figures"

TOOLS = ["checkov", "trivy", "kubelinter", "kubescape"]
LABEL = {"checkov": "Checkov", "trivy": "Trivy", "kubelinter": "KubeLinter", "kubescape": "Kubescape"}
COLOR = {"checkov": "#2a78d6", "trivy": "#eb6834", "kubelinter": "#1baf7a", "kubescape": "#eda100"}
MARK = {"checkov": "o", "trivy": "s", "kubelinter": "^", "kubescape": "D"}  # shape backs up colour
INK, INK2, GRID = "#1a1a1a", "#52514e", "#e4e3df"

plt.rcParams.update({"font.family": "Times New Roman", "font.size": 9, "axes.edgecolor": GRID,
                     "xtick.color": INK2, "ytick.color": INK2, "axes.labelcolor": INK2})


def recall_ci():
    rows = [r for r in csv.DictReader(open(RES / "aligned_metrics.csv")) if r["mode"] == "comprehensive"]
    cats = ["Insecure HTTP", "Hard-coded secret", "Absent resource limit", "Absent securityContext",
            "Activation of hostNetwork", "Activation of hostPID", "Escalated privileges for child processes"]
    short = {"Escalated privileges for child processes": "Escalated privileges",
             "Activation of hostNetwork": "hostNetwork", "Activation of hostPID": "hostPID"}
    fig, ax = plt.subplots(figsize=(3.5, 3.1), dpi=300)
    for ci, cat in enumerate(cats):
        pos = next(r for r in rows if r["category"] == cat)["positives"]
        missing = [LABEL[t] for t in TOOLS
                   if next(x for x in rows if x["category"] == cat and x["tool"] == t)["has_rule"] == "no"]
        if missing:
            # one missing tool: write in that tool's own (empty) row; several: above the row
            slot = [t for t in TOOLS if LABEL[t] in missing]
            ty = ci + (TOOLS.index(slot[0]) - 1.5) * 0.17 if len(slot) == 1 else ci - 0.1
            ax.text(0.04 if len(slot) == 1 else 0.08, ty, "no rule in " + ", ".join(missing), fontsize=6,
                    color=INK2, va="center")
        for ti, tool in enumerate(TOOLS):
            r = next(x for x in rows if x["category"] == cat and x["tool"] == tool)
            y = ci + (ti - 1.5) * 0.17
            if r["has_rule"] == "no":
                continue
            rec, lo, hi = float(r["recall"]), float(r["recall_lo"]), float(r["recall_hi"])
            ax.plot([lo, hi], [y, y], color=COLOR[tool], lw=1.1, solid_capstyle="round")
            ax.plot(rec, y, MARK[tool], color=COLOR[tool], ms=3.6, mec="white", mew=0.5)
        ax.text(1.02, ci, f"n={pos}", fontsize=6.5, color=INK2, va="center", transform=ax.get_yaxis_transform())
    ax.set_yticks(range(len(cats)))
    ax.set_yticklabels([short.get(c, c) for c in cats], color=INK)
    ax.invert_yaxis()
    ax.set_xlim(0, 1)
    ax.set_xlabel("Recall (dot) with Wilson 95% interval (line)")
    ax.xaxis.grid(True, color=GRID, lw=0.5)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.tick_params(length=0)
    handles = [plt.Line2D([], [], marker=MARK[t], color=COLOR[t], lw=1.1, ms=3.6, mec="white", mew=0.5,
                          label=LABEL[t]) for t in TOOLS]
    ax.legend(handles=handles, ncol=4, frameon=False, fontsize=6.5, loc="lower center",
              bbox_to_anchor=(0.42, 1.02), handletextpad=0.2, columnspacing=0.8)
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(FIG / f"recall_ci.{ext}")
    plt.close(fig)


def sensitivity():
    rows = list(csv.DictReader(open(RES / "mapping_sensitivity.csv")))
    tactics = ["Initial Access", "Persistence", "Privilege Escalation", "Lateral Movement", "Credential Access",
               "Impact"]
    fig, ax = plt.subplots(figsize=(3.5, 2.5), dpi=300)
    bw = 0.19
    for ti, tool in enumerate(TOOLS):
        for k, t in enumerate(tactics):
            r = next(x for x in rows if x["tactic"] == t and x["tool"] == tool)
            n = int(r["alerts_tactic_mapping"])
            share = float(r["unrelated_share"]) if r["unrelated_share"] else 0.0
            x = k + (ti - 1.5) * bw
            ax.bar(x, share * 100, width=bw, color=COLOR[tool], edgecolor="white", lw=0.6,
                   label=LABEL[tool] if k == 0 else None, zorder=3)
            if n == 0:
                ax.text(x, 2, "–", ha="center", fontsize=6, color=INK2)
    ax.set_xticks(range(len(tactics)))
    ax.set_xticklabels(["Initial\nAccess", "Persist-\nence", "Privilege\nEscal.", "Lateral\nMovem.",
                        "Credential\nAccess", "Impact"], fontsize=7, color=INK)
    ax.set_ylabel("Alerts from rules unrelated\nto the label (%)", fontsize=8)
    ax.set_ylim(0, 105)
    ax.yaxis.grid(True, color=GRID, lw=0.5, zorder=0)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.tick_params(length=0)
    ax.legend(ncol=4, frameon=False, fontsize=6.5, loc="lower center", bbox_to_anchor=(0.5, 1.0),
              handletextpad=0.3, columnspacing=0.8)
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(FIG / f"mapping_sensitivity.{ext}")
    plt.close(fig)


def found_table():
    """Slide version: 'found X of N' per category and tool, shaded by the share found."""
    from matplotlib.colors import LinearSegmentedColormap
    rows = [r for r in csv.DictReader(open(RES / "aligned_metrics.csv")) if r["mode"] == "comprehensive"]
    cats = [("Insecure HTTP", "Insecure HTTP (http://)"), ("Hard-coded secret", "Password / token in file"),
            ("Absent resource limit", "No CPU / memory limit"), ("Absent securityContext", "No security settings"),
            ("Activation of hostNetwork", "Uses host network"), ("Activation of hostPID", "Sees host processes"),
            ("Escalated privileges for child processes", "Can gain more privileges")]
    blues = LinearSegmentedColormap.from_list("b", ["#eaf1fb", "#2a78d6", "#123a6b"])
    fig, ax = plt.subplots(figsize=(6.4, 4.6), dpi=250)
    ax.set_xlim(0, len(TOOLS))
    ax.set_ylim(len(cats), 0)
    for ri, (cat, name) in enumerate(cats):
        for ci, tool in enumerate(TOOLS):
            r = next(x for x in rows if x["category"] == cat and x["tool"] == tool)
            if r["has_rule"] == "no":
                face, text, ink = "#efeeea", "no rule", INK2
            else:
                share = int(r["TP"]) / int(r["positives"])
                face = blues(0.08 + 0.92 * share)
                text = f"{r['TP']} / {r['positives']}"
                ink = "white" if share >= 0.45 else INK
            ax.add_patch(plt.Rectangle((ci + 0.04, ri + 0.06), 0.92, 0.88, color=face, lw=0))
            ax.text(ci + 0.5, ri + 0.5, text, ha="center", va="center", fontsize=13,
                    color=ink, fontweight="bold" if text != "no rule" else "normal")
    ax.set_xticks([i + 0.5 for i in range(len(TOOLS))])
    ax.set_xticklabels([LABEL[t] for t in TOOLS], fontsize=13, color=INK, fontweight="bold")
    ax.xaxis.tick_top()
    ax.set_yticks([i + 0.5 for i in range(len(cats))])
    ax.set_yticklabels([n for _, n in cats], fontsize=13, color=INK)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)
    fig.tight_layout()
    fig.savefig(FIG / "found_table.png")
    plt.close(fig)


if __name__ == "__main__":
    FIG.mkdir(parents=True, exist_ok=True)
    recall_ci()
    sensitivity()
    found_table()
    print("figures ->", FIG)
