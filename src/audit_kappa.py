"""Step 7b: score the manual audit once both raters have filled in their sheets.

Reads results/audit/audit_rater_A.csv and audit_rater_B.csv (column "rating": real / false / unsure).
Reports Cohen's kappa between the raters, and, per tool, the share of "false positives" that both raters
call a real issue, with a Wilson 95% interval. Disagreements are written to audit_disagreements.csv
so the raters can settle them together; a settled value can be put in an optional "final" column of
audit_rater_A.csv, which then wins for that item.

usage: python3 src/audit_kappa.py
"""
import csv
from collections import Counter, defaultdict
from pathlib import Path

from evaluate import f3, wilson

ROOT = Path(__file__).resolve().parent.parent
AUD = ROOT / "results" / "audit"
VALID = {"real", "false", "unsure"}


def load(name):
    rows = {r["item"]: r for r in csv.DictReader(open(AUD / name))}
    bad = [i for i, r in rows.items() if r["rating"].strip().lower() not in VALID]
    if bad:
        raise SystemExit(f"{name}: items {', '.join(bad[:15])}{' ...' if len(bad) > 15 else ''} have no valid "
                         f"rating (use real / false / unsure)")
    return rows


def cohen_kappa(a, b):
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(a) | set(b)) / n ** 2
    return (po - pe) / (1 - pe) if pe < 1 else 1.0, po


def main():
    A, B = load("audit_rater_A.csv"), load("audit_rater_B.csv")
    items = sorted(A, key=int)
    ra = [A[i]["rating"].strip().lower() for i in items]
    rb = [B[i]["rating"].strip().lower() for i in items]
    kappa, agree = cohen_kappa(ra, rb)
    print(f"{len(items)} items, raw agreement {agree:.1%}, Cohen's kappa {kappa:.2f}")

    final = {}
    dis = []
    for i, x, y in zip(items, ra, rb):
        settled = (A[i].get("final") or "").strip().lower()
        if settled in VALID:
            final[i] = settled
        elif x == y:
            final[i] = x
        else:
            final[i] = "disputed"
            dis.append({**{k: A[i][k] for k in ("item", "manifest_id", "github_url", "tool", "category",
                                                 "rules_that_fired")},
                        "rater_A": x, "rater_B": y, "notes_A": A[i]["notes"], "notes_B": B[i]["notes"]})
    if dis:
        with open(AUD / "audit_disagreements.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(dis[0]))
            w.writeheader()
            w.writerows(dis)
        print(f"{len(dis)} disagreements -> results/audit/audit_disagreements.csv")

    out = []
    groups = defaultdict(list)
    for i in items:
        groups[A[i]["tool"]].append(final[i])
        groups["all tools"].append(final[i])
    for g, vals in groups.items():
        c = Counter(vals)
        n = len(vals)
        lo, hi = wilson(c["real"], n)
        out.append({"tool": g, "items": n, "real": c["real"], "false": c["false"], "unsure": c["unsure"],
                    "disputed": c["disputed"], "real_share": f3(c["real"] / n), "real_lo": f3(lo),
                    "real_hi": f3(hi)})
    with open(AUD / "audit_results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    for r in out:
        print(f"{r['tool']:<11} {r['real']:>3}/{r['items']:<3} real issues ({r['real_share']}, 95% CI "
              f"{r['real_lo']}-{r['real_hi']}); false {r['false']}, unsure {r['unsure']}, disputed {r['disputed']}")


if __name__ == "__main__":
    main()
