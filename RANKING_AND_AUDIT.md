# Objective O4: ML alert ranking and false-positive audit

Status on 13 Dec 2026:
- **Alert ranking:** done.
- **Audit:** done as an **AI-assisted audit**, validated by a deterministic check (no human rating).
  - One AI rater (Claude) labelled all 95 items and wrote a reason for each.
  - A rule-based YAML checker (`rule()` in `src/audit_summary.py`) independently re-decided every item whose
    category can be settled from the YAML alone: 74 of 95 (all but secrets and insecure HTTP).
    **Agreement 98.6%, Cohen's κ = 0.96**; the only difference is item 30 (AI `unsure`, rule `real`).
  - The 21 secret / HTTP items need judgement (is this string a real credential?). For these, the AI's written
    reasons in `audit_ai_rater.csv` are the only check: say so as a limitation.

> **How to report the audit.** It was *not* done by human raters. Never write that the students or "two
> raters" labelled the items. Correct wording: "An AI assistant (Claude) labelled all 95 sampled alerts with
> a written reason, following a fixed rubric. A deterministic YAML checker agreed with it on 73 of the 74
> items that a rule can decide (Cohen's κ = 0.96). The 21 secret and HTTP items rely on the AI's judgement
> alone." The paper's AI disclosure must mention this. The rubric's escalation rule (privileged or
> SYS_ADMIN counts as real) was fixed after looking at the data; say this too.

## 1. Audit results (`src/audit_sample.py`, `src/audit_summary.py`)

**Sample.**
- 95 "false-positive" alerts. A false positive here means the tool fired a label-aligned rule but the
  Rahman et al. label for that category is 0.
- Up to 5 alerts were taken at random from each tool × category cell (seed 42). They come from 72
  distinct files.
- **Rating.** Each item was rated `real`, `false` or `unsure` by reading the manifest, following the
  rules in `results/audit/README.md`. The reason for each item is in `results/audit/audit_ai_rater.csv`.

| Category | Alerts | Real issue (label wrong) | 95% CI | What we found |
|---|---|---|---|---|
| Absent securityContext | 15 | 15 (100%) | 0.80–1.00 | No securityContext at pod or container level |
| Privileged securityContext | 17 (5 files) | 17 (100%) | 0.82–1.00 | `privileged: true`: the 5 known mislabelled files |
| Absent resource limit | 20 | 19 (95%), 1 unsure | 0.76–0.99 | No `resources.limits`; the unsure item is a kustomize patch |
| Escalated privileges | 20 | 5 (25%) | 0.11–0.47 | 15 are just *unset*. The 5 real ones are privileged or have SYS_ADMIN, where Kubernetes always allows escalation |
| Hard-coded secret | 20 | 2 (10%) | 0.03–0.30 | Mostly Secret *names*, mount paths, placeholders and a Stripe publishable key. Real: a base64 private key in a test snapshot, and `example-password` |
| Insecure HTTP | 1 | 1 | – | Ingress without TLS, `ssl-redirect: "false"` |
| hostIPC | 1 | 0 | – | Kubescape C-0038 fired on hostPID |
| Capability misuse | 1 | 1 | – | `SYS_ADMIN` added |

**Per tool.**

| Tool | Real issues | Share |
|---|---|---|
| Checkov | 17/26 | 65% |
| Trivy | 14/24 | 58% |
| Kubescape | 16/26 | 62% |
| KubeLinter | 13/19 | 68% |

The sample is stratified by cell, so the overall 63% (60/95) is **not** a corpus-wide rate. Quote the
per-category numbers.

**Corpus-wide check of the two worst categories (`label_vs_content.csv`).** We read every manifest with
workloads and checked the setting directly in the YAML:

| Category | Files that lack the setting | Of these, labelled positive | Label recall |
|---|---|---|---|
| Absent resource limit | 348 | 13 | **3.7%** |
| Absent securityContext | 420 | 10 | **2.4%** |

**What this means.**
1. For resource limits and securityContext, the scanners' "false positives" are almost all **real**
   issues; the dataset labels miss them.
   - The low precision in `aligned_metrics.csv` for these categories (≈ 0.04) mostly measures the labels,
     not the tools.
   - The labels likely follow a narrower definition inside SLI-KUBE. Say "the labels and the scanners
     disagree on what counts". Do not claim SLI-KUBE is wrong.
2. For secrets and escalated privileges, the false positives are mostly **genuine scanner noise**:
   - Secret rules match on words like "SECRET" in env-var names.
   - Escalation rules flag an unset field.
   This is where alert ranking helps.
3. All 5 privileged-container files flagged at mid-term are confirmed.

## 2. Alert ranking (`src/alert_ranking.py`)

**Setup.**
- One alert = one (manifest, category, tool) triple, using label-aligned rules in comprehensive mode.
- **Features** (all known at scan time): tool, category, agreement of the other tools, how many rules the
  tool fired on the file, and manifest structure (lines, documents, workloads, containers, Helm, object
  kinds).
- **Models:** random forest and logistic regression.
- **Evaluation:**
  - 5-fold cross-validation grouped by repository, repeated with 5 seeds;
  - the threshold is chosen on the training repositories only, to keep 90% of true alarms there;
  - target from mid-term: ≥ 40% fewer false alarms while keeping ≥ 90% of true alarms.

**Two runs.**
- **(A) All categories** (`ranking_metrics.csv`).
- **(B) Trusted labels only** (`ranking_metrics_trusted.csv`, `--trusted-labels`): drops resource limit
  and securityContext, whose labels the audit showed to be unreliable.
- **Report (B) as the main result.** In (A), 61% of the "false alarms" the model removes come from those
  two categories, where the audit says they are real issues. So (A) partly teaches the model to hide real
  problems.

| Run | Method | False alarms removed | True alarms kept | PR-AUC (chance) |
|---|---|---|---|---|
| A: 3,768 alerts, 137 true | Keep all | 0% | 100% | – |
| | ≥ 2 tools agree | 4.4% | 85.4% | – |
| | Tool + category only (RF) | 25.0% ± 4.1 | 93.6% ± 2.3 | 0.12 (0.036) |
| | Logistic regression | 25.8% ± 6.7 | 93.4% ± 4.1 | 0.19 |
| | Random forest | 68.5% ± 7.6 | 96.2% ± 2.1 | 0.21 |
| **B: 1,337 alerts, 57 true** | Keep all | 0% | 100% | – |
| | ≥ 2 tools agree | 9.2% | 64.9% | – |
| | Tool + category only (RF) | 50.8% ± 19.6 | 89.1% ± 7.1 | 0.24 (0.043) |
| | Logistic regression | 38.9% ± 16.6 | 81.4% ± 13.5 | 0.38 |
| | **Random forest** | **77.8% ± 6.3** | **90.9% ± 2.8** | **0.64**; ROC-AUC 0.96 |

The ± values are standard deviations over the 5 seeds.

**Reading run B.**
- The random forest meets the target (≥ 40% / ≥ 90%), but recall is right at the 90% line.
- Precision rises from 4.3% to ≈ 12.7%.
- All of the gain comes from **escalated privileges**:
  - 79% of its 1,156 false alarms are removed;
  - 8 of its 12 true alarms are kept.
  The audit says ~75% of those false alarms really are false.
- **Secrets are not helped.** Only 1 of 104 false alarms is removed.
- The 17 privileged alerts are all kept, which is correct: the audit says they are real.
- Important features: category, how noisy the tools are on the file, file length, and tool agreement.

**Limits. Say these in the paper and the viva.**
- **Small and narrow.** There are only 57 true alarms, and one category dominates the result.
- **The curves are optimistic.** `figures/ranking_curve*.png` pool out-of-fold scores, which amounts to an
  oracle threshold. The fair numbers are in the table.
- **Seed 0 vs. the mean.** The per-tool and per-category files show seed 0. Quote the 5-seed mean ± SD.

## 3. Optional: human check
Not done and not needed for the claims above. If time allows later, one person can rate
`results/audit/audit_human_check.csv` (30 items) blind, without opening `audit_ai_rater.csv`, and re-run
`src/audit_summary.py`; it then writes human–AI κ to `audit_agreement.txt`. Report the κ from before any fixes.
