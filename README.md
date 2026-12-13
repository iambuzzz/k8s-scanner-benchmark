# Kubernetes IaC scanner benchmark, label audit and alert ranking (Group 42, IIIT Kota)

B.Tech Project-II (CSD 401), Department of CSE, IIIT Kota. Ambuj Jaiswal, Dev Verma, Priyanshu Rohilla;
supervisor Dr. Gyan Singh Yadav.

**Main results** (details in `RANKING_AND_AUDIT.md` and `REPRODUCTION_REPORT.md`):
- **Label-aligned benchmark:**
  - host-namespace checks are exact (precision 1.00);
  - only Checkov finds hard-coded secrets (19/37);
  - insecure HTTP (122 files) has no rule in 3 of 4 tools;
  - tools evaluate only 58–85% of files.
- **Label audit:** the dataset labels miss most real issues in two categories.
  - Of 348 workload files without resource limits, only 13 are labelled.
  - Of 420 without a securityContext, only 10 are labelled.
  - The audit of 95 sampled alerts was **AI-assisted** (see below).
- **Alert ranking:** a random forest with repository-grouped CV removes 77.8 ± 6.3% of false alarms and keeps
  90.9 ± 2.8% of true alarms (main run, two unreliable categories excluded).

**AI use.** An AI assistant (Claude) helped write the scripts. It also rated the 95 audited alerts, giving a
reason for each (`results/audit/audit_ai_rater.csv`). No human rated them. A deterministic YAML checker
agrees with those ratings on 73 of the 74 items it can decide (Cohen's κ = 0.96); see `results/audit/README.md`.

Reproducible pipeline behind *"Benchmarking Kubernetes IaC Security Scanners Against the Microsoft Threat Matrix"*.
It runs four static scanners in two modes on 1,251 Kubernetes manifests and scores them against the labels
published by Rahman et al. (ACM TOSEM 2023).

## Data source
Replication package of A. Rahman, S. I. Shamim, D. B. Bose, R. Pandita, *"Security Misconfigurations in Open
Source Kubernetes Manifests: An Empirical Study,"* ACM TOSEM 2023, figshare
[10.6084/m9.figshare.17425478](https://doi.org/10.6084/m9.figshare.17425478).

**Download it yourself.** The package has no licence stated, so this repository does not redistribute it. Download
`FIGSHARE-SLIKUBE.zip` from the DOI above and copy these two files into `data/rahman2023/`:

- `data/rahman2023/GITHUB-FINAL-COUNT.csv`: per-manifest misconfiguration counts (1,590 GitHub manifests)
- `data/rahman2023/GITHUB-URLS.csv`: commit-pinned URLs (1,284 unique manifests)

**Important:** the counts are produced by the authors' static tool **SLI-KUBE**, not by manual annotation of every
file. Manual validation exists only for a 240-file oracle set described in the paper. Treat the labels as
"SLI-KUBE output", and describe them that way in the paper.

## Tools (pinned)
| Tool | Version | Installed at |
|---|---|---|
| Trivy | 0.70.0 | `tools/bin/trivy` |
| Checkov | 3.2.529 | `tools/venv` (Python 3.12) |
| Kubescape | 4.0.8 | `tools/bin/kubescape` |
| KubeLinter | 0.8.3 | `tools/bin/kube-linter` |

Binaries are the official macOS arm64 release assets from each project's GitHub releases page.

## Setup (macOS arm64; change the asset names for Linux)
```bash
mkdir -p tools/bin && cd tools
curl -sSL https://github.com/aquasecurity/trivy/releases/download/v0.70.0/trivy_0.70.0_macOS-ARM64.tar.gz | tar -xz -C bin trivy
curl -sSL -o bin/kubescape https://github.com/kubescape/kubescape/releases/download/v4.0.8/kubescape_4.0.8_darwin_arm64
curl -sSL https://github.com/stackrox/kube-linter/releases/download/v0.8.3/kube-linter-darwin_arm64.tar.gz | tar -xz -C bin kube-linter
chmod +x bin/*
uv venv venv --python 3.12 && uv pip install --python venv/bin/python checkov==3.2.529 pyyaml matplotlib 'scikit-learn==1.7.*'
bin/kubescape download artifacts --output ks-artifacts   # rule snapshot for comprehensive mode
cd ..
```

## Run
```bash
python3 src/build_corpus.py          # needs data/rahman2023/*.csv; downloads manifests at pinned commits
tools/venv/bin/python src/run_scanners.py   # 4 tools x 2 modes x 1,251 files, 6 workers, resumable
python3 src/evaluate.py              # metrics, CIs, McNemar, comparison with the paper, mapping audit
python3 src/evaluate_aligned.py      # corrected per-category analysis (label-aligned mapping)
python3 src/extra_analysis.py        # tool coverage + mapping sensitivity
tools/venv/bin/python src/figures.py # paper figures -> results/figures/
tools/venv/bin/python src/alert_ranking.py  # ML alert ranking (needs scikit-learn 1.7 in tools/venv)
tools/venv/bin/python src/alert_ranking.py --trusted-labels  # same, without the 2 categories with unreliable labels
tools/venv/bin/python src/audit_sample.py   # draw the audit sample (95 false positives)
tools/venv/bin/python src/audit_summary.py  # audit results, label-vs-content check, AI-vs-rule kappa
tools/venv/bin/python src/report_figures.py # report / slide figures (audit, label check, features, architecture)
python3 src/audit_kappa.py           # optional: two human raters, Cohen's kappa
```

## Modes
| Tool | Default | Comprehensive |
|---|---|---|
| Trivy | `trivy config` | `trivy fs --scanners misconfig,secret --severity UNKNOWN,...,CRITICAL` |
| Checkov | `checkov --file F --output json --quiet --compact` | + `--framework kubernetes secrets` |
| Kubescape | `kubescape scan F` | `kubescape scan framework allcontrols F` |
| KubeLinter | `kube-linter lint F --format json` | + `--add-all-built-in` |

Extra flags that only affect execution (no telemetry, no update checks, in-memory Trivy cache, Kubescape
`--keep-local`, cached allcontrols artifacts in comprehensive mode) are documented in `src/run_scanners.py`.

Note: in Kubescape 4.0.8, the default file scan runs the *WorkloadScan* and *AllControls* frameworks, not
NSA + MITRE. This is why its two modes give nearly identical results.

## Mappings
`src/mapping.py`:
- `RULES`: scanner rule → tactic, Table II of the paper as actually run (CKV_K8S_38 is also under Credential Access; see the comment).
- `GROUND_TRUTH`: Rahman label column(s) → tactic. Reconstructed so the positive counts equal the paper's.
- `normalize_id`: Trivy IDs `KSV021`, `AVD-KSV-0021` and `KSV-0021` all become `KSV-21`.

Findings: see `REPRODUCTION_REPORT.md`.

## Outputs (`results/`)
- `raw/<tool>_<mode>/<id>.json`: untouched scanner output. `<id>.meta.json` holds the command, exit code and runtime.
- `metrics.csv`: TP / FP / FN / TN, precision, recall, F1 and Wilson 95% intervals.
- `mcnemar.csv`: default vs. comprehensive mode, exact McNemar test.
- `compare_g42.csv`: these numbers next to the paper's Table III.
- `mapping_audit.csv`: each mapped rule with the title the tool reports and how often it fired.
- `aligned_metrics.csv`: per Rahman category, label-aligned rules, per tool + any-tool / majority ensembles.
- `ranking_metrics.csv`, `ranking_per_tool.csv`, `ranking_per_category.csv`, `ranking_features.csv`: alert
  ranking results (see `RANKING_AND_AUDIT.md`); figure `figures/ranking_curve.{png,pdf}`.
- `audit/`: audit sample, AI ratings with reasons (`audit_ai_rater.csv`), rule cross-check
  (`audit_rule_check.csv`, `audit_rule_agreement.txt`), results (`audit_ai_results.csv`, `label_vs_content.csv`), rating instructions (`audit/README.md`).

## Licence
Code: MIT (see `LICENSE`). The scanners are the property of their projects. The manifests and labels belong to
their original authors and to Rahman et al.; they are not included here.

## Citation
If you use this work, please cite the dataset (Rahman et al., ACM TOSEM 2023, figshare
10.6084/m9.figshare.17425478) and our paper (citation to be added after publication).
