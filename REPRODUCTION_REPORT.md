# Reproduction report: Kubernetes IaC scanner benchmark (G42)

13 October 2026. Everything below was regenerated from public data with the code in `src/`; numbers come from `results/*.csv`.

## 1. What was rebuilt
| Step | Result |
|---|---|
| Data | Rahman et al. (ACM TOSEM 2023) replication package, figshare DOI 10.6084/m9.figshare.17425478 |
| Corpus | 1,284 GitHub manifests that have commit-pinned URLs → 1,251 downloaded, 33 return HTTP 404 (**same counts as the paper**) |
| Tools | Trivy 0.70.0, Checkov 3.2.529, Kubescape 4.0.8, KubeLinter 0.8.3 (official release builds) |
| Runs | 4 tools × 2 modes × 1,251 files = 10,008 scans, 6 parallel workers, raw output kept in `results/raw/` |
| Ground truth | Label column → tactic mapping reconstructed; it reproduces every positive count in the paper (IA 122, Persistence 1, PE 17, LM 5, CA 37, Impact 19) |

## 2. Reproduction of G42 Table III
**42 of 48 cells match exactly** (`results/compare_g42.csv`).

- **All Checkov, Trivy and KubeLinter cells match, in both modes.**
- **The 6 differing cells are all Kubescape false-positive counts.** TP and FN are identical; FP differs by 2–7.
  - Privilege Escalation: ours 308 FP vs. paper 313 / 315.
  - Credential Access: ours 14 FP vs. paper 18.
  - Impact: ours 239 FP vs. paper 235 / 237.
  - Cause: Kubescape downloads its rule library at run time, so pinning the binary does not pin the rules. The paper itself shows the same drift between its two Kubescape modes.
- **One undocumented difference.** Checkov's Credential Access numbers (24 TP / 497 FP) are reproduced only when `CKV_K8S_38` (service-account token mounting) is mapped to Credential Access as well as Privilege Escalation. Table II's footnote says it is Privilege Escalation only, so the footnote is wrong, not the numbers.

**Conclusion:** the original scanner runs were done correctly and are reproducible.

## 3. Problems that a reviewer would find (most serious first)

### 3.1 The ground truth is tool output, not manual annotation
Rahman et al. computed the per-file counts with their static linter **SLI-KUBE**: "*SLI-KUBE, which we use to quantify the frequency of identified security misconfigurations*". Only a 240-file oracle set was checked by a human.

G42 says "manually annotated" and "human-verified" in several places. **Change this everywhere**: the benchmark measures agreement with SLI-KUBE.

### 3.2 Many mapped rules do not check what their tactic's label checks
Titles below are what the tools themselves report (`results/mapping_audit.csv`).

| Tactic (label) | Rule in G42 | What the rule actually checks |
|---|---|---|
| Initial Access (insecure HTTP) | Trivy KSV021 | Runs with GID ≤ 10000 |
| Initial Access | Checkov CKV_K8S_21 | Default namespace used |
| Initial Access | Checkov CKV_K8S_49 / 155 / 116 | Wildcard RBAC / webhook ClusterRoles / API-server cert flags |
| Initial Access | Kubescape C-0143, C-0144 | API-server ciphers, controller-manager flag (never fire on manifests) |
| Persistence (docker socket) | Trivy KSV015 | **CPU requests not specified** |
| Persistence | Checkov CKV_K8S_43 | Image should use digest |
| Privilege Escalation | Trivy KSV016 | **Memory requests not specified** |
| Privilege Escalation | Trivy KSV037 | Resources in kube-system |
| Lateral Movement (host namespaces) | Trivy KSV017 | Privileged container. Meanwhile Trivy's hostPID rule (KSV010) is not mapped |
| Credential Access | Kubescape C-0036 | Validating admission controller (never fires on manifests) |

**Effect:** several headline results are artefacts of the mapping.
- "Persistence: 436 / 339 false positives" is mostly "missing CPU request" and "image has no digest".
- Initial Access TPs are coincidences. **None of the four tools has any rule for insecure HTTP**, so a TP there just means an unrelated rule fired on a file that happens to contain an `http://` URL.

### 3.3 Linters silently skip files
- **Kubescape exits with "no resources found" on 501 / 1,251 files (40%).** Most are non-Kubernetes YAML (154 files have no `kind`) or custom resources. But 46 are Deployments on old API versions, and the skipped files contain real positives: 12 of 37 secrets, 7 of 19 missing limits, 1 hostNetwork, 1 hostPID, and the only docker-socket file.
- **KubeLinter** stops at its deprecated-API check on 104 files.
- **Impact:** the paper's "dedicated linters are quieter" finding is partly "dedicated linters scanned fewer files". Report per-tool coverage.

### 3.4 The corpus is not "plain Kubernetes manifests"
- 154 files have no `kind` at all.
- Many files are Argo, Ambassador, Contour or Tekton custom resources.
- 8 files are Python templates (`{self.path.k8s}`) from the Emissary test suite. Kubescape 4.0.8 crashes with a nil-pointer panic on these.

Either filter the corpus to workload objects, or describe it accurately.

### 3.5 Labels miss real issues
At least five workload manifests set `privileged: true` but are labelled 0 for "privileged securityContext": 0076 (Deployment), 0154 (DaemonSet), 0160, 0161, 0164 (Pods). The scanners' "false positives" there are real.

This is the concrete example the paper needs for its "some FPs may be real" caveat, and it should drive the planned manual audit.

### 3.6 Description of Kubescape's default mode is wrong for 4.0.8
In 4.0.8, `kubescape scan <file>` runs the *WorkloadScan* and *AllControls* frameworks, not NSA + MITRE. That is why both Kubescape modes give the same numbers.

## 4. Corrected analysis: label-aligned mapping
Each Rahman category is paired only with rules that check the same condition (`src/mapping_aligned.py`). Comprehensive mode; cells are TP / FP / FN. Full precision, recall and Wilson 95% intervals are in `results/aligned_metrics.csv`.

| Category | Positives | Checkov | Trivy | KubeLinter | Kubescape |
|---|---:|---|---|---|---|
| Insecure HTTP | 122 | no rule | no rule | no rule | 2 / 1 / 120 (Ingress TLS only) |
| Hard-coded secret | 37 | **19 / 64 / 18** | 1 / 20 / 36 | 0 / 6 / 37 | 1 / 14 / 36 |
| Absent resource limit | 19 | 13 / 337 / 6 | 12 / 345 / 7 | 13 / 278 / 6 | 12 / 237 / 7 |
| Absent securityContext | 14 | 10 / 439 / 4 | 10 / 415 / 4 | no rule | 10 / 300 / 4 |
| hostNetwork | 5 | 4 / 0 / 1 | 4 / 0 / 1 | 2 / 0 / 3 | 2 / 0 / 3 |
| hostPID | 4 | 3 / 0 / 1 | 3 / 0 / 1 | 1 / 0 / 3 | 1 / 0 / 3 |
| Escalated privileges (child) | 3 | 3 / 433 / 0 | 3 / 415 / 0 | **3 / 5 / 0** | 3 / 303 / 0 |
| Docker socket | 1 | 1 / 0 / 0 | 1 / 0 / 0 | 0 / 0 / 1 | 0 / 0 / 1 |
| Privileged securityContext | 0 | 0 / 5 / 0 | 0 / 4 / 0 | 0 / 4 / 0 | 0 / 4 / 0 |

### What the corrected numbers say
1. **The largest category is invisible to every scanner.** Insecure HTTP covers 122 of the 1,251 manifests (about 10%), and no scanner can detect it. This is a stronger and more defensible coverage-gap finding than the old Execution argument.
2. **Host-namespace checks are exact.** Every tool has precision 1.00. Checkov and Trivy reach recall 0.80 (hostNetwork) and 0.75 (hostPID). The linters miss files they never parsed.
3. **Most "noise" is a definition mismatch, not random error.** Scanners flag an *unset* `allowPrivilegeEscalation` or a missing securityContext field, while the label counts only an explicit `true` or a fully absent block. KubeLinter follows the label's definition (5 FP vs. 303–433).
4. **Secrets: only Checkov is useful** (recall 0.51, precision 0.23). The other three find at most 1 of 37.
5. **Default vs. comprehensive mode changes almost nothing.** The only significant changes (exact McNemar test) are KubeLinter's additional checks and Trivy's secret scanner (2 extra files, p = 0.5).

## 5. What to change in the paper
1. Describe the labels as SLI-KUBE output with a 240-file manual oracle. Fix reference [7] to Rahman, Shamim, Bose, Pandita, ACM TOSEM 2023.
2. Make the label-aligned, per-category table (section 4) the main result.
3. Keep the G42 tactic mapping as a sensitivity analysis showing how much the mapping choice changes conclusions. That is a methodological contribution on its own.
4. Report per-tool file coverage (files actually parsed) next to every precision and recall.
5. Add the five mislabelled privileged manifests as evidence of label noise, then run the two-rater FP audit.
6. Say that Kubescape rules are fetched at run time and give the artifact snapshot used.
7. Fix the Table II footnote (CKV_K8S_38) and the Kubescape default-mode description.

## 6. Re-running
```bash
python3 src/build_corpus.py
MAX_WORKERS=6 tools/venv/bin/python src/run_scanners.py   # about 80 min on an M-series Mac
python3 src/evaluate.py && python3 src/evaluate_aligned.py
```
