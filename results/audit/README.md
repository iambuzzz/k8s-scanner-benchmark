# Manual audit of false positives: instructions for raters

> **What was actually done (13 Dec 2026).** An AI assistant rated all 95 items (`audit_ai_rater.csv`)
> using the rules below. No human rated them. `src/audit_summary.py` cross-checks the AI ratings with a
> deterministic YAML rule on the 74 items a rule can decide (`audit_rule_check.csv`,
> `audit_rule_agreement.txt`: 98.6% agreement, κ 0.96). The sheets below (`audit_rater_A/B.csv`,
> `audit_human_check.csv`) are kept for an optional human check and are unrated.

The dataset says each of these 95 alerts is a **false positive**: the tool raised it, but the dataset
label for that category is 0. The labels come from another tool (SLI-KUBE), so some of them may be
wrong. Your job is to say whether the scanner was actually right.

## Who does what
- **Rater A** fills in `audit_rater_A.csv`, **Rater B** fills in `audit_rater_B.csv`.
- Work **alone**. Do not discuss items or look at the other sheet until both sheets are finished.
  Cohen's kappa is only meaningful if the ratings are independent.
- Budget: about 2 to 3 minutes per item, so 3 to 5 hours in total. Splitting it over two sittings is fine.

## For each row
1. Open the manifest: `local_file` (inside `k8s-benchmark/`) or `github_url`.
2. Read `category` and `rules_that_fired`, then find the lines the rule is about.
3. Put one word in `rating`:

| rating | when |
|---|---|
| `real` | The file really has this problem, as the category describes it (the label is wrong). |
| `false` | The file does not have this problem; the scanner is wrong or too strict for this category. |
| `unsure` | You cannot decide from the file alone (e.g. Helm values decide it, or the text is ambiguous). |

4. In `notes`, write one short reason, e.g. `no resources block in container "web"`,
   `privileged: true on line 23`, `base64 string is a CA cert, not a secret`, `limits set via Helm values`.

## Rules for each category
- **Absent resource limit:** `real` if any container has no `resources.limits` (CPU or memory).
  Missing *requests* alone is `false` for this category.
- **Absent securityContext:** `real` if a workload or container has no `securityContext` at all.
- **Escalated privileges for child processes:** `real` if `allowPrivilegeEscalation: true` is written,
  **or** the container is `privileged: true` or adds `SYS_ADMIN`. Kubernetes always allows escalation in
  those two cases. If the field is simply missing, rate it `false` and write `unset` in notes. The
  scanners treat unset as unsafe; the dataset does not.
- **Privileged securityContext:** `real` if `privileged: true`.
- **Hard-coded secret:** `real` if a password, token, private key or API key is written in the file
  (including base64 inside a `Secret`). Public certificates, placeholders like `changeme` / `<PASSWORD>`,
  and checksums are `false`.
- **hostNetwork / hostPID / hostIPC / docker socket / capability:** `real` if the setting is present
  and enabled.
- **Insecure HTTP:** `real` if the file exposes or calls plain `http://` (not https) for a service.

## After both sheets are done
```bash
python3 src/audit_kappa.py
```
This prints Cohen's kappa and writes `audit_results.csv` and `audit_disagreements.csv`. Sit together
and settle each disagreement, then write the agreed value in a new `final` column of
`audit_rater_A.csv` (only for those rows) and run the script again. **Report the kappa from the
first run, before you settle anything.**
