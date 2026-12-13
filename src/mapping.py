"""Tactic mappings used by the benchmark.

RULES is Table II of the G42 paper as actually run (one documented difference below). GROUND_TRUTH is the Rahman et al. label columns per
tactic; it was reverse-engineered so that positive counts equal the paper's Table III
(IA 122, Persistence 1, PE 17, LM 5, CA 37, Impact 19 on the 1,251-manifest corpus).
"""
import re

TACTICS = ["Initial Access", "Persistence", "Privilege Escalation", "Lateral Movement", "Credential Access", "Impact"]
TOOLS = ["checkov", "trivy", "kubelinter", "kubescape"]
MODES = ["default", "comprehensive"]

GROUND_TRUTH = {
    "Initial Access": ["INSECURE_HTTP"],
    "Persistence": ["DOCKERSOCK_PATH"],
    "Privilege Escalation": ["NO_SECU_CONTEXT", "ALLOW_PRIVI", "SEC_CONT_OVER_PRIVIL", "CAP_SYS_ADMIN", "CAP_SYS_MODULE"],
    "Lateral Movement": ["TRUE_HOST_NET", "TRUE_HOST_PID", "TRUE_HOST_IPC"],
    "Credential Access": ["WITHIN_MANIFEST_SECRET"],
    "Impact": ["NO_RESO"],
}

RULES = {
    "trivy": {
        "Initial Access": ["KSV021", "KSV049", "KSV041"],
        "Persistence": ["KSV015", "KSV043"],
        "Privilege Escalation": ["KSV001", "KSV016", "KSV020", "KSV037"],
        "Lateral Movement": ["KSV008", "KSV009", "KSV017"],
        "Credential Access": ["KSV036", "KSV038", "SECRET"],
        "Impact": ["KSV011", "KSV018"],
    },
    "checkov": {
        "Initial Access": ["CKV_K8S_21", "CKV_K8S_49", "CKV_K8S_116", "CKV_K8S_155"],
        "Persistence": ["CKV_K8S_39", "CKV_K8S_43"],
        "Privilege Escalation": ["CKV_K8S_16", "CKV_K8S_20", "CKV_K8S_23", "CKV_K8S_28", "CKV_K8S_37",
                                 "CKV_K8S_38", "CKV_K8S_40"],
        "Lateral Movement": ["CKV_K8S_17", "CKV_K8S_18", "CKV_K8S_19"],
        # Table II lists only CKV_K8S_35 and CKV_SECRET_6, and its footnote says CKV_K8S_38 is PE-only.
        # The paper's Table III numbers (24 TP / 497 FP) are reproduced only with CKV_K8S_38 here too,
        # so the original run mapped it to both tactics.
        "Credential Access": ["CKV_K8S_35", "CKV_SECRET_6", "CKV_K8S_38"],
        "Impact": ["CKV_K8S_10", "CKV_K8S_11", "CKV_K8S_12", "CKV_K8S_13"],
    },
    "kubescape": {
        "Initial Access": ["C-0074", "C-0015", "C-0143", "C-0144"],
        "Persistence": ["C-0048", "C-0046"],
        "Privilege Escalation": ["C-0057", "C-0016", "C-0034"],
        "Lateral Movement": ["C-0041", "C-0038", "C-0044"],
        "Credential Access": ["C-0012", "C-0036"],
        "Impact": ["C-0268", "C-0269", "C-0270", "C-0271"],
    },
    "kubelinter": {
        "Initial Access": ["cluster-admin-role-binding", "default-service-account"],
        "Persistence": ["sensitive-host-mounts"],
        "Privilege Escalation": ["privilege-escalation-container", "privileged-container", "run-as-non-root",
                                 "privileged-ports", "non-isolated-pod"],
        "Lateral Movement": ["host-ipc", "host-network", "host-pid"],
        "Credential Access": ["env-var-secret", "access-to-secrets"],
        "Impact": ["unset-cpu-requirements", "unset-memory-requirements"],
    },
}

_KSV = re.compile(r"KSV-?0*(\d+)", re.IGNORECASE)


def normalize_id(tool, rule_id):
    """Map a raw rule ID to the form used in RULES.

    Trivy changed its IDs from KSV021 to AVD-KSV-0021 and then KSV-0021; all reduce to KSV-21.
    """
    rule_id = rule_id.strip()
    if tool == "trivy":
        m = _KSV.search(rule_id)
        return f"KSV-{int(m[1])}" if m else rule_id.upper()
    if tool == "kubelinter":
        return rule_id.lower()
    return rule_id.upper()


NORMALIZED_RULES = {tool: {t: {normalize_id(tool, r) for r in rules} for t, rules in per.items()}
                    for tool, per in RULES.items()}


def tactic_hits(tool, fired_ids):
    """fired_ids: iterable of raw rule IDs -> {tactic: 0/1}."""
    ids = {normalize_id(tool, r) for r in fired_ids}
    return {t: int(bool(ids & NORMALIZED_RULES[tool][t])) for t in TACTICS}


def ground_truth(row):
    """row: corpus.csv record -> {tactic: 0/1}, binarised (count > 0)."""
    return {t: int(any(int(row[c]) > 0 for c in cols)) for t, cols in GROUND_TRUTH.items()}
