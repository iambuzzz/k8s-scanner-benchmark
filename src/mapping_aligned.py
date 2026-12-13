"""Label-aligned mapping: each Rahman et al. category is paired only with scanner rules that check the
same condition. Rule titles were taken from the tools' own output (results/mapping_audit.csv and the
fired-rule catalogue), not inferred from ID numbers.

A trailing "*" matches any rule ID with that prefix. An empty list means the tool has no rule for the
category, so its recall there is 0 by construction (a coverage gap, not a detection failure).
"""

CATEGORIES = {
    # category: (label column(s), {tool: [rules]}, note)
    "Absent resource limit": (["NO_RESO"], {
        "checkov": ["CKV_K8S_11", "CKV_K8S_13"],
        "trivy": ["KSV-11", "KSV-18"],
        "kubescape": ["C-0009", "C-0270", "C-0271"],
        "kubelinter": ["unset-cpu-requirements", "unset-memory-requirements"],
    }, "KubeLinter has no limits-only check; its checks also fire on missing requests"),
    "Absent securityContext": (["NO_SECU_CONTEXT"], {
        "checkov": ["CKV_K8S_29", "CKV_K8S_30"],
        "trivy": ["KSV-118"],
        "kubescape": ["C-0211"],
        "kubelinter": [],
    }, ""),
    "Activation of hostNetwork": (["TRUE_HOST_NET"], {
        "checkov": ["CKV_K8S_19"], "trivy": ["KSV-9"], "kubescape": ["C-0041"], "kubelinter": ["host-network"],
    }, ""),
    "Activation of hostPID": (["TRUE_HOST_PID"], {
        "checkov": ["CKV_K8S_17"], "trivy": ["KSV-10"], "kubescape": ["C-0038"], "kubelinter": ["host-pid"],
    }, "Kubescape C-0038 covers hostPID and hostIPC together"),
    "Activation of hostIPC": (["TRUE_HOST_IPC"], {
        "checkov": ["CKV_K8S_18"], "trivy": ["KSV-8"], "kubescape": ["C-0038"], "kubelinter": ["host-ipc"],
    }, ""),
    "Escalated privileges for child processes": (["ALLOW_PRIVI"], {
        "checkov": ["CKV_K8S_20"], "trivy": ["KSV-1"], "kubescape": ["C-0016"],
        "kubelinter": ["privilege-escalation-container"],
    }, "Scanners also flag an *unset* allowPrivilegeEscalation; the label only counts an explicit true"),
    "Privileged securityContext": (["SEC_CONT_OVER_PRIVIL"], {
        "checkov": ["CKV_K8S_16"], "trivy": ["KSV-17"], "kubescape": ["C-0057"],
        "kubelinter": ["privileged-container"],
    }, ""),
    "Capability misuse": (["CAP_SYS_ADMIN", "CAP_SYS_MODULE"], {
        "checkov": ["CKV_K8S_39"], "trivy": ["KSV-5"], "kubescape": ["C-0046"], "kubelinter": [],
    }, ""),
    "Docker socket mounting": (["DOCKERSOCK_PATH"], {
        "checkov": ["CKV_K8S_27"], "trivy": ["KSV-6"], "kubescape": ["C-0074"], "kubelinter": ["docker-sock"],
    }, ""),
    "Hard-coded secret": (["WITHIN_MANIFEST_SECRET"], {
        "checkov": ["CKV_SECRET_*"], "trivy": ["SECRET", "KSV-109", "KSV-1010"], "kubescape": ["C-0012"],
        "kubelinter": ["env-var-secret"],
    }, ""),
    "Insecure HTTP": (["INSECURE_HTTP"], {
        "checkov": [], "trivy": [], "kubescape": ["C-0263"], "kubelinter": [],
    }, "Only Kubescape has a related rule (Ingress uses TLS), and it covers Ingress objects only"),
}


def matches(rule_spec, fired):
    hit = set()
    for spec in rule_spec:
        if spec.endswith("*"):
            hit |= {f for f in fired if f.startswith(spec[:-1])}
        elif spec in fired:
            hit.add(spec)
    return bool(hit)
