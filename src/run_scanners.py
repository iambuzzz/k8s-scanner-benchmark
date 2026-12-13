"""Step 2: run every scanner, in both modes, on every downloaded manifest.

Raw tool output is kept under results/raw/<tool>_<mode>/<id>.json so the evaluation can be re-run
without re-scanning. Re-running this script skips files that already have output (resumable).

usage: python src/run_scanners.py [--tools trivy,checkov,...] [--modes default,comprehensive] [--limit N]
"""
import argparse
import csv
import json
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from mapping import MODES, TOOLS

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "tools" / "bin"
CHECKOV = ROOT / "tools" / "venv" / "bin" / "checkov"
RAW = ROOT / "results" / "raw"
MAX_WORKERS = int(os.environ.get("MAX_WORKERS", 6))
TIMEOUT = 300

# Flags after "# ops" only change how the tool runs (no telemetry, no update checks, in-memory
# cache so parallel runs don't lock each other); they do not change which checks run.
TRIVY_OPS = ["--quiet", "--disable-telemetry", "--skip-version-check", "--skip-check-update",
             "--cache-backend", "memory"]


def command(tool, mode, path, out):
    if tool == "trivy":
        if mode == "default":
            return [BIN / "trivy", "config", "--format", "json", *TRIVY_OPS, path], "stdout"
        return [BIN / "trivy", "fs", "--scanners", "misconfig,secret",
                "--severity", "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL", "--format", "json", *TRIVY_OPS, path], "stdout"
    if tool == "checkov":
        base = [CHECKOV, "--file", path, "--output", "json", "--quiet", "--compact"]
        if mode == "comprehensive":
            base += ["--framework", "kubernetes", "secrets"]
        return base, "stdout"
    if tool == "kubescape":
        base = [BIN / "kubescape", "scan"]
        ops = ["--logger", "error", "--keep-local"]
        if mode == "comprehensive":
            # allcontrols rules downloaded once (kubescape download artifacts) instead of on every run.
            # Default mode cannot do this: v4.0.8 runs a WorkloadScan framework not shipped as an artifact.
            base += ["framework", "allcontrols"]
            ops += ["--use-artifacts-from", str(ROOT / "tools" / "ks-artifacts")]
        return base + [path, "--format", "json", "--output", out, *ops], "file"
    if tool == "kubelinter":
        base = [BIN / "kube-linter", "lint", path, "--format", "json"]
        if mode == "comprehensive":
            base.append("--add-all-built-in")
        return base, "stdout"
    raise ValueError(tool)


def run_one(tool, mode, row):
    out = RAW / f"{tool}_{mode}" / f"{row['id']}.json"
    meta = out.with_suffix(".meta.json")
    if meta.exists():
        return "skip"
    out.parent.mkdir(parents=True, exist_ok=True)
    cmd, sink = command(tool, mode, str(ROOT / row["file"]), str(out))
    env = dict(os.environ, TRIVY_CACHE_DIR=str(ROOT / "tools" / "cache" / "trivy"))
    t0 = time.time()
    try:
        p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=TIMEOUT, env=env)
        rc, stderr = p.returncode, p.stderr[-2000:]
        if sink == "stdout":
            out.write_text(p.stdout)
    except subprocess.TimeoutExpired:
        rc, stderr = "timeout", ""
    meta.write_text(json.dumps({"tool": tool, "mode": mode, "id": row["id"], "rc": rc,
                                "seconds": round(time.time() - t0, 2), "stderr": stderr,
                                "cmd": [str(c) for c in cmd]}))
    return "done"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tools", default=",".join(TOOLS))
    ap.add_argument("--modes", default=",".join(MODES))
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    rows = [r for r in csv.DictReader(open(ROOT / "data" / "corpus.csv")) if r["status"] == "ok"]
    if args.limit:
        rows = rows[:args.limit]
    jobs = [(t, m, r) for t in args.tools.split(",") for m in args.modes.split(",") for r in rows]
    print(f"{len(jobs)} scans queued ({len(rows)} manifests)", flush=True)

    done = 0
    t0 = time.time()
    with ThreadPoolExecutor(MAX_WORKERS) as ex:
        futures = [ex.submit(run_one, *j) for j in jobs]
        for f in as_completed(futures):
            f.result()
            done += 1
            if done % 250 == 0 or done == len(jobs):
                print(f"{done}/{len(jobs)} after {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
