"""Step 1: rebuild the benchmark corpus from the Rahman et al. (TOSEM 2023) replication package.

Joins GITHUB-FINAL-COUNT.csv (labels) with GITHUB-URLS.csv (pinned commit URLs), downloads every
manifest at that commit, and writes data/corpus.csv. Files that can no longer be fetched are kept
in the CSV with status != "ok" and excluded from evaluation.

usage: python src/build_corpus.py
"""
import csv
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
MANIFESTS = DATA / "manifests"
LABELS = DATA / "rahman2023" / "GITHUB-FINAL-COUNT.csv"
URLS = DATA / "rahman2023" / "GITHUB-URLS.csv"
OUT = DATA / "corpus.csv"
MAX_WORKERS = 8

PREFIX = re.compile(r"^/Users/[^/]+/(K8S_REPOS/GITHUB_REPOS|GITHUB_K8S_REPOS_RAW_UNFILTERED)/")
BLOB = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/blob/([0-9a-f]{40})/(.+)$")


def rel_path(p):
    return PREFIX.sub("", p)


def raw_url(blob_url):
    m = BLOB.match(blob_url)
    if m is None:
        return None
    owner, repo, commit, path = m.groups()
    return f"https://raw.githubusercontent.com/{owner}/{repo}/{commit}/{path}"


def fetch(job):
    idx, url, dest = job
    if dest.exists() and dest.stat().st_size > 0:
        return idx, "ok"
    if url is None:
        return idx, "bad-url"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                dest.write_bytes(r.read())
            return idx, "ok"
        except urllib.error.HTTPError as e:
            if e.code in (404, 410, 451):
                return idx, f"http-{e.code}"
            time.sleep(2 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError):
            time.sleep(2 * (attempt + 1))
    return idx, "network-error"


def main():
    labels = {rel_path(r["YAML_FULL_PATH"]): r for r in csv.DictReader(open(LABELS))}
    urls = {}
    for r in csv.DictReader(open(URLS)):
        urls.setdefault(rel_path(r["YAML_PATH"]), r)  # URL file repeats some paths
    label_cols = [c for c in next(iter(labels.values())) if c != "YAML_FULL_PATH"]

    MANIFESTS.mkdir(parents=True, exist_ok=True)
    rows, jobs = [], []
    for i, rel in enumerate(sorted(urls), start=1):
        u = urls[rel]
        ext = Path(rel).suffix.lower() or ".yaml"
        dest = MANIFESTS / f"{i:04d}{ext}"
        rows.append({"id": f"{i:04d}", "rel_path": rel, "blob_url": u["YAML_URL"], "commit": u["COMMIT"],
                     "file": str(dest.relative_to(ROOT)), **{c: labels[rel][c] for c in label_cols}})
        jobs.append((i - 1, raw_url(u["YAML_URL"]), dest))

    with ThreadPoolExecutor(MAX_WORKERS) as ex:
        for idx, status in ex.map(fetch, jobs):
            rows[idx]["status"] = status

    fields = ["id", "status", "rel_path", "blob_url", "commit", "file"] + label_cols
    with open(OUT, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    ok = sum(r["status"] == "ok" for r in rows)
    print(f"{len(rows)} manifests listed, {ok} downloaded, {len(rows) - ok} unavailable -> {OUT}")


if __name__ == "__main__":
    main()
