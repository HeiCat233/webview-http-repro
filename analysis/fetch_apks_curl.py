"""Corpus fetcher built on the `curl` binary instead of `requests`.

Why this exists
---------------
On this host the mirror (mirrors.tuna.tsinghua.edu.cn) completes a plain
`curl` request but the Python `requests`/`urllib3` TLS handshake is aborted with
`SSL: UNEXPECTED_EOF_WHILE_READING`.  Python's bundled OpenSSL handshake gets
dropped by the mirror's edge, while curl.exe succeeds.  Rather than fight the
TLS stack, this fetcher shells out to curl with bounded parallelism, resume,
retries and SHA-256 verification.

Same selection semantics as `fetch_apks.py` (seed, size window, meta.csv
columns) so results stay comparable to the earlier 5-APK baseline.

Usage
-----
  python analysis/fetch_apks_curl.py --limit 100
  python analysis/fetch_apks_curl.py --limit 300 --workers 12
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import hashlib
import json
import os
import random
import subprocess
import sys
import time

MIRROR = "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo"
UA = "webview-http-repro/1.0 (course assignment; local analysis only)"
CURL = "curl.exe"


def load_index(cache: str, repo: str) -> dict:
    if os.path.exists(cache) and os.path.getsize(cache) > 1_000_000:
        print("[*] index cache:", cache, flush=True)
        with open(cache, encoding="utf-8") as fh:
            return json.load(fh)
    url = repo.rstrip("/") + "/index-v1.json"
    print("[*] downloading", url, flush=True)
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    tmp = cache + ".part"
    subprocess.run([CURL, "-sS", "-L", "-m", "300", "-A", UA, "-o", tmp, url],
                   check=True)
    os.replace(tmp, cache)
    with open(cache, encoding="utf-8") as fh:
        return json.load(fh)


def candidates(index: dict):
    apps = {a["packageName"]: a for a in index.get("apps", [])}
    for pkg, versions in index.get("packages", {}).items():
        if not versions:
            continue
        try:
            latest = max(versions, key=lambda v: v.get("versionCode", 0))
        except Exception:
            continue
        meta = apps.get(pkg, {})
        yield {
            "package": pkg,
            "name": meta.get("name", ""),
            "categories": ",".join(meta.get("categories", []) or []),
            "apk": latest.get("apkName", ""),
            "size": latest.get("size", 0),
            "sha256": latest.get("hash", ""),
            "versionCode": latest.get("versionCode", 0),
            "minSdk": latest.get("minSdkVersion", 0),
            "added": latest.get("added", 0),
            "license": meta.get("license", ""),
        }


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_one(repo: str, item: dict, outdir: str, retries: int = 3) -> bool:
    dest = os.path.join(outdir, item["apk"])
    if os.path.exists(dest) and os.path.getsize(dest) == item["size"]:
        print(f"    = {item['apk']}", flush=True)
        return True

    url = repo.rstrip("/") + "/" + item["apk"]
    tmp = dest + ".part"
    for attempt in range(1, retries + 1):
        cmd = [CURL, "-sS", "-L", "--fail", "-A", UA, "-m", "180",
               "--retry", "2", "--retry-delay", "2",
               "-o", tmp, url]
        res = subprocess.run(cmd, capture_output=True)
        if res.returncode == 0 and os.path.exists(tmp):
            if item["sha256"] and _sha256(tmp) != item["sha256"]:
                os.remove(tmp)
                if attempt < retries:
                    time.sleep(1.5 * attempt)
                    continue
                print(f"    ! hash {item['apk']}", flush=True)
                return False
            os.replace(tmp, dest)
            print(f"    + {item['apk']} ({item['size']/1048576:.1f} MiB)", flush=True)
            return True
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        if attempt < retries:
            time.sleep(1.5 * attempt)
    print(f"    ! fail {item['apk']}", flush=True)
    return False


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=MIRROR)
    ap.add_argument("--out", default=os.path.join(root, "corpus", "apks"))
    ap.add_argument("--cache", default=os.path.join(root, "corpus", "index-v1.json"))
    ap.add_argument("--meta", default=os.path.join(root, "corpus", "meta.csv"))
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--min-size", type=float, default=0.5, help="MiB")
    ap.add_argument("--max-size", type=float, default=40.0, help="MiB")
    ap.add_argument("--seed", type=int, default=20261124)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--grep", default="")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    index = load_index(args.cache, args.repo)

    lo, hi = args.min_size * 1024 * 1024, args.max_size * 1024 * 1024
    pool = [c for c in candidates(index)
            if c["apk"] and lo <= c["size"] <= hi
            and (not args.grep or args.grep.lower() in (c["package"] + c["name"]).lower())]
    random.Random(args.seed).shuffle(pool)
    print(f"[*] candidates={len(pool)} target={args.limit} workers={args.workers}", flush=True)

    on_disk = {n for n in os.listdir(args.out) if n.lower().endswith(".apk")}
    # Keep whatever is already there, then top up to --limit from the pool.
    have = [c for c in pool if c["apk"] in on_disk]
    todo = [c for c in pool if c["apk"] not in on_disk]
    todo = todo[: max(0, args.limit - len(have))]
    print(f"[*] on disk={len(have)} to fetch={len(todo)}", flush=True)

    started = time.time()
    ok = 0
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for fut in cf.as_completed([ex.submit(fetch_one, args.repo, it, args.out)
                                    for it in todo]):
            if fut.result():
                ok += 1
    print(f"[*] fetched {ok}/{len(todo)} in {time.time()-started:.1f}s", flush=True)

    by_apk = {c["apk"]: c for c in pool}
    rows = []
    for name in sorted(os.listdir(args.out)):
        if not name.lower().endswith(".apk"):
            continue
        item = by_apk.get(name)
        if not item:
            continue
        row = dict(item)
        row["source"] = "f-droid"
        rows.append(row)

    os.makedirs(os.path.dirname(args.meta), exist_ok=True)
    fields = ["package", "name", "categories", "apk", "size", "sha256",
              "versionCode", "minSdk", "added", "license", "source"]
    with open(args.meta, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(f"[+] corpus now {len(rows)} APKs -> {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
