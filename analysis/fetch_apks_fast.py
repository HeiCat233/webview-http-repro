"""Parallel APK fetcher for the webview-http-repro corpus (E2 stage 1.1).

Why this exists
---------------
`fetch_apks.py` downloads strictly serially with a 0.6 s inter-request sleep and
no retry.  Against the Tsinghua mirror one single 4.4 MiB APK takes ~1 s, but
sequential throughput collapses because each request re-negotiates TLS; at 100
apps the run does not finish in a usable time window.

This script keeps the same selection semantics (deterministic seed, same size
window, same `meta.csv` columns) but:
  * uses a bounded thread pool (default 8 workers),
  * retries each APK up to 3 times with backoff,
  * verifies the SHA-256 from the index before moving the file into place,
  * skips files already present with the right size,
  * is resumable (re-running only fetches what is missing).

Usage
-----
  python analysis/fetch_apks_fast.py --limit 100
  python analysis/fetch_apks_fast.py --limit 300 --workers 12
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import hashlib
import json
import os
import random
import sys
import threading
import time

import requests

MIRROR = "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo"
UA = "webview-http-repro/1.0 (course assignment; local analysis only)"

_lock = threading.Lock()


def load_index(cache: str, repo: str) -> dict:
    if os.path.exists(cache) and os.path.getsize(cache) > 1_000_000:
        print("[*] index cache:", cache, flush=True)
        with open(cache, encoding="utf-8") as fh:
            return json.load(fh)
    url = repo.rstrip("/") + "/index-v1.json"
    print("[*] downloading", url, flush=True)
    with requests.get(url, headers={"User-Agent": UA}, timeout=180, stream=True) as r:
        r.raise_for_status()
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        tmp = cache + ".part"
        with open(tmp, "wb") as fh:
            for chunk in r.iter_content(1 << 20):
                fh.write(chunk)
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


def download_one(repo: str, item: dict, outdir: str, retries: int = 3,
                 timeout: int = 120) -> bool:
    dest = os.path.join(outdir, item["apk"])
    if os.path.exists(dest) and os.path.getsize(dest) == item["size"]:
        with _lock:
            print(f"    = cached {item['apk']}", flush=True)
        return True

    url = repo.rstrip("/") + "/" + item["apk"]
    tmp = dest + ".part"
    for attempt in range(1, retries + 1):
        try:
            with requests.get(url, headers={"User-Agent": UA},
                              timeout=timeout, stream=True) as r:
                r.raise_for_status()
                h = hashlib.sha256()
                with open(tmp, "wb") as fh:
                    for chunk in r.iter_content(1 << 20):
                        fh.write(chunk)
                        h.update(chunk)
            if item["sha256"] and h.hexdigest() != item["sha256"]:
                os.remove(tmp)
                if attempt < retries:
                    time.sleep(1.5 * attempt)
                    continue
                with _lock:
                    print(f"    ! hash mismatch {item['apk']}", flush=True)
                return False
            os.replace(tmp, dest)
            with _lock:
                print(f"    + {item['apk']} ({item['size']/1048576:.1f} MiB)", flush=True)
            return True
        except Exception as exc:  # noqa: BLE001
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            if attempt < retries:
                time.sleep(1.5 * attempt)
                continue
            with _lock:
                print(f"    ! fail {item['apk']}: {type(exc).__name__}", flush=True)
            return False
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
    ap.add_argument("--grep", default="", help="keep only packages/names containing this")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    index = load_index(args.cache, args.repo)

    lo, hi = args.min_size * 1024 * 1024, args.max_size * 1024 * 1024
    pool = [c for c in candidates(index)
            if c["apk"] and lo <= c["size"] <= hi
            and (not args.grep or args.grep.lower() in (c["package"] + c["name"]).lower())]
    random.Random(args.seed).shuffle(pool)
    print(f"[*] candidates={len(pool)} target={args.limit} workers={args.workers}", flush=True)

    # Preserve corpus/meta.csv entries for APKs that are already on disk so a
    # resumed run does not lose provenance for earlier downloads.
    known = {}
    if os.path.exists(args.meta):
        with open(args.meta, encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                if row.get("apk"):
                    known[row["apk"]] = row

    on_disk = {n for n in os.listdir(args.out) if n.lower().endswith(".apk")}
    todo = [c for c in pool if c["apk"] not in on_disk][: max(0, args.limit - len(on_disk))]
    print(f"[*] on disk={len(on_disk)} to fetch={len(todo)}", flush=True)

    started = time.time()
    ok = 0
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(download_one, args.repo, it, args.out): it for it in todo}
        for fut in cf.as_completed(futs):
            if fut.result():
                ok += 1
    print(f"[*] fetched {ok}/{len(todo)} in {time.time()-started:.1f}s", flush=True)

    # Rewrite meta.csv from what is actually on disk, keeping index provenance.
    by_apk = {c["apk"]: c for c in candidates(index)}
    rows = []
    for name in sorted(os.listdir(args.out)):
        if not name.lower().endswith(".apk"):
            continue
        item = by_apk.get(name)
        if item:
            row = dict(item)
            row["source"] = "f-droid"
        elif name in known:
            row = dict(known[name])
        else:
            row = {"package": "", "name": "", "categories": "", "apk": name,
                   "size": os.path.getsize(os.path.join(args.out, name)),
                   "sha256": "", "versionCode": "", "minSdk": "", "added": "",
                   "license": "", "source": "unknown"}
        rows.append(row)

    os.makedirs(os.path.dirname(args.meta), exist_ok=True)
    fields = ["package", "name", "categories", "apk", "size", "sha256",
              "versionCode", "minSdk", "added", "license", "source"]
    with open(args.meta, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(f"[+] corpus now {len(rows)} APKs -> {args.out}", flush=True)
    print("[+] meta ->", args.meta, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
