"""Download a reproducible APK sample from a public F-Droid mirror.

Google Play / APKPure / APKMirror are unreachable from this host, so the
corpus layer uses the Tsinghua F-Droid mirror.  Replace --repo to point at any
other F-Droid compatible repository (index-v1.json + apk files).

Examples:
  python analysis/fetch_apks.py --limit 40
  python analysis/fetch_apks.py --limit 200 --min-size 1 --max-size 30
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import sys
import time

import requests

MIRROR = "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo/"
UA = "webview-http-repro/1.0 (course assignment; local analysis only)"


def load_index(cache: str, repo: str) -> dict:
    if os.path.exists(cache) and os.path.getsize(cache) > 1_000_000:
        print("[*] index cache:", cache)
        with open(cache, encoding="utf-8") as fh:
            return json.load(fh)
    url = repo.rstrip("/") + "/index-v1.json"
    print("[*] downloading", url)
    with requests.get(url, headers={"User-Agent": UA}, timeout=120, stream=True) as r:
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
        latest = max(versions, key=lambda v: v.get("versionCode", 0))
        meta = apps.get(pkg, {})
        yield {
            "package": pkg,
            "name": meta.get("name", ""),
            "categories": ",".join(meta.get("categories", [])),
            "apk": latest.get("apkName", ""),
            "size": latest.get("size", 0),
            "sha256": latest.get("hash", ""),
            "versionCode": latest.get("versionCode", 0),
            "minSdk": latest.get("minSdkVersion", 0),
            "added": latest.get("added", 0),
            "license": meta.get("license", ""),
        }


def download(repo: str, item: dict, outdir: str, timeout: int = 90) -> bool:
    dest = os.path.join(outdir, item["apk"])
    if os.path.exists(dest) and os.path.getsize(dest) == item["size"]:
        return True
    url = repo.rstrip("/") + "/" + item["apk"]
    try:
        with requests.get(url, headers={"User-Agent": UA}, timeout=timeout, stream=True) as r:
            r.raise_for_status()
            tmp = dest + ".part"
            h = hashlib.sha256()
            with open(tmp, "wb") as fh:
                for chunk in r.iter_content(1 << 20):
                    fh.write(chunk)
                    h.update(chunk)
            if item["sha256"] and h.hexdigest() != item["sha256"]:
                os.remove(tmp)
                print("    hash mismatch:", item["apk"])
                return False
            os.replace(tmp, dest)
        return True
    except Exception as exc:  # noqa: BLE001
        print("    fail:", item["apk"], exc)
        return False


def main() -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=MIRROR)
    ap.add_argument("--out", default=os.path.join(root, "corpus", "apks"))
    ap.add_argument("--cache", default=os.path.join(root, "corpus", "index-v1.json"))
    ap.add_argument("--meta", default=os.path.join(root, "corpus", "meta.csv"))
    ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("--min-size", type=float, default=0.5, help="MiB")
    ap.add_argument("--max-size", type=float, default=40.0, help="MiB")
    ap.add_argument("--seed", type=int, default=20261124)
    ap.add_argument("--sleep", type=float, default=0.6)
    ap.add_argument("--grep", default="", help="keep only packages/names containing this")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    index = load_index(args.cache, args.repo)

    lo, hi = args.min_size * 1024 * 1024, args.max_size * 1024 * 1024
    pool = [c for c in candidates(index)
            if c["apk"] and lo <= c["size"] <= hi
            and (not args.grep or args.grep.lower() in (c["package"] + c["name"]).lower())]
    random.Random(args.seed).shuffle(pool)
    print(f"[*] candidates: {len(pool)}, target: {args.limit}")

    rows, ok = [], 0
    for item in pool:
        if ok >= args.limit:
            break
        src = "f-droid"
        print(f"[{ok+1}/{args.limit}] {item['package']} {item['size']/1048576:.1f} MiB")
        if download(args.repo, item, args.out, timeout=120):
            ok += 1
            item["source"] = src
            rows.append(item)
        time.sleep(args.sleep)

    os.makedirs(os.path.dirname(args.meta), exist_ok=True)
    with open(args.meta, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else ["package"])
        w.writeheader()
        w.writerows(rows)
    print(f"done: {ok} apks -> {args.out}")
    print("meta ->", args.meta)


if __name__ == "__main__":
    sys.exit(main())
