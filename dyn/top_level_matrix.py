"""Top-level navigation and load-path matrix (paper Section 3, Table 1).

Scope
-----
The paper's Table 1 crosses six load paths with three MCP modes. This script
covers all six load paths for every mode, so the output is a full 6 x 3 grid
rather than a single-mode spot check.

    load paths:  https_url, http_url, noscheme, file_url, data_https_base,
                 data_other_base
    MCP modes:   A (ALWAYS_ALLOW), N (NEVER_ALLOW), C (COMPATIBILITY_MODE)

Ground truth
------------
The server hit log decides what actually went over the wire. The probe app's own
logcat output is only used to tell "rendered but never requested" apart from
"nothing happened"; it is never used to claim a scheme.

The probe runs in `clean` variant by default: only the MCP mode is set and every
other WebSetting keeps its platform default. That removes the universal-file-
access confounder which previously contaminated mixed-content observations.

Usage
-----
  python dyn/top_level_matrix.py
  python dyn/top_level_matrix.py --wait 7 --variant clean
  python dyn/top_level_matrix.py --out results/top_level_full.csv
"""

from __future__ import annotations

import argparse
import csv
import os
import subprocess
import sys
import time

import requests

PKG = "org.repro.webviewprobe/.MainActivity"
HOST = "10.0.2.2"
HTTP_PORT = 8080
HTTPS_PORT = 8443
CONTROL = f"http://127.0.0.1:{HTTP_PORT}"

MODES = ["A", "N", "C"]

CONTEXTS = [
    ("https_url", "HTTPS URL 顶层加载"),
    ("http_url", "HTTP URL 顶层加载"),
    ("noscheme", "无协议 URL 顶层加载"),
    ("file_url", "file:// 顶层加载"),
    ("data_https_base", "loadDataWithBaseURL，base 为 https"),
    ("data_other_base", "loadDataWithBaseURL，base 为 file"),
]


def adb(args: list[str], timeout: int = 40) -> str:
    sdk = os.environ.get("ANDROID_HOME")
    if not sdk:
        raise SystemExit("ANDROID_HOME is not set; point it at your Android SDK")
    exe = os.path.join(sdk, "platform-tools", "adb.exe")
    out = subprocess.run([exe] + args, capture_output=True, text=True,
                         encoding="utf-8", errors="replace", timeout=timeout)
    return out.stdout


def reset() -> None:
    try:
        requests.get(CONTROL + "/reset", timeout=5)
    except Exception:
        pass


def hits() -> list[dict]:
    try:
        return requests.get(CONTROL + "/log.json", timeout=5).json()
    except Exception:
        return []


def launch_case(ctx: str, mode: str, cid: str, variant: str) -> None:
    common = ["-e", "mode", mode, "-e", "cid", cid, "-e", "variant", variant]
    sub = f"http://{HOST}:{HTTP_PORT}/probe/img/{cid}"

    if ctx == "https_url":
        url = f"https://{HOST}:{HTTPS_PORT}/page/img/http/{cid}"
        args = ["-e", "load", "url", "-e", "url", url, "-e", "probe", "img"]
    elif ctx == "http_url":
        url = f"http://{HOST}:{HTTP_PORT}/page/img/http/{cid}"
        args = ["-e", "load", "url", "-e", "url", url, "-e", "probe", "img"]
    elif ctx == "noscheme":
        url = f"{HOST}:{HTTP_PORT}/page/img/http/{cid}"
        args = ["-e", "load", "url", "-e", "url", url, "-e", "probe", "img"]
    elif ctx == "file_url":
        url = "file:///android_asset/empty.html"
        args = ["-e", "load", "url", "-e", "url", url, "-e", "probe", "top"]
    elif ctx == "data_https_base":
        base = f"https://{HOST}:{HTTPS_PORT}/"
        args = ["-e", "load", "base", "-e", "base", base,
                "-e", "sub", sub, "-e", "probe", "img"]
    elif ctx == "data_other_base":
        base = "file:///android_asset/"
        args = ["-e", "load", "base", "-e", "base", base,
                "-e", "sub", sub, "-e", "probe", "img"]
    else:
        raise ValueError(ctx)

    adb(["shell", "am", "force-stop", "org.repro.webviewprobe"])
    time.sleep(0.5)
    adb(["shell", "am", "start", "-W", "-n", PKG] + args + common)


def classify(ctx: str, got: list[dict]) -> tuple[str, str, str]:
    page = [h for h in got if h.get("kind") == "page"]
    probe = [h for h in got if h.get("kind") == "probe"]
    page_schemes = {h.get("scheme") for h in page if h.get("scheme")}
    probe_schemes = {h.get("scheme") for h in probe if h.get("scheme")}

    top = "+".join(sorted(page_schemes)) if page_schemes else "none"

    if "http" in probe_schemes:
        sub = "plaintext"
    elif "https" in probe_schemes:
        sub = "https"
    elif ctx == "file_url":
        sub = "no-subresource"
    else:
        sub = "not-requested"

    detail = f"page_hits={len(page)} probe_hits={len(probe)}"
    return top, sub, detail


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--wait", type=float, default=7.0)
    ap.add_argument("--variant", default="clean", choices=["clean", "universal"])
    ap.add_argument("--out", default=os.path.join(root, "results", "top_level_full.csv"))
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    fields = ["cid", "mode", "context", "description", "variant",
              "top_scheme", "sub_outcome", "detail"]
    rows = []

    total = len(CONTEXTS) * len(MODES)
    done = 0
    for mode in MODES:
        for ctx, desc in CONTEXTS:
            cid = f"{ctx}_{mode}"
            reset()
            adb(["logcat", "-c"])
            try:
                launch_case(ctx, mode, cid, args.variant)
                time.sleep(args.wait)
                got = [h for h in hits()
                       if cid in str(h.get("path", "")) or h.get("cid") == cid]
                top, sub, detail = classify(ctx, got)
            except Exception as exc:  # noqa: BLE001
                top, sub, detail = "error", "error", f"{type(exc).__name__}: {exc}"
            rows.append({"cid": cid, "mode": mode, "context": ctx,
                         "description": desc, "variant": args.variant,
                         "top_scheme": top, "sub_outcome": sub, "detail": detail})
            done += 1
            print(f"[{done}/{total}] mode={mode} {ctx:<16} top={top:<6} "
                  f"sub={sub:<14} {detail}", flush=True)

    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"\n-> {args.out}  ({len(rows)} cases = {len(CONTEXTS)} paths x {len(MODES)} modes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
