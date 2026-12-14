"""Drive the WebView probe app through the 108-case behaviour matrix.

Requires: emulator running, org.repro.webviewprobe installed, test bed server
reachable from the emulator at 10.0.2.2:8080 / :8443.

  python dyn/run_matrix.py --tier core
  python dyn/run_matrix.py --tier ext --wait 6
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
import time

import requests

PKG = "org.repro.webviewprobe/.MainActivity"
MODES = ["A", "N", "C"]
PROBES = ["top", "img", "script", "css", "audio", "iframe"]

HOST = "10.0.2.2"
HTTP = f"http://{HOST}:8080"
HTTPS = f"https://{HOST}:8443"
# control plane runs on the host, not inside the emulator
CONTROL = "http://127.0.0.1:8080"

CORE_CONTEXTS = ["https_page", "http_page", "noscheme", "file_base", "opaque_data", "blank_base"]
EXT_CONTEXTS = ["base_https", "base_http", "base_null", "base_empty"]

BASES = {
    "file_base": "file:///android_asset/",
    "blank_base": "about:blank",
    "base_https": f"{HTTPS}/",
    "base_http": f"{HTTP}/",
    "base_null": "null",
    "base_empty": "",
}

# Contexts that load through loadData() instead of loadDataWithBaseURL().
# The opaque-origin case deliberately has no base URL -- that absence is what
# makes mixed content enforcement inapplicable -- so it must not be looked up
# in BASES. Previously it was, which raised KeyError on every run.
LOADDATA_CONTEXTS = {"opaque_data"}


def adb(args: list[str], timeout: int = 30) -> str:
    exe = os.path.join(os.environ["ANDROID_HOME"], "platform-tools", "adb.exe")
    out = subprocess.run([exe] + args, capture_output=True, text=True,
                         encoding="utf-8", errors="replace", timeout=timeout)
    return out.stdout


def reset_server(base: str) -> None:
    try:
        requests.get(base + "/reset", timeout=5)
    except Exception:
        pass


def server_hits(base: str) -> list[dict]:
    try:
        return requests.get(base + "/log.json", timeout=5).json()
    except Exception:
        return []


def build_cases(tier: str):
    contexts = CORE_CONTEXTS + (EXT_CONTEXTS if tier in ("ext", "all") else [])
    for mode in MODES:
        for ctx in contexts:
            for probe in PROBES:
                cid = f"{tier}-{mode}-{ctx}-{probe}"
                yield {"cid": cid, "mode": mode, "context": ctx, "probe": probe}


def launch(case: dict, wait: float) -> None:
    ctx = case["context"]
    probe = case["probe"]
    cid = case["cid"]
    kwargs = ["-e", "mode", case["mode"], "-e", "cid", cid, "-e", "probe", probe]
    adb(["shell", "am", "force-stop", "org.repro.webviewprobe"])
    time.sleep(0.5)

    if ctx in ("https_page", "http_page", "noscheme"):
        path = f"/page/{probe}/http/{cid}"
        top = {"https_page": HTTPS + path,
               "http_page": HTTP + path,
               "noscheme": f"{HOST}:8080" + path}[ctx]
        adb(["shell", "am", "start", "-W", "-n", PKG,
             "-e", "load", "url", "-e", "url", top] + kwargs)
    elif ctx in LOADDATA_CONTEXTS:
        # loadData(): no base URL at all, so the page gets an opaque origin.
        sub = f"{HTTP}/probe/{probe}/{cid}"
        adb(["shell", "am", "start", "-W", "-n", PKG,
             "-e", "load", "data", "-e", "sub", sub] + kwargs)
    else:
        base = BASES[ctx]
        sub = f"{HTTP}/probe/{probe}/{cid}"
        adb(["shell", "am", "start", "-W", "-n", PKG,
             "-e", "load", "base", "-e", "base", base,
             "-e", "sub", sub] + kwargs)
    time.sleep(wait)


def read_events(cid: str) -> list[dict]:
    raw = adb(["logcat", "-d", "-s", "WVPROBE:I"])
    events = []
    for line in raw.splitlines():
        m = re.search(r"\{.*\}$", line)
        if not m:
            continue
        try:
            obj = json.loads(m.group(0))
        except Exception:
            continue
        if obj.get("cid") == cid:
            events.append(obj)
    return events


def classify(case, hits, events) -> tuple[str, str]:
    rel = [h for h in hits if h.get("cid") == case["cid"]]
    if case["probe"] == "top":
        rel = [h for h in rel if h.get("kind") == "page"]
    else:
        rel = [h for h in rel if h.get("kind") in ("probe", "appjs")]
    schemes = {h["scheme"] for h in rel}
    if "http" in schemes:
        return "plaintext", "http request observed"
    if "https" in schemes:
        return "https", "https request observed"

    # No server hit. Distinguish "the request never happened because the content
    # is local/inline" from "the request was actively blocked".
    #
    # Reaching onPageFinished with no request is the *expected* outcome for
    # loadData(), file://, and about:blank -- those pages render entirely from
    # local content, so there is nothing to request. Previously this was
    # classified as "blocked", which inflated the blocked rate with every
    # local-context case.
    local_context = case["context"] in ("file_base", "opaque_data", "blank_base",
                                        "base_null", "base_empty")
    errs = [e for e in events if e.get("detail") == "error"]
    finished = any(e.get("ev") == "finished" for e in events)

    if errs:
        return "blocked", f"error events: {len(errs)}"
    if local_context:
        return "inline", "local content, no network resource expected"
    if finished:
        # Remote context finished without any request reaching the server.
        return "unobserved", "page finished but no request recorded"
    return "unobserved", "no server hit and no logcat event"


def main() -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--tier", default="core", choices=["core", "ext", "all"])
    ap.add_argument("--wait", type=float, default=6.0)
    ap.add_argument("--filter", default="", help="only run cases whose id contains this")
    ap.add_argument("--out", default=os.path.join(root, "results", "matrix.csv"))
    args = ap.parse_args()

    cases = list(build_cases(args.tier))
    if args.filter:
        cases = [c for c in cases if args.filter in c["cid"]]
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    fields = ["cid", "mode", "context", "probe", "outcome", "evidence", "events"]
    done = 0
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for case in cases:
            reset_server(CONTROL)
            adb(["logcat", "-c"])
            try:
                launch(case, args.wait)
                hits = server_hits(CONTROL)
                events = read_events(case["cid"])
                outcome, evidence = classify(case, hits, events)
            except Exception as exc:  # noqa: BLE001
                outcome, evidence, events = "error", f"{type(exc).__name__}: {exc}", []
            row = dict(case, outcome=outcome, evidence=evidence, events=len(events))
            w.writerow(row)
            fh.flush()
            done += 1
            print(f"[{done}/{len(cases)}] {case['cid']:<40} {outcome:<11} {evidence}")
    print("done ->", args.out)


if __name__ == "__main__":
    sys.exit(main())
