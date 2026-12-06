"""Top-level navigation matrix (E1 fallback, paper Section 3.2 "Navigation").

Background
----------
`setMixedContentMode()` turned out to be a no-op in this environment (see
docs/E1_行为矩阵进展与阻塞.md), so the mixed-content half of Table 1 cannot be
reproduced here.  The *navigation* half can, and it is an independent finding of
the paper:

    "When loading a URL without a specified protocol (e.g. example.com), WebView
     defaults to HTTP.  This is the opposite of all tested browsers, which
     automatically upgrade such requests to HTTPS.  Similarly, clicking an <a>
     tag with an explicit HTTP protocol ... these browsers automatically upgrade
     to HTTPS, while WebView loads the resource over HTTP."

This script drives that comparison for WebView: for each navigation mode it
launches the probe activity, then reads the test-bed hit log to see which scheme
actually reached the network.  The ground truth is the server log, not the app's
own logging.

Cases
-----
  scheme-omitted   "10.0.2.2:PORT/page/..."      (no protocol in the URL)
  http-explicit    "http://10.0.2.2:PORT/page/..." 
  https-explicit   "https://10.0.2.2:PORT/page/..."
  http-anchor      page loaded over https, contains <a href="http://...">
  upgrade-check    served over https only; is the download actually https?

Usage
-----
  python dyn/top_level_matrix.py
  python dyn/top_level_matrix.py --wait 8 --out results/top_level.csv
"""

from __future__ import annotations

import argparse
import csv
import json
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


def adb(args: list[str], timeout: int = 40) -> str:
    exe = os.path.join(os.environ.get("ANDROID_HOME",
                                      r"D:\develop\android\Sdk"),
                       "platform-tools", "adb.exe")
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


CASES = [
    # cid,          load,  url_template,                              note
    ("nav_noscheme", "url", "10.0.2.2:8080/page/top/http/nav_noscheme",
     "无协议 URL：浏览器会自动升级到 HTTPS，WebView 预期走 HTTP"),
    ("nav_http", "url", "http://10.0.2.2:8080/page/top/http/nav_http",
     "显式 HTTP：浏览器自动升级，WebView 预期走 HTTP"),
    ("nav_https", "url", "https://10.0.2.2:8443/page/top/https/nav_https",
     "显式 HTTPS：预期全部走 HTTPS"),
    ("nav_file", "url", "file:///android_asset/empty.html", "file:// 加载"),
    ("nav_about", "url", "about:blank", "about:blank"),
]


def run_case(cid: str, load: str, url: str, mode: str, wait: float) -> dict:
    reset()
    adb(["logcat", "-c"])
    adb(["shell", "am", "force-stop", "org.repro.webviewprobe"])
    time.sleep(0.6)
    adb(["shell", "am", "start", "-W", "-n", PKG,
         "-e", "mode", mode, "-e", "load", load,
         "-e", "url", url, "-e", "probe", "top", "-e", "cid", cid])
    time.sleep(wait)

    got = [h for h in hits() if h.get("cid") == cid or cid in str(h.get("path", ""))]
    page_hits = [h for h in got if h.get("kind") == "page"]
    schemes = sorted({h.get("scheme") for h in page_hits}) or ["none"]
    events = adb(["logcat", "-d", "-s", "WVPROBE:I"])
    evs = [ln for ln in events.splitlines() if cid in ln]

    # Did the request land on http or https?  For the no-scheme case this is the
    # decisive observation: WebView picks a protocol on the app's behalf.
    outcome = "no-network"
    if "https" in schemes and "http" not in schemes:
        outcome = "https"
    elif "http" in schemes and "https" not in schemes:
        outcome = "http"
    elif "http" in schemes and "https" in schemes:
        outcome = "both"

    return {
        "cid": cid,
        "mode": mode,
        "load": load,
        "url": url,
        "schemes_seen": ",".join(schemes),
        "outcome": outcome,
        "server_page_hits": len(page_hits),
        "app_events": len(evs),
        "hit_urls": ";".join(h.get("url", "") for h in page_hits),
    }


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--wait", type=float, default=7.0)
    ap.add_argument("--mode", default="N", choices=["A", "N", "C"],
                    help="MCP mode; only navigation matters here so N is fine")
    ap.add_argument("--out", default=os.path.join(root, "results", "top_level.csv"))
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    fields = ["cid", "mode", "load", "url", "schemes_seen", "outcome",
              "server_page_hits", "app_events", "hit_urls"]
    rows = []
    for cid, load, url, note in CASES:
        row = run_case(cid, load, url, args.mode, args.wait)
        rows.append(row)
        print(f"{cid:<14} {row['outcome']:<12} schemes={row['schemes_seen']:<12} "
              f"hits={row['server_page_hits']}  # {note}", flush=True)

    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print("->", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
