"""HTTPS 升级可行性探活（论文 §5 / 66.13% 那个数）。

要验证的结论
------------
论文说：观测到的 HTTP 资源里，66.13% 其实也能走 HTTPS——同一个资源在
https 上也能访问到，但 WebView 还是发了明文请求，因为 WebView
（不像 Chrome/Firefox/Brave）不会自动升级。

方法
----
1. 从静态语料里收集所有绝对的 http:// URL（loadUrl 目标 + loadDataWithBaseURL
   的 base URL，都是能从字符串常量恢复出来的）。
2. 对每个域名，探一次 https://<host>/，记录：
     - TLS 握手是否成功
     - 返回是否 2xx/3xx
3. 统计有多少个曾以明文提供内容的域名，其 HTTPS 端点也存在（即"可升级"）。

范围说明
--------
我们探的是**域名（origin）**，不是具体路径：静态语料只能恢复常量字符串，
而且拿作业名义去重复请求任意第三方路径不合适。域名级可达性是对
"这个资源本可以走 HTTPS"的诚实代理，报告里如实标注了这一点。

用法
----
  python analysis/https_probe.py
  python analysis/https_probe.py --timeout 6 --out results/https_probe.json
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import ssl
import sys
import urllib3
from urllib.parse import urlparse

import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

UA = "webview-http-repro/1.0 (course assignment; origin reachability check)"


def http_origins(per_app_path: str) -> dict[str, list[str]]:
    """从 per_app.jsonl 里提取所有 http:// 域名，返回 {域名: [引用它的APK 列表]}。"""
    out: dict[str, list[str]] = {}
    with open(per_app_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if not rec.get("ok"):
                continue
            apk = rec.get("apk", "?")
            urls = []
            for item in rec.get("loadUrl", []) or []:
                if item.get("scheme") == "http" and item.get("value"):
                    urls.append(item["value"])
            for item in rec.get("base_urls", []) or []:
                if item.get("scheme") == "http" and item.get("value"):
                    urls.append(item["value"])
            for u in urls:
                try:
                    host = urlparse(u).hostname
                except Exception:
                    continue
                if not host:
                    continue
                out.setdefault(host, [])
                if apk not in out[host]:
                    out[host].append(apk)
    return out


def probe(host: str, timeout: float) -> dict:
    """探一个域名的 https://<host>/ 是否可达，返回结果字典。"""
    url = f"https://{host}/"
    rec = {"host": host, "url": url, "handshake": False, "status": None,
           "upgradable": False, "error": None}
    try:
        r = requests.get(url, timeout=timeout, verify=True, allow_redirects=False,
                         headers={"User-Agent": UA})
        rec["handshake"] = True
        rec["status"] = r.status_code
        rec["upgradable"] = 200 <= r.status_code < 400
    except requests.exceptions.SSLError as exc:
        rec["error"] = "SSLError"
        rec["detail"] = str(exc)[:160]
    except requests.exceptions.ConnectionError as exc:
        rec["error"] = "ConnectionError"
        rec["detail"] = str(exc)[:160]
    except Exception as exc:  # noqa: BLE001
        rec["error"] = type(exc).__name__
        rec["detail"] = str(exc)[:160]
    return rec


def wilson(k: int, n: int, z: float = 1.96):
    """Wilson 置信区间，返回 (p, 下界, 上界)。"""
    import math
    if n == 0:
        return (0.0, 0.0, 0.0)
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (p, max(0.0, centre - half), min(1.0, centre + half))


def main() -> int:
    """主流程：收集域名 → 并发探活 → 统计可升级比例 → 输出 JSON。"""
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp",
                    default=os.path.join(root, "results", "per_app.jsonl"))
    ap.add_argument("--out",
                    default=os.path.join(root, "results", "https_probe.json"))
    ap.add_argument("--timeout", type=float, default=6.0)
    ap.add_argument("--workers", type=int, default=12)
    args = ap.parse_args()

    origins = http_origins(args.inp)
    hosts = sorted(origins)
    print(f"[*] {len(hosts)} distinct http:// origins found in the corpus", flush=True)
    for h in hosts:
        print(f"    {h}  (referenced by {len(origins[h])} app(s))", flush=True)

    results = []
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for rec in cf.as_completed([ex.submit(probe, h, args.timeout) for h in hosts]):
            r = rec.result()
            r["referenced_by"] = origins.get(r["host"], [])
            results.append(r)
            print(f"    {r['host']:<38} status={str(r['status']):<5} "
                  f"upgradable={r['upgradable']}  {r.get('error') or ''}", flush=True)

    n = len(results)
    k = sum(1 for r in results if r["upgradable"])
    p, lo, hi = wilson(k, n)
    summary = {
        "origins_total": n,
        "origins_upgradable": k,
        "upgradable_pct": round(p * 100, 2),
        "ci95": [round(lo * 100, 2), round(hi * 100, 2)],
        "paper_value_pct": 66.13,
        "method": "origin-level HTTPS reachability (GET https://<host>/)",
        "caveat": (
            "Paper measures per-URL upgrade feasibility across 25,186 dynamically "
            "analysed apps. This run measures per-origin reachability for the "
            "http:// constants recoverable from the static corpus, so the two "
            "numbers are not directly comparable; only the direction of the finding "
            "is."
        ),
        "origins": sorted(results, key=lambda r: r["host"]),
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)

    print()
    print(f"[+] upgradable origins: {k}/{n} = {summary['upgradable_pct']}% "
          f"(CI95 {summary['ci95']})  | paper: 66.13%")
    print("->", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
