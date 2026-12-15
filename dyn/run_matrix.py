"""驱动 WebView 探针应用跑混合内容行为矩阵。

覆盖 A/N/C 三种 MCP 模式 × 10 种上下文 × 6 种探针元素。
先用 --tier core 跑 6 种核心上下文，--tier all 跑全部。

运行前提：模拟器已启动、org.repro.webviewprobe 已安装、
测试台服务器可从模拟器访问（10.0.2.2:8080 / :8443）。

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
# 控制面在宿主机上，不在模拟器里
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

# 这些上下文用 loadData() 加载（而不是 loadDataWithBaseURL）
# 不透明来源这个用例故意没有 base URL —— 正是这个“没有”
# 让混合内容限制不适用 —— 所以它不该去 BASES 里查
# 之前查了 BASES，导致每次跑都抛 KeyError。
LOADDATA_CONTEXTS = {"opaque_data"}


def adb(args: list[str], timeout: int = 30) -> str:
    """执行一条 adb 命令，返回 stdout。ANDROID_HOME 必须是已设置的。"""
    exe = os.path.join(os.environ["ANDROID_HOME"], "platform-tools", "adb.exe")
    out = subprocess.run([exe] + args, capture_output=True, text=True,
                         encoding="utf-8", errors="replace", timeout=timeout)
    return out.stdout


def reset_server(base: str) -> None:
    """清空测试台的命中日志，给下一个用例一个干净起点。"""
    try:
        requests.get(base + "/reset", timeout=5)
    except Exception:
        pass


def server_hits(base: str) -> list[dict]:
    """取回测试台的命中列表（每条含 kind / scheme / path）。"""
    try:
        return requests.get(base + "/log.json", timeout=5).json()
    except Exception:
        return []


def build_cases(tier: str):
    """按 tier 生成用例：每个 (模式 × 上下文 × 探针元素) 一个 case。

    core 6 种上下文 → 3×6×6=108 个；ext/all 10 种 → 3×10×6=180 个。
    """
    contexts = CORE_CONTEXTS + (EXT_CONTEXTS if tier in ("ext", "all") else [])
    for mode in MODES:
        for ctx in contexts:
            for probe in PROBES:
                cid = f"{tier}-{mode}-{ctx}-{probe}"
                yield {"cid": cid, "mode": mode, "context": ctx, "probe": probe}


def launch(case: dict, wait: float) -> None:
    """启动一个 case：按上下文类型拼 intent 参数，am start 拉起探针应用。

    三类上下文分别走不同分支：
      远程 url（https_page / http_page / noscheme）→ load=url
      LOADDATA_CONTEXTS（opaque_data）        → load=data（无 base URL）
      其余（file_base / base_* 等）            → load=base
    """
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
        # loadData()：完全没有 base URL，页面得到不透明来源。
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
    """从 logcat 里捞出本用例的 WVPROBE 事件（JSON 行）。"""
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
    """从服务器日志 + logcat 事件判定这一格的 outcome，返回 (outcome, 说明)。

    outcome 取五种之一：
      plaintext  —— 服务器收到 http 请求（走了明文）
      https      —— 服务器收到 https 请求
      blocked    —— 有 error 事件（请求被拦）
      inline     —— 本地上下文（file / opaque / about:blank），本就不该有网络请求
      unobserved —— 其他情况（页面加载完成但没请求等）
    """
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

    # 服务器没命中。要区分两种“没有请求”：
    # 一是内容本来就在本地所以不该有请求，二是请求被主动拦截了。
    #
    # 页面加载完成但没有请求，对 loadData / file:// / about:blank 来说是
    # 预期的正常结果 —— 这些页面完全靠本地内容渲染，
    # 本来就没有东西可请求。之前这个情况会被判成 blocked，
    # 导致拦截率被所有本地上下文的用例虚增。
    # （已修正）
    local_context = case["context"] in ("file_base", "opaque_data", "blank_base",
                                        "base_null", "base_empty")
    errs = [e for e in events if e.get("detail") == "error"]
    finished = any(e.get("ev") == "finished" for e in events)

    if errs:
        return "blocked", f"error events: {len(errs)}"
    if local_context:
        return "inline", "local content, no network resource expected"
    if finished:
        # 远程上下文加载完成，但服务器没收到任何请求。
        return "unobserved", "page finished but no request recorded"
    return "unobserved", "no server hit and no logcat event"


def main() -> None:
    """主流程：按 --tier 生成全部 case，逐格跑完并写 results/matrix.csv。"""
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
