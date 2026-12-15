"""顶层加载路径矩阵（论文 §3 表 1）。

范围
----
论文表 1 把 6 条加载路径和 3 种 MCP 模式交叉。本脚本对每条路径都跑
三种模式，所以输出是完整的 6 × 3 矩阵，而不是单模式的抽样。

    加载路径：https_url, http_url, noscheme, file_url, data_https_base,
              data_other_base
    MCP 模式：A（ALWAYS_ALLOW）、N（NEVER_ALLOW）、C（COMPATIBILITY_MODE）

判定依据
--------
以服务器命中日志为准——它记录了实际走的是什么协议。探针 App 自己的
logcat 只用来区分"渲染了但没发请求"和"什么都没发生"，不用它来判定协议。

探针默认使用 `clean` 变体：只设 MCP 模式，其余 WebSetting 保持平台默认。
这样排除了 universal file access 这个此前污染混合内容观测的混淆变量。

用法
----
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
    """执行一条 adb 命令，返回 stdout。

    ANDROID_HOME 未设置时直接报错退出（不硬编码机器路径）。
    """
    sdk = os.environ.get("ANDROID_HOME")
    if not sdk:
        raise SystemExit("ANDROID_HOME is not set; point it at your Android SDK")
    exe = os.path.join(sdk, "platform-tools", "adb.exe")
    out = subprocess.run([exe] + args, capture_output=True, text=True,
                         encoding="utf-8", errors="replace", timeout=timeout)
    return out.stdout


def reset() -> None:
    """清空测试台的命中日志，让下一个用例从零开始记录。"""
    try:
        requests.get(CONTROL + "/reset", timeout=5)
    except Exception:
        pass


def hits() -> list[dict]:
    """从测试台取回当前所有命中记录（每个请求一行，含实际协议）。"""
    try:
        return requests.get(CONTROL + "/log.json", timeout=5).json()
    except Exception:
        return []


def launch_case(ctx: str, mode: str, cid: str, variant: str) -> None:
    """启动一个用例：按加载路径拼好 intent 参数，用 am start 拉起探针应用。

    6 条加载路径对应 6 种 intent 组合：
      https_url / http_url / noscheme → load=url，给顶层 url
      file_url                        → load=url，给本地文件
      data_https_base / data_other_base → load=base，给 base + 子资源 url
    """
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
    """从服务器命中日志判定这一格的结果。

    返回 (顶层协议, 子资源结果, 明细)：
      top  —— 顶层页面实际走的是 http / https / none
      sub  —— 子资源结果，三种可能：
          plaintext      HTTP 子资源请求到达了服务器（走了明文）
          https          走加密
          not-requested  页面加载成功，但子资源请求从未到达服务器
          no-subresource 这个上下文本身不带子资源（file_url）
    判定只看服务器日志里的 scheme，不看应用自己的 logcat。
    """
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
    """主流程：3 种 MCP 模式 × 6 条加载路径 = 18 格，逐格跑完后写 CSV。

    每格都先 reset 命中日志，再 force-stop、am start 拉起探针，
    等 --wait 秒后读服务器日志做判定。
    """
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
