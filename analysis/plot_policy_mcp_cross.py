"""交叉表图：WebView 应用的"明文策略 × MCP 设置"。

论文的招牌比例（"允许全部明文的应用里 69.96% 也放宽了 MCP"）在 F-Droid
语料上复现不了，因为满足分母条件的应用只有 5 个。所以这张图改画
**两个独立开关在全语料中的分布**，有趣的地方正在这里：

    禁止明文的应用，有时候仍然会放宽 MCP

也就是说两个开关是各自配置的，把一个收紧并不代表另一个也收紧了。

用法
----
  python analysis/plot_policy_mcp_cross.py
"""

from __future__ import annotations

import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402


def main() -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, ".."))
    per_app = os.path.join(root, "results", "per_app.jsonl")
    summary = os.path.join(root, "results", "summary_paper.json")
    figdir = os.path.join(root, "results", "figures")
    os.makedirs(figdir, exist_ok=True)

    recs = [json.loads(line) for line in open(per_app, encoding="utf-8") if line.strip()]
    state = {r["apk"]: r["state"] for r in json.load(open(summary, encoding="utf-8"))["per_app_policy"]}

    rows = []
    for r in recs:
        if not r.get("ok") or not r.get("has_webview"):
            continue
        mcp = set(r.get("mcp") or [])
        if "A" in mcp:
            mcp_label = "ALWAYS_ALLOW (A)"
        elif "C" in mcp and "A" not in mcp:
            mcp_label = "COMPATIBILITY (C)"
        elif "N" in mcp:
            mcp_label = "NEVER_ALLOW (N)"
        else:
            mcp_label = "未调用"
        rows.append({
            "apk": r["apk"],
            "policy": state.get(r["apk"], "unknown"),
            "mcp": mcp_label,
            "relaxed": bool(mcp & {"A", "C"}),
        })

    policies = ["all_allowed", "all_blocked", "unknown"]
    policy_labels = ["允许全部明文", "禁止全部明文", "无法判定"]
    mcp_order = ["未调用", "NEVER_ALLOW (N)", "COMPATIBILITY (C)", "ALWAYS_ALLOW (A)"]

    grid = np.zeros((len(mcp_order), len(policies)), dtype=int)
    for row in rows:
        if row["policy"] not in policies:
            continue
        i = mcp_order.index(row["mcp"])
        j = policies.index(row["policy"])
        grid[i, j] += 1

    plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False

    fig, ax = plt.subplots(figsize=(7.6, 4.4))
    im = ax.imshow(grid, cmap="YlOrRd", aspect="auto")
    ax.set_xticks(range(len(policies)))
    ax.set_xticklabels(policy_labels)
    ax.set_yticks(range(len(mcp_order)))
    ax.set_yticklabels(mcp_order)
    ax.set_xlabel("明文流量策略（manifest / NSC 判定）")
    ax.set_ylabel("setMixedContentMode 设置")

    for i in range(len(mcp_order)):
        for j in range(len(policies)):
            v = grid[i, j]
            ax.text(j, i, str(v), ha="center", va="center",
                    color="white" if v > grid.max() * 0.6 else "black",
                    fontsize=13, fontweight="bold")

    ax.set_title(f"明文策略 × MCP 设置（WebView 应用 N={int(grid.sum())}）", fontsize=13)
    fig.colorbar(im, ax=ax, label="应用数")
    plt.tight_layout()
    out = os.path.join(figdir, "fig_policy_mcp_cross.png")
    plt.savefig(out, dpi=170)
    plt.close()

    relaxed = [r for r in rows if r["relaxed"]]
    relaxed_blocked = [r for r in relaxed if r["policy"] == "all_blocked"]
    print(f"[+] WebView apps: {len(rows)}")
    print(f"[+] relaxed MCP (A or C): {len(relaxed)}")
    print(f"[+] ... of which BLOCK cleartext: {len(relaxed_blocked)}")
    for r in relaxed_blocked:
        print(f"      {r['apk']}  {r['mcp']}")
    print("->", out)


if __name__ == "__main__":
    main()
