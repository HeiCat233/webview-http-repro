"""Turn per_app.jsonl into the five headline ratios + figures."""

from __future__ import annotations

import argparse
import json
import math
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (0.0, 0.0, 0.0)
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (p, max(0.0, centre - half), min(1.0, centre + half))


def pct(k, n):
    p, lo, hi = wilson(k, n)
    return {"n": k, "of": n, "pct": round(p * 100, 2),
            "ci95": [round(lo * 100, 2), round(hi * 100, 2)]}


def main() -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", default=os.path.join(root, "results", "per_app.jsonl"))
    ap.add_argument("--out", default=os.path.join(root, "results", "summary.json"))
    args = ap.parse_args()

    recs = []
    with open(args.inp, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                recs.append(json.loads(line))
    good = [r for r in recs if r.get("ok")]
    total = len(recs)
    n = len(good)
    webview = [r for r in good if r.get("has_webview")]

    def mcp(mode):
        return [r for r in webview if mode in r.get("mcp", [])]

    def base_non_https():
        hit = []
        for r in webview:
            for b in r.get("base_urls", []):
                if b.get("scheme") not in ("https",):
                    hit.append(r)
                    break
        return hit

    summary = {
        "corpus": {
            "apks": total,
            "parsed": n,
            "success_rate_pct": round(n / total * 100, 2) if total else 0.0,
            "with_webview": len(webview),
            "with_webview_pct": round(len(webview) / n * 100, 2) if n else 0.0,
        },
        "policy": {
            "all_allowed": pct(sum(1 for r in good if r.get("all_allowed")), n),
            "any_allowed": pct(sum(1 for r in good if r.get("any_allowed")), n),
            "malformed_cleartext": sum(1 for r in good if r.get("malformed_cleartext")),
            "explicit_nsc": sum(1 for r in good if r.get("nsc_file")),
        },
        "mcp": {
            "calls_any": pct(len([r for r in webview if r.get("mcp")]), len(webview)),
            "A": pct(len(mcp("A")), len(webview)),
            "N": pct(len(mcp("N")), len(webview)),
            "C": pct(len(mcp("C")), len(webview)),
            "A_or_C": pct(len([r for r in webview if set(r.get("mcp", [])) & {"A", "C"}]), len(webview)),
            "unknown_only": pct(len([r for r in webview if r.get("mcp") and set(r["mcp"]) == {"unknown"}]), len(webview)),
        },
        "data_loading": {
            "load_data": pct(sum(1 for r in webview if r.get("load_data")), len(webview)),
            "load_data_with_base_url": pct(
                sum(1 for r in webview if r.get("base_urls")), len(webview)),
            "non_https_base": pct(len(base_non_https()), len(webview)),
        },
        "capabilities": {
            "bridge": pct(sum(1 for r in webview if r.get("bridge")), len(webview)),
            "universal_file_access": pct(
                sum(1 for r in webview if any(v is True for v in r.get("universal", []))),
                len(webview)),
            "js_enabled": pct(
                sum(1 for r in webview if any(v is True for v in r.get("js", []))),
                len(webview)),
        },
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)

    _figures(root, summary, good, webview)

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("->", args.out)


def _figures(root: str, summary: dict, good: list, webview: list) -> None:
    figdir = os.path.join(root, "results", "figures")
    os.makedirs(figdir, exist_ok=True)
    plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False

    # fig1: policy distribution
    labels = ["All allowed", "Any allowed", "Blocked"]
    all_allowed = summary["policy"]["all_allowed"]["n"]
    any_allowed = summary["policy"]["any_allowed"]["n"]
    blocked = summary["corpus"]["parsed"] - any_allowed
    plt.figure(figsize=(6, 3.6))
    plt.bar(labels, [all_allowed, any_allowed, blocked], color=["#c0392b", "#e67e22", "#27ae60"])
    plt.ylabel("apps")
    plt.title("Cleartext policy (n=%d)" % summary["corpus"]["parsed"])
    for i, v in enumerate([all_allowed, any_allowed, blocked]):
        plt.text(i, v, str(v), ha="center", va="bottom")
    plt.tight_layout()
    plt.savefig(os.path.join(figdir, "fig1_policy.png"), dpi=160)
    plt.close()

    # fig2: MCP distribution among WebView apps
    m = summary["mcp"]
    vals = [m["A"]["n"], m["N"]["n"], m["C"]["n"]]
    plt.figure(figsize=(6, 3.6))
    plt.bar(["ALWAYS_ALLOW", "NEVER_ALLOW", "COMPATIBILITY"], vals,
            color=["#c0392b", "#27ae60", "#e67e22"])
    plt.ylabel("apps")
    plt.title("setMixedContentMode (n=%d)" % summary["corpus"]["with_webview"])
    for i, v in enumerate(vals):
        plt.text(i, v, str(v), ha="center", va="bottom")
    plt.tight_layout()
    plt.savefig(os.path.join(figdir, "fig2_mcp.png"), dpi=160)
    plt.close()

    # fig3: base URL scheme distribution
    counts: dict[str, int] = {}
    for r in webview:
        for b in r.get("base_urls", []):
            counts[b.get("scheme", "unknown")] = counts.get(b.get("scheme", "unknown"), 0) + 1
    if counts:
        keys = sorted(counts, key=counts.get, reverse=True)[:6]
        plt.figure(figsize=(6, 3.6))
        plt.bar(keys, [counts[k] for k in keys], color="#2980b9")
        plt.ylabel("call sites")
        plt.title("loadDataWithBaseURL base scheme")
        plt.tight_layout()
        plt.savefig(os.path.join(figdir, "fig3_base_scheme.png"), dpi=160)
        plt.close()


if __name__ == "__main__":
    main()
