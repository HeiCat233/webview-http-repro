"""Author-faithful aggregation of per_app.jsonl (E2, paper sections 5.2-5.6).

Differences from aggregate.py
-----------------------------
`aggregate.py` computes "all_allowed" as `uses_cleartext is True`, which is not
what the Android platform (and the authors' `CleartextSecurityAnalyzer`) do:

  * `<application android:usesCleartextTraffic>` is only honoured by WebView for
    apps with targetSdk >= 26 (`target < 26` => WebView allows cleartext no
    matter what the manifest says);
  * with targetSdk >= 28 and no attribute, the platform default is "blocked";
  * a Network Security Config overrides the manifest attribute entirely;
  * the attribute parser is lenient: anything that is not literally
    `false` / `FALSE` / `0` is read as *permitted*, so `trust`, `${placeholder}`
    and `@string/x` all end up allowing cleartext (paper Section 5.2,
    "Configuration issues").

This script re-derives the paper's four policy states per app so the ratios are
directly comparable to the paper:

    all_allowed  - cleartext permitted for every domain
    any_allowed  - cleartext permitted for at least one domain
    all_blocked  - cleartext blocked for every domain
    unknown      - policy cannot be inferred statically

It also adds the "of apps that allow all HTTP, how many relax MCP" ratio that the
paper reports (69.96%) and the `loadDataWithBaseURL` non-HTTPS base-URL ratio
(51.65%).

Usage
-----
  python analysis/aggregate_paper.py
  python analysis/aggregate_paper.py --out results/summary_paper.json
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# Values the Android attribute parser reads as "cleartext blocked".
BLOCKING_TOKENS = {"false", "FALSE", "0"}
# Values that mean "not a literal boolean": treated as permitted, but flagged.
MALFORMED_MARKERS = ("@", "${", "$")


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


def is_malformed(value) -> bool:
    if value is None or isinstance(value, bool):
        return False
    text = str(value).strip()
    if text in ("true", "false", "TRUE", "FALSE", "0"):
        return False
    return True


def attr_permits(value) -> bool | None:
    """Lenient manifest-attribute semantics. None = attribute absent."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip() not in BLOCKING_TOKENS


def _cap(webview: list, field: str) -> dict:
    """Report both "called the API" and "argument resolved to literal true".

    Collapsing these into one ratio is what previously turned 22 apps calling
    setJavaScriptEnabled into a reported 9: the unresolved arguments were simply
    filtered out by `any(v is True ...)`. Keeping them separate makes the gap
    visible instead of letting it look like "the capability is absent".

    Two field shapes exist in per_app.jsonl:
      * counters  (e.g. "bridge") - an int call count, presence means "called"
      * flag lists (e.g. "js", "universal") - one entry per call site, each
        True / False / None
    """
    n = len(webview)

    def as_values(r):
        v = r.get(field)
        if v is None:
            return []
        if isinstance(v, int) and not isinstance(v, bool):
            # A counter: one resolved "true" per call is the honest reading of
            # "the app does enable this", so treat presence as called.
            return [True] * v
        if isinstance(v, bool):
            return [v]
        return list(v)

    called = [r for r in webview if as_values(r)]
    set_true = [r for r in webview if any(x is True for x in as_values(r))]
    unresolved = sum(1 for r in webview for x in as_values(r) if x is None)
    out = pct(len(set_true), n)
    out["called_n"] = len(called)
    out["called_pct"] = round(len(called) / n * 100, 2) if n else 0.0
    out["unresolved_arguments"] = unresolved
    out["note"] = ("set_true counts apps whose argument resolved to a literal true; "
                   "called_n counts apps that invoke the API regardless of argument "
                   "resolution. The difference is unresolved_arguments.")
    return out


def _resolution_stats(good: list) -> dict:
    """Aggregate per-API argument resolution counts across the corpus."""
    totals: dict[str, dict[str, int]] = {}
    for r in good:
        for api, s in (r.get("call_sites") or {}).items():
            t = totals.setdefault(api, {"calls": 0, "resolved": 0,
                                        "absent": 0, "unparsed": 0})
            for k in t:
                t[k] += s.get(k, 0)
    for api, t in totals.items():
        t["unparsed_pct"] = round(t["unparsed"] / t["calls"] * 100, 2) if t["calls"] else 0.0
        t["absent_pct"] = round(t["absent"] / t["calls"] * 100, 2) if t["calls"] else 0.0
    return totals


def classify_policy(rec: dict) -> dict:
    target = rec.get("target_sdk")
    raw = rec.get("uses_cleartext_raw")
    malformed = rec.get("malformed_cleartext", False)
    nsc_base = rec.get("nsc_base_cleartext")
    nsc_domains = rec.get("nsc_domains") or []
    nsc_file = rec.get("nsc_file")

    out = {"state": "unknown", "reason": "", "webview_honours_attr": True,
           "malformed_value": None, "nsc_overrides": bool(nsc_file)}

    if malformed:
        out["malformed_value"] = raw

    # 1. Network Security Config wins over the manifest attribute.
    if nsc_file:
        dom_vals = [v for _, v in nsc_domains]
        if nsc_base is True:
            out["state"] = "all_allowed"
            out["reason"] = "NSC base-config cleartextTrafficPermitted=true"
        elif nsc_base is False and not any(v is True for v in dom_vals):
            out["state"] = "all_blocked"
            out["reason"] = "NSC base-config=false and no permitting domain-config"
        elif any(v is True for v in dom_vals):
            out["state"] = "any_allowed"
            out["reason"] = "NSC domain-config permits cleartext"
        else:
            out["state"] = "unknown"
            out["reason"] = "NSC present but cleartextTrafficPermitted not resolvable"
        return out

    # 2. targetSdk < 26: WebView ignores the attribute, cleartext is on.
    if isinstance(target, int) and target < 26:
        out["state"] = "all_allowed"
        out["webview_honours_attr"] = False
        out["reason"] = "targetSdk < 26: WebView ignores usesCleartextTraffic"
        return out

    # 3. Manifest attribute (lenient parse).
    permits = attr_permits(raw)
    if permits is True:
        out["state"] = "all_allowed"
        # Distinguish a plain "true" from a value the platform only accepts
        # because of its lenient parser (e.g. "trust", "${placeholder}").
        # Lumping them together made 18 ordinary `true` declarations look like
        # configuration errors.
        text = str(raw).strip()
        if text in ("true", "TRUE"):
            out["reason"] = "usesCleartextTraffic=true"
        else:
            out["reason"] = ("usesCleartextTraffic has a non-boolean value "
                             f"{text!r}; platform treats anything but literal "
                             "false as permitted")
        return out
    if permits is False:
        out["state"] = "all_blocked"
        out["reason"] = "usesCleartextTraffic=false/0"
        return out

    # 4. Attribute absent: platform default.
    if isinstance(target, int) and target < 28:
        out["state"] = "all_allowed"
        out["reason"] = "targetSdk < 28 and attribute absent: cleartext default on"
        return out
    if isinstance(target, int) and target >= 28:
        out["state"] = "all_blocked"
        out["reason"] = "targetSdk >= 28 and attribute absent: cleartext default off"
        return out

    out["state"] = "unknown"
    out["reason"] = "targetSdk unparsable"
    return out


def main() -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp",
                    default=os.path.join(root, "results", "per_app.jsonl"))
    ap.add_argument("--out",
                    default=os.path.join(root, "results", "summary_paper.json"))
    args = ap.parse_args()

    recs = [json.loads(line) for line in open(args.inp, encoding="utf-8") if line.strip()]
    good = [r for r in recs if r.get("ok")]
    n = len(good)

    for r in good:
        r["_policy"] = classify_policy(r)

    states = collections.Counter(r["_policy"]["state"] for r in good)
    all_allowed = states["all_allowed"]
    any_allowed = all_allowed + states["any_allowed"]

    webview = [r for r in good if r.get("has_webview")]
    nw = len(webview)

    # The paper's 69.96% denominator: apps that allow ALL cleartext and use WebView.
    wv_all_allowed = [r for r in webview if r["_policy"]["state"] == "all_allowed"]
    relax = [r for r in wv_all_allowed if set(r.get("mcp", [])) & {"A", "C"}]
    relax_A = [r for r in wv_all_allowed if "A" in r.get("mcp", [])]
    relax_C = [r for r in wv_all_allowed if "C" in r.get("mcp", [])]
    mcp_called = [r for r in wv_all_allowed if r.get("mcp")]

    # loadDataWithBaseURL with a non-HTTPS base URL (paper 51.65%).
    base_users = [r for r in wv_all_allowed if r.get("base_urls")]
    base_non_https = [
        r for r in base_users
        if any(b.get("scheme") not in ("https",) for b in r.get("base_urls", []))
    ]

    scheme_counts = collections.Counter()
    for r in wv_all_allowed:
        for b in r.get("base_urls", []):
            scheme_counts[b.get("scheme", "unknown")] += 1

    summary = {
        "corpus": {
            "apks": len(recs), "parsed": n,
            "success_rate_pct": round(n / len(recs) * 100, 2) if recs else 0.0,
            "with_webview": nw,
            "with_webview_pct": round(nw / n * 100, 2) if n else 0.0,
            "with_webview_all_allowed": len(wv_all_allowed),
        },
        "policy": {
            "all_allowed": pct(all_allowed, n),
            "any_allowed": pct(any_allowed, n),
            "all_blocked": pct(states["all_blocked"], n),
            "unknown": pct(states["unknown"], n),
            "malformed_cleartext_values": [
                {"apk": r["apk"], "value": r["_policy"]["malformed_value"]}
                for r in good if r["_policy"]["malformed_value"] is not None
            ],
            "explicit_nsc": sum(1 for r in good if r.get("nsc_file")),
            "webview_ignores_attr_for_targetsdk_lt_26": sum(
                1 for r in good if not r["_policy"]["webview_honours_attr"]),
        },
        "mcp_among_all_allowed_webview": {
            "denominator": len(wv_all_allowed),
            "calls_setMixedContentMode": pct(len(mcp_called), len(wv_all_allowed)),
            "A_or_C": pct(len(relax), len(wv_all_allowed)),
            "A": pct(len(relax_A), len(wv_all_allowed)),
            "C": pct(len(relax_C), len(wv_all_allowed)),
        },
        "mcp_among_all_webview": {
            "denominator": nw,
            "calls_setMixedContentMode": pct(
                len([r for r in webview if r.get("mcp")]), nw),
            "A": pct(len([r for r in webview if "A" in r.get("mcp", [])]), nw),
            "N": pct(len([r for r in webview if "N" in r.get("mcp", [])]), nw),
            "C": pct(len([r for r in webview if "C" in r.get("mcp", [])]), nw),
        },
        "data_loading_among_all_allowed_webview": {
            "denominator": len(wv_all_allowed),
            "loadData": pct(sum(1 for r in wv_all_allowed if r.get("load_data")),
                            len(wv_all_allowed)),
            "loadDataWithBaseURL": pct(len(base_users), len(wv_all_allowed)),
            "non_https_base_url": pct(len(base_non_https), len(wv_all_allowed)),
            "base_scheme_counts": dict(scheme_counts.most_common()),
        },
        "capabilities_among_all_webview": {
            "denominator": nw,
            # "called" counts apps that invoke the API at all; "set_true" counts
            # apps whose argument resolved to a literal true. The two differ when
            # the argument is a variable, so both are reported and the gap is
            # never silently collapsed into one number.
            "javascript_interface": _cap(webview, "bridge"),
            "universal_file_access": _cap(webview, "universal"),
            "js_enabled": _cap(webview, "js"),
        },
        "argument_resolution": _resolution_stats(good),
        "per_app_policy": [
            {"apk": r["apk"], "package": r.get("package"),
             "target_sdk": r.get("target_sdk"),
             "uses_cleartext_raw": r.get("uses_cleartext_raw"),
             "state": r["_policy"]["state"], "reason": r["_policy"]["reason"]}
            for r in good
        ],
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)

    _figures(root, summary)

    brief = {k: v for k, v in summary.items() if k != "per_app_policy"}
    print(json.dumps(brief, ensure_ascii=False, indent=2))
    print("->", args.out)


def _figures(root: str, summary: dict) -> None:
    figdir = os.path.join(root, "results", "figures")
    os.makedirs(figdir, exist_ok=True)
    plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False

    p = summary["policy"]
    labels = ["全部允许", "任一允许", "全部禁止", "无法判定"]
    vals = [p["all_allowed"]["n"], p["any_allowed"]["n"] - p["all_allowed"]["n"],
            p["all_blocked"]["n"], p["unknown"]["n"]]
    colors = ["#c0392b", "#e67e22", "#27ae60", "#95a5a6"]
    plt.figure(figsize=(6.4, 3.8))
    bars = plt.bar(labels, vals, color=colors)
    plt.ylabel("应用数")
    plt.title("明文流量策略四态分布（N=%d，F-Droid 样本）" % p["all_allowed"]["of"])
    for b, v in zip(bars, vals):
        plt.text(b.get_x() + b.get_width() / 2, v, str(v), ha="center", va="bottom")
    plt.tight_layout()
    plt.savefig(os.path.join(figdir, "fig_policy_4state.png"), dpi=160)
    plt.close()

    m = summary["mcp_among_all_allowed_webview"]
    if m["denominator"]:
        labels = ["ALWAYS_ALLOW\n(主动+被动)", "COMPATIBILITY\n(仅被动)", "未放宽"]
        a, c = m["A"]["n"], m["C"]["n"]
        none_ = m["denominator"] - a - c
        vals = [a, c, max(0, none_)]
        plt.figure(figsize=(6.4, 3.8))
        bars = plt.bar(labels, vals, color=["#c0392b", "#e67e22", "#27ae60"])
        plt.ylabel("应用数")
        plt.title("允许全部明文的 WebView 应用中 MCP 放宽情况（N=%d）" % m["denominator"])
        for b, v in zip(bars, vals):
            plt.text(b.get_x() + b.get_width() / 2, v, str(v), ha="center", va="bottom")
        plt.tight_layout()
        plt.savefig(os.path.join(figdir, "fig_mcp_relax.png"), dpi=160)
        plt.close()

    d = summary["data_loading_among_all_allowed_webview"]["base_scheme_counts"]
    if d:
        keys = list(d.keys())[:8]
        plt.figure(figsize=(6.4, 3.8))
        plt.bar(keys, [d[k] for k in keys], color="#2980b9")
        plt.ylabel("调用点")
        plt.title("loadDataWithBaseURL 的 base URL scheme 分布")
        plt.tight_layout()
        plt.savefig(os.path.join(figdir, "fig_base_scheme.png"), dpi=160)
        plt.close()


if __name__ == "__main__":
    main()
