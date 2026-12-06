"""Static scan of an APK corpus.

For every APK it reports:
  * targetSdk / usesCleartextTraffic / Network Security Config (NSC) policy
  * WebView API usage with constant arguments where recoverable

The output is one JSON object per line (JSONL) so a partial run is still usable.

Usage:
  python analysis/static_scan.py --corpus corpus/apks --out results/per_app.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import re
import traceback
import zipfile

from loguru import logger

logger.remove()  # androguard is extremely chatty

from androguard.core.apk import APK  # noqa: E402
from androguard.core.axml import AXMLPrinter  # noqa: E402
from androguard.core.dex import DEX  # noqa: E402

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

WEBVIEW_CALLS = {
    "setMixedContentMode": "mcp",
    "loadUrl": "loadUrl",
    "loadData": "loadData",
    "loadDataWithBaseURL": "loadDataWithBaseURL",
    "addJavascriptInterface": "bridge",
    "setAllowUniversalAccessFromFileURLs": "universal",
    "setAllowFileAccessFromFileURLs": "file_from_file",
    "setJavaScriptEnabled": "js",
}

MCP_NAMES = {0: "A", 1: "N", 2: "C"}


def _attr(el, name: str):
    if el is None:
        return None
    return el.get(ANDROID_NS + name)


def _bool(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    text = str(value).strip()
    if text.lower() == "true":
        return True
    if text.lower() == "false":
        return False
    return None  # malformed: platform treats anything but exact "false" as true


def _nsc_files(zf: zipfile.ZipFile):
    for name in zf.namelist():
        if name.startswith("res/xml/") and name.endswith(".xml"):
            yield name


def _parse_nsc(zf: zipfile.ZipFile, wanted: str | None):
    """Return (base_permitted, domains, file_used, malformed_values)."""
    candidates = []
    for name in _nsc_files(zf):
        if wanted and not name.endswith("/" + wanted + ".xml"):
            continue
        candidates.append(name)
    if not candidates and wanted:
        candidates = list(_nsc_files(zf))

    for name in candidates:
        try:
            root = AXMLPrinter(zf.read(name)).get_xml_obj()
        except Exception:
            continue
        if root is None or not str(root.tag).endswith("network-security-config"):
            continue
        base = None
        domains = []
        malformed = []
        for child in root:
            tag = str(child.tag).split("}")[-1]
            if tag not in ("base-config", "domain-config"):
                continue
            raw = _attr(child, "cleartextTrafficPermitted")
            val = _bool(raw)
            if raw is not None and val is None:
                malformed.append(str(raw))
            if tag == "base-config":
                base = val
            else:
                for dom in child:
                    if str(dom.tag).split("}")[-1] == "domain":
                        domains.append((str(dom.text or "").strip(), val))
        return base, domains, name, malformed
    return None, [], None, []


def _arg_reg(out: str, arg_index: int = 0):
    """Return the register holding argument `arg_index` of an invoke."""
    head = out.split("Landroid", 1)[0]
    if "..." in head:
        m = re.search(r"(v\d+)\s*\.\.\.\s*(v\d+)", head)
        if not m:
            return None
        lo = int(m.group(1)[1:])
        # first register is `this` for instance calls, arg0 follows it
        return "v%d" % (lo + 1 + arg_index)
    regs = [t.strip() for t in head.split(",") if t.strip().startswith("v")]
    if not regs:
        return None
    idx = 1 + arg_index  # skip `this`
    return regs[idx] if idx < len(regs) else None


def _const_before(ins: list, idx: int, arg_index: int = 0):
    """Look back for a constant loaded into the register used as arg0."""
    want = _arg_reg(ins[idx].get_output(), arg_index)
    if not want:
        return None, None
    seen = {want}
    for j in range(idx - 1, max(-1, idx - 12), -1):
        name = ins[j].get_name()
        out = ins[j].get_output()
        if name in ("move-object", "move-object/from16", "move", "move/from16"):
            m = re.match(r"(v\d+),\s*(v\d+)$", out)
            if m and m.group(1) in seen:
                seen.add(m.group(2))
                continue
        if name not in ("const-string", "const-string/jumbo", "const/4", "const/16", "const"):
            continue
        m = re.match(r"(v\d+),\s*\"(.*)\"$", out)
        if m and m.group(1) in seen:
            return "str", m.group(2)
        m = re.match(r"(v\d+),\s*(-?\d+)$", out)
        if m and m.group(1) in seen:
            return "int", int(m.group(2))
    return None, None


def _scan_dex(apk: APK):
    found = {
        "has_webview": False,
        "mcp": [],             # list of "A"/"N"/"C"/"unknown"
        "loadUrl": [],         # list of {"value","scheme","confidence"}
        "load_data": 0,
        "base_urls": [],       # list of {"value","scheme","confidence"}
        "bridge": 0,
        "universal": [],
        "file_from_file": [],
        "js": [],
        "dex_errors": 0,
    }
    for raw in apk.get_all_dex():
        try:
            dex = DEX(raw)
        except Exception:
            found["dex_errors"] += 1
            continue
        for cls in dex.get_classes():
            if "Landroid/webkit/WebView;" in str(cls.get_name()):
                found["has_webview"] = True
            for meth in cls.get_methods():
                try:
                    ins = list(meth.get_instructions())
                except Exception:
                    continue
                for i, item in enumerate(ins):
                    out = item.get_output()
                    if "Landroid/webkit/" not in out:
                        continue
                    kind = None
                    for api, label in WEBVIEW_CALLS.items():
                        if ";->" + api + "(" in out:
                            kind = label
                            break
                    if kind is None:
                        continue
                    found["has_webview"] = True
                    ctype, cval = _const_before(ins, i)
                    if kind == "mcp":
                        found["mcp"].append(MCP_NAMES.get(cval, "unknown")
                                            if ctype == "int" else "unknown")
                    elif kind == "loadUrl":
                        scheme = _scheme(cval) if ctype == "str" else "unknown"
                        found["loadUrl"].append({"value": cval, "scheme": scheme,
                                                 "confidence": "const" if ctype else "unknown"})
                    elif kind == "loadData":
                        found["load_data"] += 1
                    elif kind == "loadDataWithBaseURL":
                        scheme = _scheme(cval) if ctype == "str" else "unknown"
                        found["base_urls"].append({"value": cval, "scheme": scheme,
                                                   "confidence": "const" if ctype else "unknown"})
                    elif kind == "bridge":
                        found["bridge"] += 1
                    elif kind == "universal":
                        found["universal"].append(bool(cval) if ctype == "int" else None)
                    elif kind == "file_from_file":
                        found["file_from_file"].append(bool(cval) if ctype == "int" else None)
                    elif kind == "js":
                        found["js"].append(bool(cval) if ctype == "int" else None)
    return found


def _scheme(value):
    if not value:
        return "empty"
    text = str(value).strip().lower()
    if text.startswith("https://"):
        return "https"
    if text.startswith("http://"):
        return "http"
    if text.startswith("file://"):
        return "file"
    if text.startswith("about:"):
        return "about"
    if text.startswith("data:"):
        return "data"
    if text in ("null", ""):
        return "null" if text == "null" else "empty"
    if "://" not in text:
        return "noscheme"
    return "other"


def scan_one(path: str) -> dict:
    rec = {
        "apk": os.path.basename(path),
        "size": os.path.getsize(path),
        "ok": False,
        "error": None,
    }
    try:
        apk = APK(path)
        rec.update({
            "package": apk.get_package(),
            "version": apk.get_androidversion_name(),
            "min_sdk": _int(apk.get_min_sdk_version()),
            "target_sdk": _int(apk.get_target_sdk_version()),
        })
        root = apk.get_android_manifest_xml()
        app = root.find("application")
        raw_cleartext = _attr(app, "usesCleartextTraffic")
        rec["uses_cleartext_raw"] = raw_cleartext
        rec["uses_cleartext"] = _bool(raw_cleartext)
        rec["malformed_cleartext"] = (raw_cleartext is not None
                                      and rec["uses_cleartext"] is None)

        nsc_ref = _attr(app, "networkSecurityConfig")
        wanted = None
        if nsc_ref and str(nsc_ref).startswith("@xml/"):
            wanted = str(nsc_ref).split("/", 1)[1]
        with zipfile.ZipFile(path) as zf:
            base, domains, used, malformed = _parse_nsc(zf, wanted)
        rec["nsc_ref"] = nsc_ref
        rec["nsc_file"] = used
        rec["nsc_base_cleartext"] = base
        rec["nsc_domains"] = domains[:50]
        rec["nsc_malformed"] = malformed

        # Effective policy, mirroring the paper's definition.
        all_allowed = (rec["uses_cleartext"] is True) or (base is True and not domains)
        any_allowed = all_allowed or (base is True and bool(domains)) or any(v is True for _, v in domains)
        rec["all_allowed"] = bool(all_allowed)
        rec["any_allowed"] = bool(any_allowed)

        rec.update(_scan_dex(apk))
        rec["ok"] = True
    except Exception as exc:  # noqa: BLE001
        rec["error"] = f"{type(exc).__name__}: {exc}"
        rec["trace"] = traceback.format_exc(limit=3)
    return rec


def _int(v):
    try:
        return int(v)
    except Exception:
        return None


def main() -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=os.path.join(root, "corpus", "apks"))
    ap.add_argument("--out", default=os.path.join(root, "results", "per_app.jsonl"))
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--resume", action="store_true", help="skip APKs already in --out")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    apks = sorted(
        os.path.join(args.corpus, n) for n in os.listdir(args.corpus)
        if n.lower().endswith(".apk"))
    if args.limit:
        apks = apks[: args.limit]

    done_names = set()
    if args.resume and os.path.exists(args.out):
        with open(args.out, encoding="utf-8") as fh:
            for line in fh:
                try:
                    done_names.add(json.loads(line)["apk"])
                except Exception:
                    pass
        apks = [p for p in apks if os.path.basename(p) not in done_names]
        print(f"[*] resuming, {len(done_names)} already scanned, {len(apks)} to go")

    ok = 0
    mode = "a" if args.resume else "w"
    with open(args.out, mode, encoding="utf-8") as fh:
        for i, path in enumerate(apks, 1):
            rec = scan_one(path)
            ok += 1 if rec["ok"] else 0
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fh.flush()
            print(f"[{i}/{len(apks)}] {'OK ' if rec['ok'] else 'ERR'} {rec['apk']}")
    rate = ok / len(apks) * 100 if apks else 0.0
    print(f"done: {ok}/{len(apks)} parsed ({rate:.2f}%) -> {args.out}")


if __name__ == "__main__":
    main()
