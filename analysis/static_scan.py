"""静态扫描：对每个 APK 提取明文策略与 WebView API 使用情况。

对每个 APK 输出：
  * targetSdk / usesCleartextTraffic / 网络安全配置（NSC）策略
  * WebView API 的使用情况，以及能静态恢复出来的常量参数

输出是 JSONL（一行一个 JSON 对象），所以中途中断时已扫部分仍然可用。

用法：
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

logger.remove()  # 关掉 loguru 的默认输出——androguard 日志极其啰嗦

from androguard.core.apk import APK  # noqa: E402
from androguard.core.axml import AXMLPrinter  # noqa: E402
from androguard.core.dex import DEX  # noqa: E402

# 安卓命名空间前缀，读 manifest 属性时要用
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# WebView 相关 API → 内部字段名。
# 扫描时拿方法签名做子串匹配，命中哪个就把调用记到哪个字段下。
WEBVIEW_CALLS = {
    "setMixedContentMode": "mcp",                  # 混合内容策略（A/N/C）
    "loadUrl": "loadUrl",                          # 加载网址
    "loadData": "loadData",                        # 内联 HTML（不透明来源）
    "loadDataWithBaseURL": "loadDataWithBaseURL",  # 内联 HTML + 基准地址
    "addJavascriptInterface": "bridge",            # JS 桥
    "setAllowUniversalAccessFromFileURLs": "universal",     # 允许本地文件跨域
    "setAllowFileAccessFromFileURLs": "file_from_file",     # 允许文件访问文件
    "setJavaScriptEnabled": "js",                  # 是否允许 JS
}

# setMixedContentMode 的整型参数 → 论文用的简写
# 0=ALWAYS_ALLOW 全放行 / 1=NEVER_ALLOW 全拦 / 2=COMPATIBILITY_MODE 只放被动
MCP_NAMES = {0: "A", 1: "N", 2: "C"}


def _attr(el, name: str):
    """读一个带安卓命名空间的属性；元素为空时返回 None。"""
    if el is None:
        return None
    return el.get(ANDROID_NS + name)


def _bool(value):
    """把 manifest 属性值转成 True/False；无法识别返回 None。

    注意：这里只认字面 "true"/"false"。安卓的宽松解析规则是
    "只要不是字面 false 就当 true"，所以写成 trust、${占位符}
    这类值在平台上会被当成"允许"——本函数返回 None 表示"不是标准布尔值"，
    上层据此把它归入"宽松解析命中"分支。
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    text = str(value).strip()
    if text.lower() == "true":
        return True
    if text.lower() == "false":
        return False
    return None  # 非标准布尔值：平台会把它当作 true 处理


def _nsc_files(zf: zipfile.ZipFile):
    """列出 APK 里所有可能存放网络安全配置的 XML 文件。"""
    for name in zf.namelist():
        if name.startswith("res/xml/") and name.endswith(".xml"):
            yield name


def _parse_nsc(zf: zipfile.ZipFile, wanted: str | None):
    """解析网络安全配置，返回 (base_permitted, domains, file_used, malformed_values)。

    返回值含义：
      base_permitted  base-config 的明文开关（True/False/None）
      domains         列表，元素是 (域名, 该域名是否允许明文)
      file_used       实际用到的 NSC 文件名
      malformed_values  写得不规范的值（如 trust、${占位符}）

    domain-config 可以嵌套；嵌套块没写 cleartextTrafficPermitted 时
    继承父块的设置。旧实现只看根节点的直接子节点，会漏掉所有嵌套规则。
    """
    candidates = []
    for name in _nsc_files(zf):
        if wanted and not name.endswith("/" + wanted + ".xml"):
            continue
        candidates.append(name)
    if not candidates and wanted:
        # manifest 里写的是 @xml/xxx，但实际文件名对不上时，退回到扫描全部 xml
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

        def tag_of(el) -> str:
            """取标签名，去掉命名空间前缀。"""
            return str(el.tag).split("}")[-1]

        def read_flag(el):
            """读 cleartextTrafficPermitted；写得不规范时记进 malformed。"""
            raw = _attr(el, "cleartextTrafficPermitted")
            val = _bool(raw)
            if raw is not None and val is None:
                malformed.append(str(raw))
            return val

        def walk(domain_config, inherited):
            """递归遍历 domain-config，子块没写开关就继承父块。"""
            own = read_flag(domain_config)
            effective = own if own is not None else inherited
            for dom in domain_config:
                if tag_of(dom) == "domain":
                    domains.append((str(dom.text or "").strip(), effective))
                elif tag_of(dom) == "domain-config":
                    walk(dom, effective)   # 嵌套：继续往里走

        for child in root:
            tag = tag_of(child)
            if tag == "base-config":
                base = read_flag(child)
            elif tag == "domain-config":
                # domain-config 没写开关时，继承 base 的策略
                walk(child, base)
        return base, domains, name, malformed
    return None, [], None, []


# 寄存器有三种写法：v0、p1，或者包在 {v0, v1} / {v0 .. v3} 里
_REG_RE = re.compile(r"([vp]\d+)")
_INVOKE_REGION_RE = re.compile(r"^([^{]*)\{([^}]*)\}\s*,?\s*", re.S)


def _invoke_registers(out: str):
    """取出一条 invoke 指令的寄存器列表；解析不了返回 None。

    处理 androguard 会吐出的三种形态：
        "v1, v0, Landroid/..."            （invoke-virtual）
        "{v0, v1}, Landroid/..."          （invoke-virtual/range，简写）
        "{v0 .. v3}, Landroid/..."        （range 形式，展开成所有寄存器）

    寄存器部分完全解析不了时返回 None——这是真正的解析失败，
    要和"没有常量"区分开。
    """
    head = out.split("Landroid", 1)[0]
    m = _INVOKE_REGION_RE.match(head)
    if m:
        head = m.group(2)
    # 把 `v0 .. v3` 展开成区间内的每个寄存器
    rng = re.search(r"([vp]\d+)\s*\.\.\s*([vp]\d+)", head)
    if rng:
        a, b = rng.group(1), rng.group(2)
        if a[0] != b[0]:
            return None
        lo, hi = int(a[1:]), int(b[1:])
        if hi < lo or hi - lo > 64:
            return None
        regs = ["%s%d" % (a[0], i) for i in range(lo, hi + 1)]
        return regs or None
    regs = _REG_RE.findall(head)
    return regs or None


def _arg_reg(out: str, arg_index: int = 0):
    """取出 `out` 这条 invoke 指令里第 arg_index 个参数所在的寄存器。

    实例方法调用的寄存器列表第一个是 this，所以 arg0 的下标是 1。
    """
    regs = _invoke_registers(out)
    if not regs:
        return None
    idx = 1 + arg_index
    return regs[idx] if idx < len(regs) else None


_CONST_OPS = {
    "const-string", "const-string/jumbo", "const/4", "const/16", "const",
    "const/high16", "const-wide/16", "const-wide/32",
}
_MOVE_OPS = {
    "move-object", "move-object/from16", "move-object/16",
    "move", "move/from16", "move/16", "move-result", "move-result-object",
}


def _const_before(ins: list, idx: int, arg_index: int = 0, lookback: int = 16):
    """往前追溯，找出传给 `ins[idx]` 第 arg_index 个参数的常量。

    返回 (kind, value, status)，status 有三种：
      "ok"       —— 成功解析出常量
      "absent"   —— 寄存器找到了，但回溯范围内没有常量定义
                    （参数来自字段、方法返回值或循环变量，静态恢复不了）
      "unparsed" —— 连寄存器都没解析出来（真正的问题）
    """
    want = _arg_reg(ins[idx].get_output(), arg_index)
    if not want:
        return None, None, "unparsed"

    seen = {want}   # 已经跟踪到的寄存器集合，遇到 move 链要跟着走
    for j in range(idx - 1, max(-1, idx - lookback), -1):
        name = ins[j].get_name()
        out = ins[j].get_output()

        # 遇到 move 指令：把源寄存器也加入跟踪集合，继续往前找
        if name in _MOVE_OPS:
            m = re.match(r"([vp]\d+)\s*,\s*([vp]\d+)\s*$", out)
            if m and m.group(1) in seen:
                seen.add(m.group(2))
            continue

        if name not in _CONST_OPS:
            continue

        # 字符串常量
        m = re.match(r'([vp]\d+)\s*,\s*"(.*)"\s*$', out)
        if m and m.group(1) in seen:
            return "str", m.group(2), "ok"
        # 整型常量（十进制或十六进制都支持）
        m = re.match(r"([vp]\d+)\s*,\s*(-?0x[0-9a-fA-F]+|-?\d+)\s*$", out)
        if m and m.group(1) in seen:
            raw = m.group(2)
            return "int", int(raw, 16) if "0x" in raw.lower() else int(raw), "ok"

    return None, None, "absent"


def _scan_dex(apk: APK):
    """扫描 APK 里所有 DEX 字节码，收集 WebView API 调用及其参数。

    返回的字典字段：
      has_webview  是否引用了 WebView
      mcp          每个 setMixedContentMode 调用点的模式（A/N/C/unknown）
      loadUrl / base_urls  调用点列表，含恢复出的常量值和 scheme
      load_data / bridge   调用次数
      universal / file_from_file / js   各调用点的布尔参数（True/False/None）
      call_sites   每个 API 的调用统计（calls/resolved/absent/unparsed）
                   —— 用来把"参数解析失败"和"没有这个能力"区分开
    """
    found = {
        "has_webview": False,
        "mcp": [],             # 每个调用点的模式："A"/"N"/"C"/"unknown"
        "loadUrl": [],         # [{"value","scheme","confidence"}]
        "load_data": 0,
        "base_urls": [],       # [{"value","scheme","confidence"}]
        "bridge": 0,
        "universal": [],
        "file_from_file": [],
        "js": [],
        "dex_errors": 0,
        # 每个 WebView API 的调用统计：看了多少次、参数解析成功多少次、
        # 回溯范围内没找到常量多少次、寄存器没解析出来多少次。
        # 保留它是为了让"解析失败"被报出来，而不是被聚合器悄悄丢掉。
        "call_sites": {},
    }
    for raw in apk.get_all_dex():
        try:
            dex = DEX(raw)
        except Exception:
            found["dex_errors"] += 1
            continue
        for cls in dex.get_classes():
            # 类名里带 WebView 就说明这个应用用了 WebView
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
                    # 用方法签名做子串匹配，判断是不是我们关心的 API
                    kind = None
                    for api, label in WEBVIEW_CALLS.items():
                        if ";->" + api + "(" in out:
                            kind = label
                            break
                    if kind is None:
                        continue
                    found["has_webview"] = True
                    ctype, cval, status = _const_before(ins, i)
                    # 记录这个调用点的参数解析情况
                    sites = found["call_sites"].setdefault(
                        kind, {"calls": 0, "resolved": 0, "absent": 0,
                               "unparsed": 0})
                    sites["calls"] += 1
                    sites[status if status != "ok" else "resolved"] += 1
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
    """从一个 URL 字符串里提取协议名（小写）；没有协议返回 "noscheme"。"""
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
    """扫一个 APK，返回它的完整记录。

    记录里包括：
      - 基本信息（包名、版本、sdk 版本）
      - 明文策略相关（usesCleartextTraffic 原值、NSC 解析结果）
      - 两个粗粒度标志（all_allowed / any_allowed）
      - WebView API 使用情况（来自 _scan_dex）
    """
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
        # 写了值但不是标准布尔值（如 trust / ${占位符}）→ 记为 malformed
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
        rec["nsc_domains"] = domains[:50]   # 只留前 50 个域名，避免记录过大
        rec["nsc_malformed"] = malformed

        # 粗粒度判定，和论文的定义保持一致：
        #   all_allowed  允许全部域名走明文
        #   any_allowed  至少允许一个域名走明文
        # 注意这里只是初步标志，正式分类由 aggregate_paper.py 的
        # classify_policy() 按完整优先级链重算。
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
