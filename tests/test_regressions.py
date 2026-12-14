"""Regression tests for the defects found in the independent review.

Each test pins one concrete defect so it cannot silently come back:

  test_arg_reg_*              - register forms that previously resolved to None
                                and silently dropped boolean arguments
  test_const_before_*         - constant tracing, including "absent" vs "unparsed"
  test_classify_*             - local content must not be reported as blocked
  test_policy_*               - the four-state cleartext decision chain
  test_bases_cover_contexts   - every context must be launchable

Run with:
    python -m pytest tests/ -q
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import importlib.util
import os
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load(name: str, relpath: str):
    """Import a module by path, stubbing heavy optional deps when missing."""
    # loguru and androguard are only needed for the parts we do not exercise.
    for mod, attr in (("loguru", "logger"), ("androguard", None)):
        if mod not in sys.modules:
            try:
                __import__(mod)
            except ImportError:
                stub = types.ModuleType(mod)
                if attr:
                    class _Null:
                        def __getattr__(self, _n):
                            return lambda *a, **k: None
                    setattr(stub, attr, _Null())
                sys.modules[mod] = stub
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, relpath))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Ins:
    """Minimal stand-in for an androguard instruction."""

    def __init__(self, name: str, output: str):
        self._name = name
        self._output = output

    def get_name(self) -> str:
        return self._name

    def get_output(self) -> str:
        return self._output


class ArgRegTests(unittest.TestCase):
    """The register parser must handle every invoke shape androguard emits."""

    @classmethod
    def setUpClass(cls):
        cls.ss = _load("static_scan_under_test", "analysis/static_scan.py")

    def test_arg_reg_plain_form(self):
        out = "v1, v0, Landroid/webkit/WebSettings;->setMixedContentMode(I)V"
        self.assertEqual(self.ss._arg_reg(out), "v0")

    def test_arg_reg_brace_form(self):
        """Regression: brace form used to return None and drop the argument."""
        out = "{v0, v1}, Landroid/webkit/WebSettings;->setMixedContentMode(I)V"
        self.assertEqual(self.ss._arg_reg(out), "v1")

    def test_arg_reg_range_form(self):
        out = "{v0 .. v3}, Landroid/webkit/WebSettings;->setMixedContentMode(I)V"
        self.assertEqual(self.ss._arg_reg(out), "v1")

    def test_arg_reg_p_register_form(self):
        """Regression: p-registers were not matched at all."""
        out = "{p1, p2}, Landroid/webkit/WebSettings;->setMixedContentMode(I)V"
        self.assertEqual(self.ss._arg_reg(out), "p2")

    def test_arg_reg_out_of_range_is_none(self):
        out = "v1, Landroid/webkit/WebSettings;->setMixedContentMode(I)V"
        self.assertIsNone(self.ss._arg_reg(out))


class ConstBeforeTests(unittest.TestCase):
    """Constant tracing must distinguish resolved / absent / unparsed."""

    @classmethod
    def setUpClass(cls):
        cls.ss = _load("static_scan_under_test2", "analysis/static_scan.py")

    def test_const_int_immediately_before(self):
        ins = [
            _Ins("const/4", "v0, 2"),
            _Ins("invoke-virtual", "v1, v0, Landroid/webkit/WebSettings;->setMixedContentMode(I)V"),
        ]
        kind, val, status = self.ss._const_before(ins, 1)
        self.assertEqual((kind, val, status), ("int", 2, "ok"))

    def test_const_string_through_move_chain(self):
        ins = [
            _Ins("const-string", 'v3, "http://example.com"'),
            _Ins("move-object", "v0, v3"),
            _Ins("invoke-virtual", "v1, v0, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V"),
        ]
        kind, val, status = self.ss._const_before(ins, 2)
        self.assertEqual((kind, val, status), ("str", "http://example.com", "ok"))

    def test_const_absent_when_no_definition(self):
        ins = [
            _Ins("invoke-virtual", "v1, v0, Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V"),
        ]
        kind, val, status = self.ss._const_before(ins, 0)
        self.assertEqual(status, "absent")
        self.assertIsNone(kind)

    def test_const_unparsed_when_register_unknown(self):
        """Regression: unparsed registers must not be reported as 'absent'."""
        ins = [
            _Ins("invoke-virtual", "v0, Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V"),
        ]
        kind, val, status = self.ss._const_before(ins, 0)
        self.assertEqual(status, "unparsed")

    def test_const_hex_literal(self):
        ins = [
            _Ins("const/4", "v0, 0x2"),
            _Ins("invoke-virtual", "v1, v0, Landroid/webkit/WebSettings;->setMixedContentMode(I)V"),
        ]
        kind, val, status = self.ss._const_before(ins, 1)
        self.assertEqual((kind, val, status), ("int", 2, "ok"))


class ClassifyTests(unittest.TestCase):
    """run_matrix.classify must not turn local content into 'blocked'."""

    @classmethod
    def setUpClass(cls):
        cls.rm = _load("run_matrix_under_test", "dyn/run_matrix.py")

    def _case(self, ctx, probe="img"):
        return {"cid": "c1", "mode": "N", "context": ctx, "probe": probe}

    def test_http_request_is_plaintext(self):
        hits = [{"cid": "c1", "kind": "probe", "scheme": "http"}]
        outcome, _ = self.rm.classify(self._case("https_page"), hits, [])
        self.assertEqual(outcome, "plaintext")

    def test_https_request_is_https(self):
        hits = [{"cid": "c1", "kind": "probe", "scheme": "https"}]
        outcome, _ = self.rm.classify(self._case("https_page"), hits, [])
        self.assertEqual(outcome, "https")

    def test_finished_without_request_is_not_blocked(self):
        """Regression: this used to return 'blocked', inflating the block rate."""
        events = [{"cid": "c1", "ev": "finished", "detail": "about:blank"}]
        outcome, _ = self.rm.classify(self._case("blank_base"), [], events)
        self.assertNotEqual(outcome, "blocked")
        self.assertEqual(outcome, "inline")

    def test_opaque_data_is_inline_not_blocked(self):
        events = [{"cid": "c1", "ev": "finished", "detail": "data"}]
        outcome, _ = self.rm.classify(self._case("opaque_data"), [], events)
        self.assertEqual(outcome, "inline")

    def test_error_event_is_blocked(self):
        events = [{"cid": "c1", "ev": "img", "detail": "error"}]
        outcome, _ = self.rm.classify(self._case("https_page"), [], events)
        self.assertEqual(outcome, "blocked")

    def test_bases_cover_every_context(self):
        """Regression: opaque_data was missing from BASES -> KeyError."""
        for ctx in self.rm.CORE_CONTEXTS + self.rm.EXT_CONTEXTS:
            launchable = (ctx in ("https_page", "http_page", "noscheme")
                          or ctx in self.rm.LOADDATA_CONTEXTS
                          or ctx in self.rm.BASES)
            self.assertTrue(launchable, f"context {ctx} cannot be launched")


class PolicyTests(unittest.TestCase):
    """The four-state cleartext decision chain."""

    @classmethod
    def setUpClass(cls):
        cls.ap = _load("aggregate_paper_under_test", "analysis/aggregate_paper.py")

    def _state(self, **kw):
        rec = {"target_sdk": 33, "uses_cleartext_raw": None,
               "malformed_cleartext": False, "nsc_base_cleartext": None,
               "nsc_domains": [], "nsc_file": None}
        rec.update(kw)
        return self.ap.classify_policy(rec)["state"]

    def test_attr_true_allows(self):
        self.assertEqual(self._state(uses_cleartext_raw="true"), "all_allowed")

    def test_attr_false_blocks(self):
        self.assertEqual(self._state(uses_cleartext_raw="false"), "all_blocked")

    def test_attr_zero_blocks(self):
        self.assertEqual(self._state(uses_cleartext_raw="0"), "all_blocked")

    def test_attr_uppercase_false_blocks(self):
        self.assertEqual(self._state(uses_cleartext_raw="FALSE"), "all_blocked")

    def test_attr_typo_allows(self):
        """Android only reads a literal false; 'trust' is therefore permitted."""
        self.assertEqual(self._state(uses_cleartext_raw="trust"), "all_allowed")

    def test_attr_placeholder_allows(self):
        self.assertEqual(self._state(uses_cleartext_raw="${ipEnabled}"), "all_allowed")

    def test_target_below_26_ignores_attribute(self):
        self.assertEqual(
            self._state(target_sdk=24, uses_cleartext_raw="false"), "all_allowed")

    def test_absent_attribute_modern_default_blocks(self):
        self.assertEqual(self._state(target_sdk=33), "all_blocked")

    def test_absent_attribute_legacy_default_allows(self):
        self.assertEqual(self._state(target_sdk=27), "all_allowed")

    def test_nsc_overrides_manifest(self):
        self.assertEqual(
            self._state(uses_cleartext_raw="true", nsc_file="res/xml/ns.xml",
                        nsc_base_cleartext=False), "all_blocked")

    def test_nsc_domain_config_allows_some(self):
        self.assertEqual(
            self._state(nsc_file="res/xml/ns.xml", nsc_base_cleartext=False,
                        nsc_domains=[("example.com", True)]), "any_allowed")


class CapabilityReportingTests(unittest.TestCase):
    """'called the API' and 'argument resolved true' must stay separate."""

    @classmethod
    def setUpClass(cls):
        cls.ap = _load("aggregate_paper_under_test2", "analysis/aggregate_paper.py")

    def test_unresolved_argument_is_visible(self):
        webview = [
            {"apk": "a", "js": [True]},
            {"apk": "b", "js": [None]},      # called, argument unresolved
            {"apk": "c", "js": []},          # never called
        ]
        cap = self.ap._cap(webview, "js")
        self.assertEqual(cap["n"], 1)              # resolved true
        self.assertEqual(cap["called_n"], 2)       # actually called
        self.assertEqual(cap["unresolved_arguments"], 1)

    def test_resolution_stats_aggregate(self):
        good = [
            {"call_sites": {"js": {"calls": 3, "resolved": 1, "absent": 1, "unparsed": 1}}},
            {"call_sites": {"js": {"calls": 1, "resolved": 1, "absent": 0, "unparsed": 0}}},
        ]
        stats = self.ap._resolution_stats(good)["js"]
        self.assertEqual(stats["calls"], 4)
        self.assertEqual(stats["resolved"], 2)
        self.assertEqual(stats["unparsed"], 1)
        self.assertEqual(stats["unparsed_pct"], 25.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
