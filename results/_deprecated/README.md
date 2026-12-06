# 已作废的中间产物

本目录保留**早期 5 样本 / 6 用例**阶段的输出，仅作历史记录，**不用于任何结论**。

| 文件 | 作废原因 |
|---|---|
| `matrix_original_buggy.csv` | 只跑了 `core-A-https_page-*` 6 个用例，且当时 `<debug-overrides>` 吞掉明文请求的 bug 尚未修复，`blocked` 判定全部不可信 |
| `summary_old_methodology.json` | 样本仅 5 个；且聚合口径错误（用 `uses_cleartext is True` 直接判"全部允许"，忽略 targetSdk<26 特例、默认策略和 NSC 覆盖） |
| `fig1_policy_old.png` / `fig2_mcp_old.png` / `fig3_base_scheme_old.png` | 基于上述错误数据生成 |

当前有效结果见上一层的 `per_app.jsonl`、`summary_paper.json`、`top_level.csv`、`https_probe.json` 与 `figures/`。
