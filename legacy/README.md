# legacy/ — 不可用于产出结论

本目录保留的是**已被取代的实现**，仅作历史记录。任何结论都不应来自这里的代码。

| 文件 | 被取代原因 |
|---|---|
| `aggregate.py` | 用 `uses_cleartext is True` 直接判"全部允许"，忽略 targetSdk<26 特例、targetSdk≥28 默认禁止、NSC 覆盖 manifest。结论由 `analysis/aggregate_paper.py` 取代。 |
| `fetch_apks.py` | 串行下载，且 `requests`/`urllib3` 的 TLS 握手在本机镜像上被中断（`SSL: UNEXPECTED_EOF_WHILE_READING`）。由 `analysis/fetch_apks_curl.py` 取代。 |
| `fetch_apks_fast.py` | 同一功能的重写，仍用 `requests` 后端，同样不可用。由 `analysis/fetch_apks_curl.py` 取代。 |

`scripts/run_all.ps1` 已改为调用现行实现，不再引用本目录。
