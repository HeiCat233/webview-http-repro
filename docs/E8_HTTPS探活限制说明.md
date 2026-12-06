# E8 HTTPS 升级可行性探活：结论与限制

> 对应论文：§5.8 / 结论中的 **66.13%**
> 论文原文：「我们识别的易受攻击应用中有 **66.13%** 的所有 HTTP URL 本可自动升级（如果 Android WebView 采用现代浏览器的自动升级机制）」

---

## 1 结论：**在本语料上不可行，原因明确**

| 项 | 数值 |
|---|---|
| 静态语料中可恢复的**字符串常量 URL** | **8 个** |
| 其中 `http://` 开头的 | **2 个** |
| 这 2 个是什么 | `http://localhost:`（`com.rk.xededitor` 的 base URL）<br>`http://help`（`org.studip.unofficial_app` 的 base URL） |
| 两者性质 | 均为**本地地址/占位符**，不是真实外部服务 |
| 探活结果 | 0/2 可升级（`ConnectionError`，本机无法解析） |

→ **无法计算有意义的 66.13% 对照值。**

---

## 2 为什么样本这么少

| 原因 | 说明 |
|---|---|
| **静态分析只能恢复字符串常量** | `loadUrl("http://...")` 能被回溯到；但 `loadUrl(urlVar)` 这种从 `SharedPreferences`、网络响应、拼接得到的 URL 无法静态恢复 |
| **F-Droid 应用几乎没有硬编码外部 URL** | 开源应用通常把服务地址放在配置里，或直接使用 HTTPS |
| **作者的字节码分析器用 Soot 做跨方法参数解析** | 能追踪到我们 androguard 方案追不到的值；我们在 `per_app.jsonl` 里看到 10 个 `base_urls` 中有 5 个 scheme 是 `unknown`，正是这个原因 |

**26 个使用 WebView 的应用中，`loadDataWithBaseURL` 的 base URL scheme 分布**：

| scheme | 数量 | 说明 |
|---|---|---|
| `unknown` | 5 | 非常量，无法静态恢复 |
| `about` | 1 | `about:blank` |
| `file` | 1 | `file:///android_asset/` |
| `http` | **2** | `http://localhost:`、`http://help` |
| `https` | 0 | — |

---

## 3 论文的 66.13% 是怎么来的（供汇报讲解）

论文的口径是**逐 URL**、在**动态分析**阶段统计的：

1. 在 25,186 个使用 WebView 且允许全部明文的应用中，动态捕获了 **2,790 个应用**实际发出的 HTTP 请求；
2. 对这些真实请求的 URL，逐个尝试换成 `https://` 并验证是否可访问；
3. 其中 **66.13%** 的 URL 换上 HTTPS 后仍能正常返回 —— 说明服务器本来就支持 HTTPS，只是 WebView 没有替应用自动升级。

**我们做不到这一点的原因**：需要动态捕获真实应用的出站 HTTP 流量（组件 `danalyzer` + 插桩 WebView provider），而插桩 provider 的两个 APK 在 Git LFS 里，本机 `git lfs fetch` 卡死（0 字节），拿不到。

---

## 4 如果要补上这个数字，需要什么

| 路径 | 需要 | 可行性 |
|---|---|---|
| **A. 用动态抓包替代** | PCAPdroid（免 root）或 mitmproxy + 系统 CA（**已装**） | ✅ 可行，但需要跑真实应用 |
| **B. 手动指定目标 URL 列表** | 你手动下载论文点名的 4 个应用（MapFactor / V3 Mobile Plus / 11st / GLOBE Observer） | ✅ 可行，但需要你下载 |
| **C. 用作者插桩 WebView provider** | `TrichromeWebView6432.apk` + `TrichromeLibrary6432.apk`（Git LFS） | ❌ LFS 拉取失败 |

**建议走 A 或 B**：在模拟器上装 1–2 个真实应用（如 MapFactor），用 mitmproxy 抓包，找出真实发出的 `http://` 请求，再逐个换 HTTPS 探活。样本量会小，但能给出**真实可对照的数字**。

---

## 5 本次已交付的代码

`analysis/https_probe.py` —— 脚本本身是完整可用的：
- 从 `per_app.jsonl` 提取所有 `http://` origin
- 并发探活 `https://<origin>/`
- Wilson 置信区间
- 输出 `results/https_probe.json`

**换一份 URL 来源（比如动态抓包结果）即可直接复用。**
