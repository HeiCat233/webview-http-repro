# Plain Text, Plain Risks —— 课程复现工程

复现论文 **Plain Text, Plain Risks: Measuring HTTP Inclusion in Android WebViews at Scale**（USENIX Security '26）。

- 作者：Philipp Beer (TU Wien)、Sebastian Roth (Univ. Bayreuth)、Martina Lindorfer (TU Wien)、Marco Squarcina (TU Wien)
- 论文页：<https://www.usenix.org/conference/usenixsecurity26/presentation/beer>
- 作者 artifact：<https://github.com/beerphilipp/plaintext-artifacts>（数据集 DOI: <https://doi.org/10.5281/zenodo.20393171>）

本工程为**独立实现**，不复用作者仓库的代码；作者仓库作为**源码参照物**用于判定逻辑比对。

---

## 复现结论速览

| 实验 | 状态 | 结果 |
|---|---|---|
| **E1** 顶层导航矩阵 | ✅ 复现成功 | WebView 对无协议 URL 与显式 HTTP URL **均走明文**，与论文 §3.2 一致 |
| **E1** 混合内容矩阵 | ❌ 无法复现 | `setMixedContentMode` 在本环境（WebView 124 / x86_64 AOSP）**不生效**，A/N/C 三模式行为完全相同 |
| **E2** 静态分析 | ✅ 完成 | 98 个 APK，100% 解析成功；四态判定逻辑与作者实现对齐 |
| **E2** 论文比例对照 | ⚠️ 趋势一致，绝对值不可比 | 全部允许 11.22%（论文 33.74%），差异源于样本源（F-Droid 开源 vs Google Play 商业） |
| **E8** HTTPS 升级探活 | ❌ 无法计算 | 静态语料仅恢复 2 个 `http://` origin，且均为本地地址 |

详细说明见 [`docs/`](docs/)。

---

## 复现过程中发现的两个真实 bug

### 1. `<debug-overrides>` 会吞掉所有明文请求

`<network-security-config>` 中的 `<debug-overrides>` 段**不继承** `<base-config>` 的
`cleartextTrafficPermitted`，而是回退到 targetSdk 默认值。对 `debuggable="true"` 的
debug 包，`debug-overrides` 才是实际生效的那一段 —— 因此只写 `base-config` 时，
**所有 `http://` 请求在任何代码执行前就被 NetworkSecurityPolicy 拒绝**。

修复见 [`testbed/app/res/xml/network_security_config.xml`](testbed/app/res/xml/network_security_config.xml)：
在 `debug-overrides` 上显式声明 `cleartextTrafficPermitted="true"`。

> 这与论文 §7.4.2「开发者用 debug 配置方便本地开发、忘了从发布版移除」是同一个陷阱，
> 我们在搭建测试台时真实踩到，从实践角度印证了该论点。

### 2. 明文策略聚合口径错误

初版 `aggregate.py` 用 `uses_cleartext is True` 直接判定"允许全部明文"，忽略了：

- targetSdk < 26 时 WebView **不读取** `usesCleartextTraffic` 属性；
- targetSdk ≥ 28 且属性缺失时，平台默认**禁止**明文；
- Network Security Config **覆盖** manifest 属性；
- 属性解析宽松：`FALSE` / `0` 被识别，其余任何值（如 `trust`）都被当成 `true`。

修正实现见 [`analysis/aggregate_paper.py`](analysis/aggregate_paper.py)（`classify_policy()`）。

---

## 目录结构

```
webview-http-repro/
├── analysis/                     静态分析层（论文 §4.2 / §5）
│   ├── fetch_apks_curl.py        ★ 语料抓取（curl 后端，见下方「环境适配」）
│   ├── fetch_apks.py             原版抓取脚本（requests 后端，本机 TLS 被拒）
│   ├── fetch_apks_fast.py        并发版本（requests 后端，同上）
│   ├── static_scan.py            单 APK 扫描：manifest / NSC / DEX
│   ├── aggregate.py              初版聚合（口径有误，保留作对照）
│   ├── aggregate_paper.py        ★ 按论文口径的四态判定
│   ├── https_probe.py            ★ HTTPS 升级可行性探活（E8）
│   └── plot_policy_mcp_cross.py  ★ 明文策略 × MCP 设置交叉图
├── dyn/                          动态分析层（论文 §3 / §4.3）
│   ├── top_level_matrix.py       ★ 顶层导航矩阵（E1 可复现部分）
│   ├── run_matrix.py             混合内容矩阵（受 MCP 失效阻塞）
│   ├── mitm_addon.py             mitmproxy 攻击演示插件
│   └── frida_hooks.js            WebView API 钩子
├── testbed/                      差分测试台（论文 §3）
│   ├── server/                   双协议服务器（8080 HTTP / 8443 HTTPS）
│   └── app/                      探针 App（intent extras 驱动）
├── victim/                       攻击演示用自建漏洞 App
├── scripts/
│   ├── build_apk.ps1             纯 build-tools 打包（无 Gradle、无网络）
│   ├── setup_env.ps1             建 AVD、装 CA 进系统库、装 APK
│   ├── add_to_apk.py             向 APK 注入 dex / assets
│   └── run_all.ps1               一键串跑
├── corpus/                       语料（APK 不入库，仅 meta.csv）
├── results/                      产物
│   ├── per_app.jsonl             98 个 APK 的逐条扫描记录
│   ├── summary_paper.json        按论文口径汇总 + 逐应用判定明细
│   ├── top_level.csv             顶层导航矩阵结果
│   ├── https_probe.json          E8 探活结果
│   ├── figures/                  有效图表
│   └── _deprecated/              早期作废数据（含作废原因）
└── docs/                         报告
    ├── 原理速查.md               ★ 汇报速查：数据卡 / 原理 / 术语 / 答问
    ├── E2_静态分析报告.md
    ├── E1_行为矩阵进展与阻塞.md
    └── E8_HTTPS探活限制说明.md
```

---

## 环境适配：为什么改用 curl 而非 requests

本机环境中，镜像站（`mirrors.tuna.tsinghua.edu.cn`）会**中断 Python `requests`/`urllib3`
的 TLS 握手**（`SSL: UNEXPECTED_EOF_WHILE_READING`），但同一 URL 用 `curl.exe` 正常。

因此 [`analysis/fetch_apks_curl.py`](analysis/fetch_apks_curl.py) 通过 `subprocess` 调用
curl，保留 SHA-256 校验、断点续传与重试，并把并发提到 10 线程 —— 98 个 APK 用时 **281 秒**。

---

## 快速开始

### 依赖

| 项 | 版本 |
|---|---|
| Android SDK | 需 `ANDROID_HOME`，含 `build-tools/35.0.0`、`platforms/android-35`、`platform-tools` |
| JDK | 17（`JAVA_HOME`） |
| Python | ≥ 3.10，依赖 `androguard` `flask` `requests` `loguru` `cryptography` `matplotlib` `numpy` |
| 模拟器 | `webview_lab`（API 35 / x86_64 / google_apis） |

### E2：静态分析

```bash
python analysis/fetch_apks_curl.py --limit 100 --workers 10
python analysis/static_scan.py
python analysis/aggregate_paper.py
python analysis/plot_policy_mcp_cross.py
```

### E1：顶层导航矩阵

```bash
# 1) 模拟器必须以 -writable-system 启动，否则无法挂载 CA
emulator -avd webview_lab -writable-system -no-snapshot -no-audio -gpu swiftshader_indirect

# 2) root + remount + 装 CA（脚本会自动算 subject_hash_old）
pwsh scripts/setup_env.ps1 -SkipBoot

# 3) 起测试台、构建并安装探针 App
python testbed/server/app.py &
pwsh scripts/build_apk.ps1 -Project testbed/app
adb install -r -g build/app/app.apk

# 4) 跑矩阵
python dyn/top_level_matrix.py --wait 7
```

---

## 复现边界

| 项 | 论文 | 本工程 | 原因 |
|---|---|---|---|
| 样本源 | Google Play | F-Droid | Google Play / APKPure 不可达；作者数据集需私有 SSH 密钥；Zenodo 返回 403 |
| 样本量 | 189,779 | 98 | 同上 |
| 动态插桩 | 自编译 Chromium WebView | 未使用 | 插桩 APK 在 Git LFS，本机 `git lfs fetch` 卡死（0 字节） |
| WebView 版本 | 142 | 124（AOSP 自带） | 142 的 APK 同样在 LFS |
| 字节码分析 | Soot（跨方法参数解析） | androguard（逐指令回溯） | 无法恢复非常量参数，`base_urls` 中约半数 scheme 为 `unknown` |

---

## 伦理边界

- APK 仅用于本地静态分析，**不再分发**；`corpus/apks/` 已在 `.gitignore` 中排除。
- 攻击 PoC 只针对本工程自建的 `victim` 应用，**不针对任何线上应用**。
- 不登录真实账号，不采集任何个人数据。
- E8 探活只发起**一次** `GET https://<host>/` 的 origin 级可达性检查，不重复请求、不探测路径。
