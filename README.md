# Plain Text, Plain Risks —— Android WebView 明文传输测量（复现工程）

复现论文 **Plain Text, Plain Risks: Measuring HTTP Inclusion in Android WebViews at Scale**
（USENIX Security '26）。

- 作者：Philipp Beer (TU Wien)、Sebastian Roth (Univ. Bayreuth)、Martina Lindorfer (TU Wien)、Marco Squarcina (TU Wien)
- 论文页：<https://www.usenix.org/conference/usenixsecurity26/presentation/beer>
- 作者 artifact：<https://github.com/beerphilipp/plaintext-artifacts>
- 数据集 DOI：<https://doi.org/10.5281/zenodo.20393171>

本工程为**独立实现**，不复用作者仓库的代码；作者仓库作为**源码参照物**，用于判定逻辑比对。

---

# 一、背景：传统 Web 的中间人攻击是什么情况

## 1. 中间人攻击（MitM）

攻击者位于客户端和服务器之间，**能截获、读取、篡改双方通信**。客户端以为自己在和服务器说话，
服务器以为自己在和客户端说话，实际上两边都经过了攻击者。

## 2. 攻击者怎么"站到中间"

| 手段 | 怎么做到 |
|---|---|
| 公共 Wi-Fi 恶意热点 | 攻击者自己开热点，用户连上后所有流量经过他 |
| ARP 欺骗 | 同一局域网内冒充网关，把流量引到自己机器 |
| DNS 劫持 | 把域名解析到攻击者服务器 |
| 恶意代理 | 用户或系统配置了攻击者控制的代理 |
| 运营商 / 链路劫持 | 网络链路上注入广告或篡改页面 |

## 3. 纯 HTTP：攻击者能读能改

HTTP 没有加密、没有完整性校验、没有身份验证。攻击者拿到流量后可以：

- **读**：看到账号、密码、Cookie、页面内容；
- **改**：把返回的页面换成钓鱼页，或在页面里注入脚本；
- **注入**：在正常页面里插入广告脚本、恶意 JS。

## 4. HTTPS：攻击者不能直接读改，但还有两条路

HTTPS = HTTP + TLS，TLS 提供三件事：

| 能力 | 作用 |
|---|---|
| 加密 | 攻击者看不到内容 |
| 完整性 | 攻击者改了内容能被发现 |
| 身份验证 | 证书链确认你连的是真服务器 |

所以纯 HTTPS 下攻击者不能直接解密和篡改。但仍存在两条路：

- **SSL 剥离**：把用户访问的 `https://` 降级成 `http://`，让用户走明文。服务器若支持 HSTS，浏览器会强制 HTTPS，该路线失败。
- **伪造证书**：攻击者伪造证书，**前提是用户信任了攻击者的 CA**（如点了"继续访问不安全网站"，或系统里装了攻击者 CA）。

## 5. 传统浏览器有哪些防护

| 防护 | 作用 |
|---|---|
| 地址栏 + 锁图标 | 用户能看到是不是 HTTPS |
| 证书警告 | 证书不可信时标红 / 拦截 |
| HSTS | 强制 HTTPS，防 SSL 剥离 |
| 自动升级 | 可升级的 HTTP 资源自动换成 HTTPS |
| 混合内容阻止 | HTTPS 页面里的 HTTP 脚本 / iframe 直接拦 |
| 同源策略 | 限制跨域读数据 |

传统 Web 的 MitM 之所以难，不是因为 HTTP 安全，而是因为**浏览器在用户和开发者两边都加了防护**。

## 6. WebView 为什么更危险

WebView 是 App 内嵌的浏览器组件，与 Chrome 的关键差异：

| 维度 | 浏览器 | WebView |
|---|---|---|
| 地址栏 / 锁图标 | 有 | **无** |
| 证书警告 | 有 | **弱 / 无** |
| 自动升级 HTTP→HTTPS | 会 | **不会** |
| 混合内容限制 | 强制 | **开发者可关**（`setMixedContentMode`） |
| `file://` 跨域 | 受限 | **可放开** |
| JS 桥 | 无 | **有**（`addJavascriptInterface`） |

**WebView 里的 MitM 攻击链**：

```
① 开发者开了明文 + 放开了混合内容（或 file:// 豁免）
② 页面用 file:// 上下文打开，但引了一个 HTTP 脚本
③ 用户连公共 Wi-Fi，MitM 把 HTTP 脚本换掉
④ 脚本在 file:// 上下文执行（豁免 MCP），还能跨域读数据
⑤ 脚本调用 JS 桥 → 拿到摄像头权限 → 完全接管 App
```

**核心区别**：传统 Web 被 MitM，损失是一个网页的会话；WebView 被 MitM，损失是**整个 App 的权限**——
因为 JS 桥把 Web 攻击升级成了原生 API 调用。

**小结**：浏览器有三重防护（地址栏警告、自动升级、混合内容阻止），
WebView 把这三重都拿掉了，还把"调原生 API"的 JS 桥暴露给网页。
同样是被中间人，浏览器里损失一个页面，WebView 里损失整个 App。

---

# 二、原理与概念

## 1. 两个独立开关

| 开关 | 控制什么 | 默认值 |
|---|---|---|
| **明文策略** | App 能不能用明文 HTTP 和服务器通信 | Android 9+ 默认禁止 |
| **混合内容策略（MCP）** | HTTPS 页面里能不能混 HTTP 子资源 | 默认全部拦住 |

**两个开关各管各的**。论文的数据显示商业应用经常"开明文 + 开 MCP"；
本工程的数据显示开源应用经常"关明文 + 开 MCP"——**机制相同，方向相反**。

## 2. 明文策略的四态判定

应用可以通过三种方式配置明文策略，判定优先级从高到低：

1. **网络安全配置（NSC）** —— 优先级最高，覆盖 manifest 属性；`domain-config` 可嵌套，子块继承父块
2. **manifest 的 `usesCleartextTraffic`** —— 宽松解析：只有 `false` / `FALSE` / `0` 算禁止，其余任何值（如 `trust`、`${占位符}`）都被当成允许
3. **都没写** —— 按 targetSdk 取平台默认值：≥ 28 禁止，< 28 允许
4. **特例**：targetSdk < 26 时，WebView 根本不读这个属性

由此得到四种状态：**全部允许 / 任一允许 / 全部禁止 / 无法判定**。

## 3. 混合内容策略的三种模式

| 常量 | 简写 | 本该做什么 |
|---|---|---|
| `MIXED_CONTENT_ALWAYS_ALLOW` | A | 全部放行 |
| `MIXED_CONTENT_NEVER_ALLOW` | N | 全部拦住（默认） |
| `MIXED_CONTENT_COMPATIBILITY_MODE` | C | 放行被动内容（图/音/视），拦住主动内容（脚本/iframe） |

## 4. 四条绕过通道

| 通道 | 机制 |
|---|---|
| `loadData()` | 产生不透明来源，MCP 完全不适用 |
| `loadDataWithBaseURL()` | 只有 base 是 `https` 才受 MCP 限制；`http`/`file`/`about`/空 都绕过 |
| `file://` | WebView 实测豁免混合内容限制 |
| 无协议 URL | WebView 默认按 HTTP 打开，浏览器会自动升级 |

---

# 三、场景

## 1. 公共 Wi-Fi 广告注入

用户连咖啡店 Wi-Fi，App 内 WebView 加载 HTTP 广告页；攻击者把广告脚本换成钓鱼页；
WebView 没有地址栏，用户看不出；如果 App 还开了 JS 桥，攻击者能调原生方法。

## 2. 广告 SDK 强制要求明文

论文访谈中，开发者普遍表示"几乎所有广告网络都希望你这样配置"；
Appodeal 文档确实要求允许所有明文；Fyber 的 "Secure Only Mode" 默认关闭。
**商业应用大量开明文，不是开发者疏忽，是生态驱动。**

## 3. 论文中的四个真实案例

| 案例 | 安装量 | 攻击链 |
|---|---|---|
| MapFactor | 1000 万+ | HTTP 顶层广告页 → MitM 替换 → 钓鱼 |
| V3 Mobile Plus | 5000 万+ | HTTPS 主页面 + HTTP 弹窗图片 + C 模式 → 假"设备验证" |
| 11st | 1000 万+ | HTTP 登录页 → 替换 → 调 6 个高权限 JS 桥 |
| GLOBE Observer | 10 万+ | Cordova + `file://` + HTTP 脚本 + universal file access → 摄像头权限 |

---

# 四、项目结构

两条线并行，各自独立可跑：

## 静态线

```
fetch_apks_curl.py    抓 285 个 F-Droid APK
        ↓
static_scan.py        androguard 解析 Manifest / NSC / DEX
        ↓
aggregate_paper.py    classify_policy() 四态判定 + 能力暴露统计
        ↓
per_app.jsonl / summary_paper.json / 三张图 / 29 个回归测试
```

## 动态线

```
testbed/server/app.py   双协议测试台（8080 HTTP / 8443 HTTPS）
        ↓
testbed/app (探针 APK)  adb 参数控制 MCP 档位 + 加载方式
        ↓
dyn/top_level_matrix.py 18 格矩阵（6 加载方式 × 3 模式）
        ↓
top_level_full.csv / logcat 日志
```

## 目录

```
webview-http-repro/
├── analysis/                     静态分析层（论文 §4.2 / §5）
│   ├── fetch_apks_curl.py        语料抓取（curl 后端）
│   ├── static_scan.py            单 APK 扫描：manifest / NSC / DEX
│   ├── aggregate_paper.py        按论文口径的四态判定
│   ├── https_probe.py            HTTPS 升级可行性探活
│   └── plot_policy_mcp_cross.py  明文策略 × MCP 设置交叉图
├── dyn/                          动态分析层（论文 §3 / §4.3）
│   ├── top_level_matrix.py       顶层加载路径矩阵（6 × 3 = 18 格）
│   ├── run_matrix.py             混合内容矩阵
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
├── tests/                        29 个回归测试
├── corpus/                       语料（APK 不入库，仅 meta.csv）
├── results/                      产物
│   ├── per_app.jsonl             285 条逐应用扫描记录
│   ├── summary_paper.json        按论文口径汇总 + 逐应用判定明细
│   ├── top_level_full.csv        18 格矩阵结果
│   ├── https_probe.json          HTTPS 探活结果
│   ├── figures/                  有效图表
│   └── _deprecated/              早期作废数据（含作废原因）
├── docs/                         报告
│   ├── 原理速查.md
│   ├── E2_静态分析报告.md
│   ├── E1_行为矩阵进展与阻塞.md
│   ├── E8_HTTPS探活限制说明.md
│   └── 独立复审报告.md
└── legacy/                       已废弃的实现（不用于产出结论）
```

---

# 五、复现方式

## 静态复现

1. **抓取**：`fetch_apks_curl.py` 从清华 F-Droid 镜像抓 285 个 APK
   （镜像站会中断 Python `requests` 的 TLS 握手，所以改用 curl 后端）
2. **扫描**：`static_scan.py` 用 androguard 解析 Manifest、NSC、DEX
   - 字节码里找 WebView API 调用，并往前回溯常量参数
   - 参数解析分三种结果：`ok`（解析出常量）、`absent`（回溯范围内没有常量）、`unparsed`（寄存器没解析出来）
3. **判定**：`aggregate_paper.py` 的 `classify_policy()` 走四步优先级链
   - NSC（递归 `domain-config`）→ targetSdk < 26 特例 → Manifest 宽松解析 → 默认值
4. **产物**：`per_app.jsonl`（285 行）、`summary_paper.json`、三张图、29 个回归测试

## 动态复现

1. 启动模拟器：`webview_lab`（API 35 / x86_64 / WebView 124）
2. 装 CA：`adb push ca.crt /system/etc/security/cacerts/<hash>.0`
3. 启动双协议测试台：`testbed/server/app.py`，8080 HTTP / 8443 HTTPS
4. 装探针 APK：`adb install -r -g build/app/app.apk`
5. 跑 18 格矩阵：`python dyn/top_level_matrix.py --wait 6 --variant clean`
6. 证据：服务器日志 + `logcat` + `top_level_full.csv`

## 证据链

- **静态**：`per_app.jsonl` 的 `reason` 字段说明每个应用为什么被分到这一档
- **动态**：服务器日志证明请求走了哪个协议；`logcat` 证明 WebView 自己打印 "blocked"
- **交叉**：`fig_policy_mcp_cross.png` 显示 12/12

## 为什么要用 clean 变体

探针 App 有两个变体：`clean`（默认）只设 MCP 模式，其余保持平台默认；
`universal` 额外开启 `setAllowUniversalAccessFromFileURLs`。
后者是混合内容实验的混淆变量——**18 格矩阵用 clean 变体跑**，排除了这个干扰。

---

# 六、复现结果

## 1. 静态四态（N=285）

| 状态 | 本次 | 论文（N=189,280） |
|---|---|---|
| 全部允许 | **33（11.58%）** | 33.74% |
| 全部禁止 | **251（88.07%）** | 55.60% |
| 无法判定 | 1（0.35%） | — |

## 2. 原因拆分（最关键）

| 原因 | 应用数 | 占比 |
|---|---|---|
| targetSdk ≥ 28 且属性缺失 → 默认禁止 | 239 | 83.9% |
| 显式 `usesCleartextTraffic=true` | 18 | 6.3% |
| 显式 `false` / `0` | 12 | 4.2% |
| targetSdk < 28 且缺失 → 默认允许 | 8 | 2.8% |
| targetSdk < 26 → WebView 豁免 | 7 | 2.5% |
| NSC 无法解析 | 1 | 0.35% |

**83.9% 的应用从来没碰过明文配置**，不是它们主动安全，是 Android 默认值安全。

## 3. 与论文差异归因

- **样本源不同**：Google Play（商业，广告 SDK 驱动）vs F-Droid（开源，无广告驱动）
- **NSC 使用率**：论文 50.30% vs 我们 0.35%
- **判定逻辑逐条对齐**，方向一致，**绝对值不可比**

## 4. 动态：18 格矩阵（6 加载路径 × 3 模式）

**顶层导航完全吻合**：WebView 对 HTTP URL 和无协议 URL 都走明文，不会自动升级到 HTTPS。

**混合内容不吻合**：A/N/C 三模式行为完全一致，`setMixedContentMode` 在当前环境
（WebView 124 / x86_64 AOSP 镜像）**不生效**。

排除的 6 个干扰项：

| 可能原因 | 验证方式 | 结果 |
|---|---|---|
| `debug-overrides` 影响 | 移除该段后重测 | 仍拦截 |
| targetSdk 影响 | 降到 28 后重测 | 仍拦截 |
| 全局命令行覆盖 | `dumpsys webviewupdate` 检查 | 无覆盖 |
| universal file access 污染 | 改用 clean 变体 | 仍拦截 |
| 网络 / 证书问题 | 对照：HTTPS 页面 + HTTPS 资源 | 正常加载 |
| 明文策略问题 | 对照：HTTP 页面 + HTTP 资源 | 正常加载 |

**证据**：`logcat` 打印 "Mixed Content has been blocked" + 服务器零命中。

## 5. 反向发现

- 12 个主动放宽 MCP 的应用，**100% 落在"禁止全部明文"组**
- 论文是"开明文 + 开 MCP"，我们是"关明文 + 开 MCP"
- **机制相同，方向相反**，反证"两个开关独立"

## 6. 未完成的部分

| 项 | 原因 |
|---|---|
| 66.13% 无法计算 | 静态只能恢复 8 个字符串常量 URL，其中 `http://` 只有 2 个还是本地地址 |
| MCP 行为不吻合 | WebView 124 环境差异，排除六干扰项后仍无法定位，如实标注 |
| 库归属未实现 | — |

## 7. 结论

判定逻辑和论文对齐，方向一致；绝对值不可比，根因是样本生态不同。
动态顶层导航完全复现；混合内容在本环境失效，已排除六个干扰项。
12/12 反向发现从反面印证了论文的核心论点：**两个开关独立，WebView 两个都不替开发者兜底。**

---

# 七、复现边界

| 项 | 论文 | 本工程 | 原因 |
|---|---|---|---|
| 样本源 | Google Play | F-Droid | Google Play / APKPure 不可达；作者数据集需私有 SSH 密钥；Zenodo 返回 403 |
| 样本量 | 189,779 | 285 | 同上 |
| 动态插桩 | 自编译 Chromium WebView | 未使用 | 插桩 APK 在 Git LFS，本机 `git lfs fetch` 卡死（0 字节） |
| WebView 版本 | 142 | 124（AOSP 自带） | 142 的 APK 同样在 LFS |
| 字节码分析 | Soot（跨方法方法参数解析） | androguard（逐指令回溯） | 无法恢复非常量参数 |

---

# 八、环境适配：为什么改用 curl 而非 requests

本机环境中，镜像站（`mirrors.tuna.tsinghua.edu.cn`）会**中断 Python `requests`/`urllib3`
的 TLS 握手**（`SSL: UNEXPECTED_EOF_WHILE_READING`），但同一 URL 用 `curl.exe` 正常。

因此 [`analysis/fetch_apks_curl.py`](analysis/fetch_apks_curl.py) 通过 `subprocess` 调用
curl，保留 SHA-256 校验、断点续传与重试，10 线程并发。

---

# 九、快速开始

## 依赖

| 项 | 版本 |
|---|---|
| Android SDK | 需 `ANDROID_HOME`，含 `build-tools/35.0.0`、`platforms/android-35`、`platform-tools` |
| JDK | 17（`JAVA_HOME`） |
| Python | ≥ 3.10，见 [`requirements.txt`](requirements.txt) |
| 模拟器 | `webview_lab`（API 35 / x86_64 / google_apis） |

## 静态分析

```bash
python analysis/fetch_apks_curl.py --limit 100 --workers 10
python analysis/static_scan.py
python analysis/aggregate_paper.py
python analysis/plot_policy_mcp_cross.py
python -m unittest discover -s tests -q
```

## 动态矩阵

```bash
# 1) 模拟器必须以 -writable-system 启动，否则无法挂载 CA
emulator -avd webview_lab -writable-system -no-snapshot -no-audio -gpu swiftshader_indirect

# 2) root + remount + 装 CA（脚本会自动算 subject_hash_old）
pwsh scripts/setup_env.ps1 -SkipBoot

# 3) 起测试台、构建并安装探针 App
python testbed/server/app.py &
pwsh scripts/build_apk.ps1 -Project testbed/app
adb install -r -g build/app/app.apk

# 4) 跑 18 格矩阵
python dyn/top_level_matrix.py --wait 6 --variant clean
```

---

# 十、复现过程中发现的两个真实 bug

## 1. `<debug-overrides>` 会吞掉所有明文请求

`<network-security-config>` 中的 `<debug-overrides>` 段**不继承** `<base-config>` 的
`cleartextTrafficPermitted`，而是回退到 targetSdk 默认值。对 `debuggable="true"` 的
debug 包，`debug-overrides` 才是实际生效的那一段 —— 因此只写 `base-config` 时，
**所有 `http://` 请求在任何代码执行前就被 NetworkSecurityPolicy 拒绝**。

修复见 [`testbed/app/res/xml/network_security_config.xml`](testbed/app/res/xml/network_security_config.xml)：
在 `debug-overrides` 上显式声明 `cleartextTrafficPermitted="true"`。

这与论文 §7.4.2「开发者用 debug 配置方便本地开发、忘了从发布版移除」是同一个陷阱，
我们在搭建测试台时真实踩到，从实践角度印证了该论点。

## 2. 明文策略聚合口径错误

初版 `aggregate.py` 用 `uses_cleartext is True` 直接判定"允许全部明文"，忽略了：

- targetSdk < 26 时 WebView **不读取** `usesCleartextTraffic` 属性
- targetSdk ≥ 28 且属性缺失时，平台默认**禁止**明文
- Network Security Config **覆盖** manifest 属性
- 属性解析宽松：`FALSE` / `0` 被识别，其余任何值（如 `trust`）都被当成 `true`

修正实现见 [`analysis/aggregate_paper.py`](analysis/aggregate_paper.py)（`classify_policy()`）。

---

# 十一、伦理边界

- APK 仅用于本地静态分析，**不再分发**；`corpus/apks/` 已在 `.gitignore` 中排除。
- 攻击演示只针对本工程自建的 `victim` 应用，**不针对任何线上应用**。
- 不登录真实账号，不采集任何个人数据。
- HTTPS 探活只发起**一次** `GET https://<host>/` 的 origin 级可达性检查，不重复请求、不探测路径。
