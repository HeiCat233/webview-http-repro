# Android APK 分析知识清单

> 为这份复现计划整理的 Android APK 分析入门知识：从文件结构、工具链，
> 到本项目用到的每一个 API 和概念。**读完这一份就能看懂 `analysis/` 和
> `dyn/` 下面所有代码在做什么。**

---

## 一、APK 是什么：一个 zip 包

APK 本质是一个 ZIP 压缩包（`zipfile.ZipFile` 就能直接读）。解压后长这样：

```
app.apk
├── AndroidManifest.xml         ← 应用清单（二进制 AXML，不是纯文本！）
├── classes.dex                 ← 字节码（可能多个：classes2.dex…）
├── resources.arsc              ← 资源字符串表（二进制）
├── res/
│   ├── xml/                    ← 各类 XML 配置（含 network_security_config）
│   ├── layout/  drawable/  ...  ← 资源
├── assets/                     ← 原始文件（不受 aapt 处理，原样打包）
├── lib/
│   └── arm64-v8a/  x86_64/     ← .so 原生库，按 ABI 分目录
└── META-INF/                   ← 签名信息
```

### 两个「不是纯文本」的文件

| 文件 | 格式 | 怎么读 |
|---|---|---|
| `AndroidManifest.xml` | **AXML**（Android 二进制 XML） | androguard 的 `AXMLPrinter` 能还原成 XML 树 |
| `resources.arsc` | 资源索引表（字符串池） | 一般用 aapt2 dump 或 androguard |

> **关键坑**：直接用 `zipfile.read("AndroidManifest.xml")` 拿到的是二进制，
> 不是文本。要先过 `AXMLPrinter(...).get_xml_obj()` 才拿到 XML 元素树。

---

## 二、AndroidManifest.xml 里的关键字段

这份复现只关心这些：

### `<manifest>` 上的

| 属性 | 含义 | 本项目用法 |
|---|---|---|
| `package=` | 包名 | 用于识别应用 |
| `android:versionCode` / `versionName` | 版本 | 记录 |

### `<uses-sdk>` 上的

| 属性 | 含义 |
|---|---|
| `android:minSdkVersion` | 最低支持的 Android 版本 |
| **`android:targetSdkVersion`** | **目标版本**——这决定了系统的默认策略（**本项目四态判定的第 4 步**） |

> **为什么 targetSdk 重要**：Android 9（API 28）起默认禁止明文。
> 所以「没写明文配置的应用」要看它的 targetSdk 才知道默认值：
> `≥ 28` → 默认禁止；`< 28` → 默认允许。

### `<application>` 上的

| 属性 | 含义 | 本项目用途 |
|---|---|---|
| **`android:usesCleartextTraffic`** | 允不允许明文 | 四态判定的第 3 步（宽松解析） |
| **`android:networkSecurityConfig`** | 指向 `@xml/xxx` | 有它就以它为准（第 1 步） |
| `android:debuggable` | 是否 debug 包 | `<debug-overrides>` 是否生效 |

### `<intent-filter>` 里的（本项目没细用，但要知道）

- `android.intent.action.MAIN` + `android.intent.category.LAUNCHER` → 应用入口

---

## 三、字节码：DEX 与 smali

### DEX 是什么

`classes.dex` 是 Android 的**虚拟机字节码**（Dalvik Executable）。
可以在里面找到：**类、方法、字段、以及每条字节码指令**。

### 一条指令长什么样

```
invoke-virtual {v1}, Landroid/webkit/WebSettings;->setMixedContentMode(I)V
```

拆开看：

| 部分 | 含义 |
|---|---|
| `invoke-virtual` | **指令类型**（调用虚方法） |
| `{v1}` | **寄存器**（相当于参数） |
| `Landroid/webkit/WebSettings;` | 方法所属类（`L...;` 是 Java 类名的 DEX 写法） |
| `->setMixedContentMode` | 方法名 |
| `(I)V` | **方法签名**——`(I)` 一个 int 参数，`V` 返回 void |

> **记住这个格式**：`Landroid/webkit/...;->api(签名)`。
> 本项目的整个静态扫描，就是在这个字符串上做子串匹配。

### 常见指令类型

| 指令 | 做什么 | 本项目用途 |
|---|---|---|
| `const-string` | 把字符串常量放进寄存器 | **回溯常量**（找 loadUrl 的 URL） |
| `const/4` `const/16` `const` | 把整型常量放进寄存器 | **回溯常量**（找 setMixedContentMode 的 0/1/2） |
| `move-object` / `move` | 寄存器之间赋值 | 跟着 move 链继续往前追 |
| `invoke-virtual` / `invoke-static` / `invoke-interface` | 调用方法 | 找 WebView API 调用点 |
| `invoke-virtual/range` | 用 `{v0 .. v3}` 寄存器区间的调用 | 本项目 `_invoke_registers` 要处理这种 |

### 方法签名的 `(I)V` 列表示法

| 符号 | 类型 |
|---|---|
| `I` | int |
| `Z` | boolean |
| `Ljava/lang/String;` | String |
| `V` | void |

---

## 四、本项目的核心：从字节码里「回溯常量」

### 要解决什么问题

看到这样一段字节码：

```
const/4      v0, 2                       ← 把 2 放进 v0
invoke-virtual {v1, v0}, ...->setMixedContentMode(I)V
```

想要知道「`setMixedContentMode` 到底传了什么参数」→ 就要**往回找**：

1. 先看 invoke 这一行的寄存器：`{v1, v0}`。第 0 个是这个类的 `this`，第 1 个才是参数 → 参数在 `v0`
2. 往上扫，找最后一条「给 `v0` 赋值的常量指令」→ 找到 `const/4 v0, 2`
3. 2 → `MCP_NAMES[2]` → `C`（COMPATIBILITY_MODE）

**这就是 `_arg_reg()` + `_const_before()` 在做的事。**

### 回溯的三种结果

| 状态 | 含义 |
|---|---|
| `ok` | 找到了常量 |
| `absent` | 寄存器找到了，但回溯范围内没有常量（参数是变量，静态恢复不了） |
| `unparsed` | 连寄存器都没解析出来 |

> **为什么要分 `absent` 和 `unparsed`**：absent 是「静态分析本就做不到」，
> unparsed 是「我们的代码有 bug」。混在一起会误报。

### 寄存器有三种写法（本项目 `_invoke_registers` 要处理）

| 形式 | 例子 |
|---|---|
| 普通 | `v1, v0, Landroid/...` |
| 花括号 | `{v0, v1}, Landroid/...` |
| 区间 | `{v0 .. v3}, Landroid/...` |

还有 `p` 寄存器（`p1, p2`）。

---

## 五、网络安全配置（NSC）

### 文件长什么样

`res/xml/network_security_config.xml`：

```xml
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>...</trust-anchors>
    </base-config>
    <domain-config cleartextTrafficPermitted="false">
        <domain>example.com</domain>
    </domain-config>
</network-security-config>
```

### 优先级

```
有 NSC → 以 NSC 为准（完全覆盖 manifest 的 usesCleartextTraffic）
没有 NSC → 看 manifest 的 usesCleartextTraffic
都没有 → 看 targetSdk 的默认值
```

### 两个关键坑（本项目的两个 bug 就从这里来）

**坑 1：属性读取要带命名空间**

```python
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
el.get(ANDROID_NS + "cleartextTrafficPermitted")   # ← 带前缀才拿得到
```

但有的 APK 的 NSC 里这个属性**没有前缀**（裸 `cleartextTrafficPermitted`）——
我们的 `_attr()` 只试带前缀的 key → 拿不到 → 招致「无法判定」。
**（285 个里只有 1 个这样的：`de.schildbach.wallet_test`）**

**坑 2：`<debug-overrides>` 不继承 `<base-config>`**

`<debug-overrides>` 段存在时，平台按它来判断 → 它没写 `cleartextTrafficPermitted`
就回退到 targetSdk 默认值（≥28 禁止）→ 就算 base-config 写了 true 也不生效。
**本项目搭测试台时踩过这个坑。**

### `domain-config` 可以嵌套

子块没写开关时会**继承父块** → 解析要递归。

---

## 六、本项目用到的 Android WebView API

| API | 作用 | 对应什么 |
|---|---|---|
| `setMixedContentMode(int)` | 设混合内容策略：0=ALWAYS_ALLOW(A) / 1=NEVER_ALLOW(N) / 2=COMPATIBILITY(C) | **论文表 1 的核心变量** |
| `loadUrl(String)` | 加载网址 | 测顶层导航 |
| `loadData(String, ...)` | 内联 HTML，**不透明来源** | 四条绕过通道之一 |
| `loadDataWithBaseURL(base, ...)` | 内联 HTML + 指定基准地址 | 四条绕过通道之一；**只有 https 打底才受 MCP 限制** |
| `addJavascriptInterface(obj, name)` | **JS 桥**——把 Java 对象暴露给网页 | 论文说的"应用接管" |
| `setAllowUniversalAccessFromFileURLs(bool)` | 允许 `file://` 跨**任意**来源 | 论文说的"file:// 豁免" |
| `setAllowFileAccessFromFileURLs(bool)` | 允许 `file://` 访问其它文件 | 同上（较弱） |
| `setJavaScriptEnabled(bool)` | 是否允许 JS | 能力暴露统计（82.35% / 36.47%） |

### 混合内容（Mixed Content）的概念

HTTPS 页面里引用了 HTTP 子资源 → 叫**混合内容**。

| 类型 | 例子 | 浏览器行为 |
|---|---|---|
| 被动（upgradable） | img / audio / video | 自动升级到 HTTPS |
| 主动（blockable） | script / iframe / css | 直接阻止 |

WebView 的三种模式（`setMixedContentMode` 的整数常量）：

| int | 常量 | 简写 | 本该做什么 |
|---:|---|---|---|
| 0 | `MIXED_CONTENT_ALWAYS_ALLOW` | **A** | 全部放行 |
| 1 | `MIXED_CONTENT_NEVER_ALLOW` | **N** | 全部拦（默认） |
| 2 | `MIXED_CONTENT_COMPATIBILITY_MODE` | **C** | 放行被动、拦主动 |

---

## 七、明文流量四态判定（本项目的核心算法）

### 四态

| 状态 | 定义 |
|---|---|
| 全部允许 | 所有域名都能走明文 |
| 任一允许 | 至少一个域名可以（白名单/黑名单） |
| 全部禁止 | 全部走 HTTPS |
| 无法判定 | 判断不了 |

### 判定优先级链（`aggregate_paper.py` L150 `classify_policy()`）

```
1. 有网络安全配置（NSC） → 以它为准
     ├ base-config = true          → 全部允许
     ├ base-config = false 且没有放行域名 → 全部禁止
     └ 有 domain-config 放行        → 任一允许
2. targetSdk < 26 → WebView 根本不读这个属性 → 全部允许
3. manifest 的 usesCleartextTraffic（宽松解析）
     · 只有 false / FALSE / 0 算禁止
     · 其他任何值（trust、${占位符}）都算允许
4. 都没写 → 按 targetSdk 默认值（≥28 禁止，<28 允许）
```

### 「宽松解析」是什么意思

Android 的属性解析器**只认字面 `false`**：

| 开发者写的 | 平台理解 |
|---|---|
| `false` / `FALSE` / `0` | ❌ 禁止 |
| `trust`（写错） | ✅ **允许**（因为不是 false） |
| `${placeholder}`（没替换） | ✅ **允许** |

论文统计了 42 个应用是这种「配置问题」；本语料里**没有一例**。

---

## 八、双协议测试台（动态线）

### 为什么要自己搭一个

要测「WebView 会不会自动升级 HTTPS」，必须**有一个同时支持两种协议的网站**，
并且**能区分客户端实际走了哪个**。

### 做法：同一地址，两个端口

| 端口 | 协议 | 作用 |
|---|---|---|
| 8080 | HTTP | 明文 |
| 8443 | HTTPS（自签 CA） | 加密 |

同一路径在两个端口返回**不同内容** → 一眼看出客户端走了哪条。
**服务器记日志** —— 这就是判定的「真相来源」。

### 模拟器里怎么访问宿主机

| 地址 | 含义 |
|---|---|
| `10.0.2.2` | 模拟器里访问宿主机的特殊 IP |
| `127.0.0.1` | 宿主机本地（控制面用） |

### 自签 CA 怎么装

1. `make_cert.py` 生成本地 CA（生成 ca.crt）
2. 把 ca.crt 推到模拟器系统证书库：`/system/etc/security/cacerts/<hash>.0`
   **文件名必须是 `subject_hash` 的前 8 位**（openssl `-subject_hash_old` 或 md5(subject)[:8]）
3. `adb root` + `adb remount` 才能写 `/system`

### `adb` 常用命令

| 命令 | 作用 |
|---|---|
| `adb shell am start -n <包名>/.<Activity> -e <key> <value>` | 带参数启动 Activity |
| `adb shell am force-stop <包名>` | 杀进程 |
| `adb logcat -d -s WVPROBE:I` | 读日志（`-s` 只看某个 tag） |
| `adb shell dumpsys webviewupdate` | 看当前 WebView 版本 |
| `adb root` / `adb remount` | 提权 + 挂载可写 |

### 探针 App 怎么接收参数

`am start -e key value` → 在 `onCreate` 里 `getIntent().getStringExtra("key")` 就能拿到。
（本项目用它传 `mode` / `load` / `url` / `probe` / `cid` / `variant`）

---

## 九、本项目目录 ↔ 知识点的对应表

| 文件 | 用到了上面的什么 |
|---|---|
| `analysis/static_scan.py` | AXML 解析、NSC 解析、DEX 指令匹配、寄存器回溯 |
| `analysis/aggregate_paper.py` | 四态判定优先级链、宽松解析 |
| `analysis/fetch_apks_curl.py` | 从 F-Droid 镜像抓 APK |
| `dyn/top_level_matrix.py` | 18 格矩阵、adb 驱动、日志判定 |
| `dyn/run_matrix.py` | 混合内容矩阵（108/180 格） |
| `testbed/server/app.py` | 双协议服务器（8080/8443） |
| `testbed/app/.../MainActivity.java` | 探针 App：设 MCP、loadUrl、JS 桥 |
| `testbed/server/make_cert.py` | 自签 CA + 服务器证书 |
| `scripts/build_apk.ps1` | aapt2 → javac → d8 → zipalign → apksigner |

---

## 十、常用工具

| 工具 | 用途 | 本项目是否用 |
|---|---|---|
| **androguard** | Python 库：读 APK、解 AXML、解 DEX | ✅ 全用 |
| **aapt2** | 编译/反编译资源 | ✅ 在 build_apk.ps1 |
| **jadx** | 反编译成 Java 源码 | 未用（论文用的是 Soot） |
| **apktool** | 反编译资源 | 未用 |
| **adb** | 设备控制 | ✅ 动态线 |
| **模拟器** | WebView 运行环境 | ✅ webview_lab |

---

## 十一、名词对照

| 中文 | 英文 | 一句话 |
|---|---|---|
| 明文流量 | cleartext traffic | 未加密的 HTTP |
| 混合内容 | mixed content | HTTPS 页面里的 HTTP 资源 |
| 网络安全配置 | Network Security Config (NSC) | 优先级最高的明文策略 |
| 目标版本 | targetSdk | 决定系统默认策略的那个版本号 |
| 不透明来源 | opaque origin | `loadData()` 加载出来的内容，没有来源，MCP 不适用 |
| JS 桥 | javascript interface / bridge | `addJavascriptInterface` 暴露的原生对象 |
| 中间人攻击 | MitM | 攻击者站在客户端与服务器之间 |
| 作用域 | FQCN | 全限定类名（`android.webkit.WebView`） |
| 寄存器 | register | DEX 指令里的操作数容器 |
| 字节码 | DEX / bytecode | Android 虚拟机的指令集 |

---

## 十二、一句话记住这个领域

> **APK 是一个 zip 包，里面有两个「二进制 XML」和一个「字节码文件」。
> 这份复现的工作就是：把 zip 打开，解出 AXML 看配置，扫 DEX 找 API 调用、
> 回溯它的常量参数，再在真机/模拟器上跑起来看它实际行为。**
