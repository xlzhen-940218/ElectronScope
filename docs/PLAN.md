# Electron 应用盘点工具 —— 全套方案书

> 项目代号：**ElectronScope**
> 技术栈：Rust + Tauri 2.x（前端 React + TypeScript + Vite）
> 目标平台：Windows（主）/ macOS / Linux
> 文档定位：给执行者（AI 或人）的完整实施依据，不含实现代码。

---

## 0. 一句话定义

一款**只读**的桌面工具：扫描本机，找出所有基于 Electron 的应用，给出应用版本 / Electron 版本 / Chromium 版本 / 架构 / 磁盘占用，并按"Electron 版本是否过时、是否命中已知漏洞"做风险评级，支持导出报告，并可选用用户自带的 AI API Key 搜索非 Electron（或更轻量）的替代品。

---

## 1. 范围与边界

### 1.1 In Scope

| 能力 | 说明 |
|---|---|
| 应用枚举 | 注册表 / MSIX / 文件系统 / `.app` 包 / `.desktop` / 包管理器 |
| Electron 判定 | 多证据链 + 置信度，不做"看起来像就是"的猜测 |
| 版本提取 | 应用版本、Electron 版本、Chromium 版本、Node 版本（推导）、CPU 架构 |
| 风险评估 | 生命周期 + 已知漏洞 + 陈旧度，离线可跑，风险库可更新 |
| 报告导出 | JSON / CSV / HTML（单文件自包含） |
| AI 替代品 | 用户自配 OpenAI 兼容端点 + Key，存系统凭据库 |
| 详情与定位 | 在文件管理器中显示、打开卸载入口（仅跳转，不代执行） |

### 1.2 Out of Scope（明确不做）

- **不卸载、不修改、不删除**任何应用或文件；不写注册表。
- **不启动/执行**被扫描的应用（只读文件元数据与字节）。
- **不默认联网**；除用户显式点击"更新风险库"和"AI 搜索"外，全部离线。
- 不做内存占用/性能监控（只做静态盘点）。
- 不做企业批量集中管理（单机工具）。

### 1.3 关键非目标提醒（给执行者）

**Chromium 系浏览器不是 Electron。** Chrome / Edge / Brave / Chromium / Vivaldi / Opera / Yandex 同样带 `ffmpeg.dll`、`libEGL.dll`、`icudtl.dat`、`*.pak`、`locales/`。判定逻辑必须以 `app.asar` / `Electron Framework.framework` / 二进制内 `Electron/x.y.z` 为强证据，并对已知浏览器名单做显式排除。否则第一版必然误报。

---

## 2. 总体架构

```
┌───────────────────────────────────────────────────────────┐
│  前端 (React + TS + Vite)                                  │
│  概览 / 列表 / 风险 / AI 面板 / 设置 / 扫描进度            │
└───────────────▲───────────────────────────┬───────────────┘
                │ invoke() / event          │
┌───────────────┴───────────────────────────▼───────────────┐
│  Tauri Command 层 (commands/*.rs)                         │
│  start_scan / list_apps / assess_risk / export / ai / cfg │
└───────────────▲───────────────────────────┬───────────────┘
                │                           │
┌───────────────┴──────────┐  ┌─────────────▼───────────────┐
│  Scan Engine             │  │  Services                    │
│  ├ collectors/win|mac|lnx│  │  ├ RiskService（离线风险库） │
│  ├ detector（证据+打分） │  │  ├ ReportService（导出）     │
│  ├ versioner（版本提取） │  │  ├ AiService（reqwest+keyring）│
│  ├ deduper（合并去重）   │  │  ├ SettingsService           │
│  └ cache（增量/秒开）    │  │  └ VulnDbUpdater（签名校验） │
└──────────────────────────┘  └─────────────────────────────┘
```

### 2.1 分层职责

- **collector**：只负责"列出候选应用及其安装位置"，不做 Electron 判定。
- **detector**：对候选目录做证据采集，输出 `Evidence[]` 与置信度。
- **versioner**：从二进制 / plist / asar / 注册表提取版本三元组（应用、Electron、Chromium）。
- **deduper**：按规范化主可执行路径合并多来源记录。
- **risk**：纯函数，输入应用记录 + 风险库，输出评分与漏洞明细。
- **service**：与外部交互（文件对话框、HTTP、凭据库），不碰扫描逻辑。

**约束**：detector / versioner / risk 必须是**纯函数 + 无 I/O 副作用之外的行为**，便于用 fixture 目录做单测。

---

## 3. 技术选型

| 层 | 选型 | 备注 |
|---|---|---|
| 桌面框架 | Tauri 2.x（最新稳定） | 用 v2 的 `Emitter` 事件模型与 capabilities 权限清单 |
| 前端 | React 18+ / TypeScript / Vite | 组件库建议 shadcn/ui + Tailwind；虚拟列表用 TanStack Virtual |
| 异步 | tokio | 扫描用 rayon 并行 + tokio 编排 |
| 文件遍历 | walkdir + 自定义剪枝 | 必须支持深度上限、跳过符号链接/重解析点 |
| 二进制解析 | object 或 goblin | 读 PE / Mach-O / ELF 头与架构 |
| 字符串扫描 | memchr + regex（或 memmap2 + 流式） | 大文件必须分块，不能整文件读入内存 |
| Windows | winreg + windows crate | MSIX 用 `Windows.Management.Deployment` |
| macOS | plist crate | 读 `Info.plist` |
| 存储 | serde_json + rusqlite（P1） | SQLite 仅用于扫描缓存 |
| 凭据 | keyring crate | Win Credential Manager / macOS Keychain / Secret Service |
| HTTP | reqwest（rustls，不依赖系统 OpenSSL） | 仅用于 AI 与风险库更新 |
| 报告 | 手写 HTML 模板 / askama | HTML 必须单文件自包含（内联 CSS，无外链） |
| 日志 | tracing + tracing-subscriber | 落盘到应用数据目录，带轮转 |
| 错误 | thiserror + anyhow | 对前端只暴露可读字符串 |

**版本要求**：Rust stable；Node 20 LTS（仅构建前端）。

---

## 4. 仓库结构

```
electron-scope/
├─ src/                        # 前端
│  ├─ pages/                   # Overview / Apps / Risk / AiPanel / Settings
│  ├─ components/              # AppTable / EvidenceDrawer / RiskBadge / ScanProgress
│  ├─ lib/                     # invoke 封装、类型、格式化、i18n
│  └─ styles/
├─ src-tauri/
│  ├─ src/
│  │  ├─ main.rs / lib.rs
│  │  ├─ commands/             # tauri 命令（薄层）
│  │  ├─ model/                # 数据结构（serde，前后端契约）
│  │  ├─ scan/
│  │  │  ├─ mod.rs             # 编排、取消令牌、进度
│  │  │  ├─ collectors/        # windows.rs / macos.rs / linux.rs
│  │  │  ├─ detector.rs        # 证据采集 + 打分
│  │  │  ├─ versioner.rs       # asar.rs / binary.rs / plist.rs / pe.rs
│  │  │  ├─ deduper.rs
│  │  │  └─ cache.rs
│  │  ├─ risk/                 # 评分模型 + 内置风险库
│  │  ├─ report/               # json.rs / csv.rs / html.rs
│  │  ├─ ai/                   # 客户端、提示词、解析
│  │  ├─ settings.rs
│  │  └─ error.rs
│  ├─ capabilities/            # Tauri 权限清单（最小权限）
│  ├─ resources/
│  │  └─ riskdb/               # electron-releases.json / vulns.json / manifest.json
│  └─ tauri.conf.json
├─ tests/
│  ├─ fixtures/                # 伪造的 Electron 应用目录树（关键）
│  └─ integration/
├─ scripts/                    # 生成风险库、更新签名
└─ docs/
   ├─ PLAN.md（本文件）
   ├─ DETECTION.md             # 判定规则细则（执行时细化）
   └─ RISK_MODEL.md
```

---

## 5. 数据模型（前后端契约，serde camelCase）

```rust
pub struct AppRecord {
    pub id: String,                 // 稳定 ID（规范化主路径的哈希）
    pub name: String,
    pub publisher: Option<String>,
    pub platform: Platform,         // windows | macos | linux
    pub source: InstallSource,      // registry | msix | filesystem | appbundle | desktop | package | appimage
    pub install_dir: PathBuf,
    pub main_executable: Option<PathBuf>,
    pub app_version: Option<String>,
    pub electron_version: Option<String>,
    pub chromium_version: Option<String>,
    pub node_version: Option<String>,      // 由 Electron 版本推导
    pub arch: Option<Arch>,                // x64 | arm64 | ia32 | universal | unknown
    pub size_bytes: Option<u64>,
    pub install_date: Option<DateTime<Utc>>,
    pub last_modified: Option<DateTime<Utc>>,
    pub evidence: Vec<Evidence>,
    pub confidence: Confidence,            // confirmed | likely | unknown
    pub is_electron: bool,
    pub risk: Option<RiskAssessment>,
    pub notes: Vec<String>,                // 如"便携版"、"权限受限无法完整扫描"
}

pub struct Evidence {
    pub kind: EvidenceKind,   // AsarPresent | ElectronFramework | ElectronUaString | ElectronLicense
                              // | RuntimeLibs | NodeLib | PeResource | AppDirLayout | NameHeuristic
    pub weight: u8,           // 强 3 / 中 2 / 弱 1
    pub detail: String,       // 人可读，如 "resources/app.asar (12.4 MB)"
}

pub struct RiskAssessment {
    pub score: u8,                    // 0-100，越高越危险
    pub level: RiskLevel,             // critical | high | medium | low | unknown
    pub reasons: Vec<RiskReason>,     // 每条含 code / 标题 / 说明 / 证据
    pub vulns: Vec<VulnHit>,          // 命中漏洞（id / severity / summary / fixed_in）
    pub eol: bool,
    pub latest_stable: Option<String>,
    pub majors_behind: Option<u32>,
    pub data_version: String,         // 风险库版本，便于判断时效
}
```

---

## 6. 检测引擎设计

### 6.1 判定模型

**证据分级**

| 级别 | 权重 | 证据 |
|---|---|---|
| 强 | 3 | `resources/app.asar` 存在（Win/Linux）；`Contents/Resources/app.asar`（mac）；`Contents/Frameworks/Electron Framework.framework`（mac）；主二进制内匹配到 `Electron/\d+\.\d+\.\d+`；存在 `LICENSE.electron.txt` |
| 强 | 3 | `resources/app/` 目录 + 其内 `package.json`（**VS Code 走这条**，无 asar） |
| 中 | 2 | 同级存在 `ffmpeg.dll`/`libffmpeg.so`、`libEGL`、`libGLESv2`、`d3dcompiler_47.dll`、`vk_swiftshader`、`icudtl.dat`、`chrome_100_percent.pak`、`locales/*.pak`、`node.dll`/`libnode.so` 中 ≥3 项 |
| 中 | 2 | PE 资源 `ProductName`/`InternalName` 含 `Electron`；asar 内 `package.json` 的 `devDependencies.electron` |
| 弱 | 1 | 目录名 / 注册表 `DisplayName` 命中内置 Electron 应用名单；存在任意 `*.asar` |

**判定规则**

- `confirmed`：`is_electron = true`，且满足（≥1 强证据）或（≥3 中证据且无冲突）。
- `likely`：≥2 中证据，或 1 强证据被权限/裁剪干扰（如无法读取二进制）。
- `unknown`：证据不足 → **列表中默认隐藏**，可在"未确认"筛选中查看，绝不混入统计。
- **显式排除**：主可执行名命中已知浏览器名单（chrome/msedge/brave/chromium/vivaldi/opera/yandex/firefox/safari…）且无任何强证据 → `is_electron = false`。
- **`default_app.asar` 单独出现不算证据**（未打包的裸 Electron 运行时），需标记为"Electron 运行时，非应用"，默认排除。

### 6.2 Windows 采集器

1. **注册表 Uninstall**（4 个键）：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`、`HKLM\SOFTWARE\WOW6432Node\...`、`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`，读取 `DisplayName / DisplayVersion / Publisher / InstallLocation / UninstallString / InstallDate / EstimatedSize / DisplayIcon`。
2. **Squirrel 系**（Discord、Slack 旧版等）：`InstallLocation` 指向 `Update.exe`，实际载荷在同级 `app-<version>\`；取最新 `app-*` 目录作为 `install_dir`，注册表 `DisplayVersion` 作为应用版本。
3. **MSIX / AppX**：通过 `PackageManager.FindPackages` 拿 `InstallLocation`（通常在 `C:\Program Files\WindowsApps`，**普通用户无枚举权限**）。策略：能用包清单 + 可执行名判定就降级为 `likely`，并写 `notes: "WindowsApps 权限受限"`。PowerShell `Get-AppxPackage` 仅作兜底，子进程 10s 超时。
4. **文件系统补扫**（找绿色版/便携版）：默认根目录 `C:\Program Files`、`C:\Program Files (x86)`、`%LOCALAPPDATA%`、`%APPDATA%`，深度上限 5；命中 `resources/app.asar` 或 `resources/app/package.json` 即停止下钻。用户可在设置里追加自定义目录。
5. **剪枝**：跳过 `node_modules`（命中则标 `notes: "含开发依赖"` 并跳过）、`$Recycle.Bin`、`Windows`、`System Volume Information`、重解析点/符号链接。

### 6.3 macOS 采集器

1. 扫描 `/Applications`、`~/Applications`，可选外接卷。
2. 对每个 `*.app`：读 `Contents/Info.plist`（`CFBundleName / CFBundleIdentifier / CFBundleShortVersionString / CFBundleExecutable / LSMinimumSystemVersion`）。
3. 强证据：`Contents/Frameworks/Electron Framework.framework`；其 `Resources/Info.plist` 的 `CFBundleShortVersionString` 作为 Electron 版本候选（**实现时需实测确认该字段语义**）。
4. 架构：解析主可执行 Mach-O（fat 二进制 → `universal`）。
5. 权限：`/Applications` 下部分目录可能需要授权，无法读取时降级 `likely` + note。

### 6.4 Linux 采集器

1. `.desktop` 解析：`/usr/share/applications`、`~/.local/share/applications`、`/var/lib/flatpak/exports/share/applications`、`/var/lib/snapd/desktop/applications`；解析 `Exec`（去 env 前缀与参数）、`Icon`、`Name`、`X-Flatpak` / `X-SnapInstanceName`。
2. 由可执行路径回溯应用根目录，检查 `resources/app.asar` 与运行库特征。
3. 目录补扫：`/opt`、`/usr/lib`、`~/.local/share`、`/var/lib/flatpak/app`、`/snap`。
4. 包管理器富化（best-effort，全部带超时）：`dpkg -S <path>` / `rpm -qf` / `pacman -Qo` / `snap list` / `flatpak list`。
5. **AppImage**：不解包、不执行；按文件名 + 二进制字符串特征给 `likely`，note 说明"AppImage 未展开，版本可能不准"。

### 6.5 版本提取（优先级从高到低）

**应用版本**

1. Windows 注册表 `DisplayVersion`
2. macOS `CFBundleShortVersionString`
3. 主可执行版本资源（PE `VS_FIXEDFILEINFO` / Mach-O 无 → 跳过）
4. asar 内根 `package.json` 的 `version`（需要 asar 读取器，见下）
5. 目录名解析（Squirrel `app-1.0.9001`）

**Electron 版本**

1. 主二进制内正则 `Electron/(\d+\.\d+\.\d+)`（Electron 默认 UA 含此段）— **首选**
2. macOS `Electron Framework.framework` 的 Info.plist
3. `LICENSE.electron.txt` 同级 `version` 文件（裸 Electron 发行包自带，**实现时验证打包后是否保留**）
4. asar 内 `package.json` 的 `devDependencies.electron` / `node_modules/electron/package.json`
5. `Chrome/(\d+\.\d+\.\d+\.\d+)` → 查内置 `electron-releases` 表反查 Electron 版本（**只能给出候选区间，标 `likely`**）
6. 都没有 → `None`，UI 显示"未识别"，**不得编造**

**Chromium / Node 版本**：由 Electron 版本查内置映射表推导（表随风险库一起更新）；能从二进制直接读到 `Chrome/x.y.z.w` 时以实测为准。

**asar 读取器**：实现最小解析 —— 读取头部 pickle（4 个 uint32）+ JSON header，按路径定位条目偏移。**只读头部，不解压整包**；限制 header 大小（如 ≤ 16 MB）以防畸形文件。

### 6.6 大二进制扫描性能要求

- 用 `memmap2` 或分块 `read`（64 KB–1 MB 块）+ `memchr::memmem` 定位 `Electron/` 与 `Chrome/`，命中后再用小窗口正则提取版本。
- 单文件扫描上限（如 512 MB，超出则只扫前 256 MB + 后 64 MB，并在 note 中说明）。
- 扫描必须可取消（`CancellationToken`），每处理一个文件检查一次。

### 6.7 去重与合并

- 主键：`canonicalize(main_executable)`；无主可执行时用 `(normalize(name), normalize(publisher))`。
- 合并策略：同一主键的多来源记录合并为一条，`source` 取优先级最高者（registry > msix > appbundle > desktop > package > filesystem），字段用"非空覆盖空"，`evidence` 取并集。
- 同名多版本共存（Squirrel 多版本、flatpak 多 branch）**保留为多条**，用 `name + version` 区分。

### 6.8 进度、取消与缓存

- 事件：`scan://progress { phase, scanned, total, found }`、`scan://app-found { record }`、`scan://finished { summary }`、`scan://error`。
- 阶段划分：`枚举候选 → 证据判定 → 版本提取 → 去重合并 → 风险评估`，UI 显示当前阶段。
- 缓存（P1）：SQLite 存上次结果 + 各候选目录 mtime 指纹；启动时先用缓存渲染（秒开），后台增量刷新。

---

## 7. 风险评估模型

### 7.1 评分构成（0–100，越高越危险）

| 维度 | 满分 | 计算 |
|---|---|---|
| 生命周期 | 40 | Electron 主版本不在"官方支持的最新 3 个稳定主版本"内 → 40；差 1 个主版本 → 20；最新 → 0 |
| 已知漏洞 | 35 | 按命中漏洞的 CVSS 加权：min(35, Σ(severity_weight))；critical=12 / high=7 / medium=3 / low=1 |
| 陈旧度 | 15 | 应用自身版本落后最新稳定版的"主版本差"或距上次更新时长（>2 年满分，按线性衰减） |
| 加固项 | 10 | P2：asar integrity 开启 / `contextIsolation` / 沙箱；无法判定时**不扣分也不加分** |

`level`：`≥75 critical`，`50–74 high`，`25–49 medium`，`<25 low`；Electron 版本未识别 → `unknown`（不参与总分统计，单独列出）。

### 7.2 风险库

内置两个 JSON，随应用版本发布：

- `electron-releases.json`：`version → { chromium, node, publishedAt, isStable, eolDate? }`
- `vulns.json`：`{ id, electronRange | chromiumRange, severity, cvss, summary, fixedIn, publishedAt, source }`

**数据来源与更新（实现时需逐项确认可用性与许可）**

- Electron 版本/Chromium 映射：Electron 官方发布数据（官方 releases 数据接口 / npm registry 的 `electron` 包元数据）。**执行者必须先验证所选数据源的可访问性与再分发许可**，不可直接硬编码未经核实的 URL。
- 漏洞数据：Electron 官方安全公告 + Chromium CVE。**注意 CVE 数据的再分发条款**；如不确定，改为运行时联网查询（需用户手动触发）或只提供"版本是否 EOL"的判定。

**在线更新**：`update_risk_db` 命令下载新库 → 校验 `manifest.json` 中的 SHA-256 与 Ed25519 签名（公钥内置）→ 原子替换。任何校验失败一律拒绝并保留旧库。

### 7.3 呈现原则

- 每条风险必须附带**可解释的证据**（命中哪条漏洞、哪个版本区间、修复版本）。
- 版本未识别时显示"无法评估"，禁止用默认值假装安全。
- 顶部标注风险库版本与更新时间，过期（如 >90 天）时给出"风险库已过期"提示。

---

## 8. AI 替代品搜索

### 8.1 配置

设置页字段：`Base URL`（OpenAI 兼容，默认留空）、`Model`、`API Key`、`请求超时（默认 30s）`、`语言`。

### 8.2 安全要求（硬性）

- Key **只存系统凭据库**（keyring crate），**禁止**写入配置文件、日志、崩溃报告、导出报告。
- 前端**永远拿不到 Key 明文**：`get_ai_config` 只返回 `hasKey: bool` 与掩码（如 `sk-****abcd`）。
- 每次请求由 Rust 侧 `reqwest` 发出，前端不直接联网（避免 CORS 与 Key 泄露到 WebView）。
- 日志中对 Authorization 头做脱敏。

### 8.3 调用与提示词

- 端点：`{baseUrl}/chat/completions`，`temperature: 0.2`，`response_format: json_object`（端点不支持时降级为纯文本解析）。
- 提示词模板（系统 + 用户）输入仅包含：**应用名、应用版本、平台、Electron 版本**。**绝不发送**路径、用户名、主机名、其他应用列表。
- 期望输出 JSON 数组：`[{ name, vendor, platforms[], isElectron: bool, why, migrationEffort: "low|medium|high", caveats }]`。
- 解析失败重试 1 次（附"只输出 JSON"修正提示），仍失败则返回可读错误。

### 8.4 结果呈现与免责

- 结果区**显著标注**"AI 生成，未经核实，请自行确认"。
- **不渲染可点击的下载链接**（模型可能编造 URL）；仅以纯文本展示名称与厂商，由用户自行搜索。
- 结果按 `appId + appVersion` 缓存 7 天（本地），可手动刷新。
- 发送前弹窗说明"将向 {baseUrl} 发送应用名与版本"，用户确认后才发。

---

## 9. 报告导出

| 格式 | 内容 |
|---|---|
| JSON | 完整 `AppRecord[]`（含 evidence、risk 明细）+ 元数据（工具版本、扫描时间、平台、风险库版本） |
| CSV | 扁平化：name, publisher, appVersion, electronVersion, chromiumVersion, arch, size, confidence, riskScore, riskLevel, vulns 数量, installDir |
| HTML | 单文件自包含：概览卡片 + 风险分布 + 版本分布 + 应用表格 + 漏洞明细；内联 CSS，无外链资源，可离线打开 |

- 导出路径由用户通过保存对话框选择（`tauri-plugin-dialog`）。
- 导出内容**不含** AI Key；路径字段提供开关"包含本机路径"（默认包含，隐私敏感用户可关）。

---

## 10. 前端界面

1. **概览**：Electron 应用总数、占磁盘总量、风险等级分布、Electron 主版本分布、Top 占用。
2. **应用列表**：搜索（名称/厂商/路径）、筛选（平台/风险等级/置信度/来源）、排序（风险/占用/名称/版本）、虚拟滚动、勾选导出。
3. **详情抽屉**：基本信息、版本三元组、证据链列表（每条带权重标签）、风险明细、按钮：在文件夹中显示 / 打开卸载入口 / 找替代品。
4. **风险视图**：按风险降序、漏洞聚合、暴露面摘要。
5. **AI 面板**：配置状态、结果卡片、免责声明。
6. **设置**：扫描范围（开关各来源、自定义目录）、风险库更新、AI 配置、语言、主题（跟随系统）、日志级别、导出默认格式。
7. **扫描进度条**：阶段 + 计数 + 取消按钮；首次启动自动扫描一次。

i18n：`zh-CN` / `en-US`，默认跟随系统。

---

## 11. Tauri 命令清单（v2）

| 命令 | 入参 | 返回 | 说明 |
|---|---|---|---|
| `start_scan` | `ScanOptions` | `scanId` | 异步启动，立即返回 |
| `cancel_scan` | `scanId` | `()` | |
| `list_apps` | `Filter` | `AppRecord[]` | 优先读缓存 |
| `get_app_detail` | `id` | `AppRecord` | 含完整 evidence |
| `export_report` | `{format, path, appIds?, includePaths}` | `()` | |
| `get_settings` / `save_settings` | `SettingsPatch` | `Settings` | |
| `get_ai_config` / `set_ai_key` / `clear_ai_key` | | `AiConfigView` | 明文 Key 不回传 |
| `test_ai_connection` | | `Result` | |
| `ai_suggest_alternatives` | `{appId, lang}` | `Suggestion[]` | |
| `update_risk_db` | | `RiskDbInfo` | 带签名校验 |
| `reveal_in_file_manager` | `path` | `()` | |
| `open_uninstall` | `id` | `()` | **二次确认后**才调用系统卸载程序；本工具不执行删除 |

**事件**：`scan://progress`、`scan://app-found`、`scan://finished`、`scan://error`、`riskdb://updated`。

**权限**：capabilities 只开 `dialog`、`opener`、`shell:allow-open`（限定用途）；**不申请** `fs` 写权限，文件读取全部在 Rust 侧完成。

---

## 12. 打包与发布

- Windows：MSI（WiX）+ NSIS 双安装包，**代码签名**（否则 SmartScreen 拦截）。
- macOS：Universal `.dmg`，**签名 + 公证**（否则 Gatekeeper 拦截）。
- Linux：`.deb` / `.rpm` / AppImage（AppImage 自身可能被本工具误判，需在排除名单中处理）。
- CI：GitHub Actions 三平台矩阵；`cargo fmt --check`、`clippy -D warnings`、`cargo test`、前端 `tsc --noEmit` + lint、构建产物 smoke test（启动后能完成一次空扫描）。
- 版本号：语义化版本；风险库版本独立编号并在 UI 展示。

---

## 13. 测试策略

### 13.1 单元测试（主力）

`tests/fixtures/` 构造**伪造目录树**（只用小文件 + 伪造二进制头），覆盖：

- 标准 asar 布局 / VS Code 式 `resources/app/` 布局 / macOS Electron Framework 布局
- 伪造主二进制：写入含 `Electron/28.1.0` 与 `Chrome/120.0.6099.199` 的字节串
- **反例**：Chrome 浏览器布局（含 ffmpeg/libEGL/pak 但无 asar、无 Electron 串）→ 必须判为非 Electron
- **反例**：裸 Electron 运行时（含 `default_app.asar`）→ 必须排除
- 畸形 asar、超大 header、截断文件 → 不 panic，返回 `unknown`
- 版本解析：semver 边界、预发布版本、缺失字段
- 风险评分：EOL / 命中漏洞 / 未知版本 三类用例
- 去重：注册表 + 文件系统双来源合并

### 13.2 集成测试

- 命令级测试：`start_scan` → 事件序列 → `list_apps` 契约。
- 导出测试：JSON 可反序列化回 `AppRecord[]`；HTML 在无网络下可打开（无外链断言）。
- AI 测试：起本地 mock HTTP server，验证请求体**不含路径/主机名**、Key 只出现在 Authorization 头、错误码映射。

### 13.3 真机基准（验收关键）

维护一份**已知 Electron 应用清单**（≥20 款常见应用：VS Code、Discord、Slack、Teams、Notion、Obsidian、Postman、Figma 桌面、Spotify、Twitch、Signal、WhatsApp、Zoom?（需实测）、1Password?（需实测）等）——**清单必须在目标平台上实测确认后再固化**，不得凭印象。

验收指标：

| 指标 | 目标 |
|---|---|
| 已知清单召回率 | 100%（清单内应用全部 `confirmed` 或 `likely`） |
| 浏览器误报 | 0 |
| 典型机器全量扫描耗时 | < 30 s |
| 扫描峰值内存 | < 400 MB |
| 扫描可取消 | 取消后 < 1 s 停止 |
| UI 首批渲染 | 缓存命中 < 1 s |

---

## 14. 任务拆解

> 每个任务卡含：目标 / 依赖 / 产出 / 验收。执行者按顺序或按依赖并行。

| ID | 任务 | 依赖 | 产出 | 验收标准 |
|---|---|---|---|---|
| **T01** | 工程骨架：Tauri 2 + React/TS/Vite、CI 三平台空跑、格式化/lint 基线 | — | 可构建的 hello-world 仓库 | 三平台 CI 绿灯；`tauri build` 产出安装包 |
| **T02** | 数据模型与错误类型、命令层空壳、日志与设置服务 | T01 | `model/*`、`settings.rs`、`error.rs` | 前后端契约类型一致；设置可读写且持久化 |
| **T03** | asar 最小读取器 + 二进制字符串扫描器 + PE/Mach-O/ELF 架构解析 | T02 | `versioner/{asar,binary}.rs` | 单测覆盖畸形输入不 panic；能提取伪造二进制中的 `Electron/x.y.z` |
| **T04** | 通用 detector：证据采集 + 打分 + 排除名单 | T03 | `detector.rs`、`docs/DETECTION.md` | 全部 fixture 正/反例判定正确；浏览器反例误报为 0 |
| **T05** | Windows 采集器（注册表 + Squirrel + 文件系统补扫） | T04 | `collectors/windows.rs` | 真机枚举结果与"设置 → 应用"列表交叉核对无明显缺失 |
| **T06** | Windows MSIX 支持 + 权限受限降级处理 | T05 | MSIX 分支 + notes | Store 安装的 Electron 应用能被识别（置信度可降级但有 note） |
| **T07** | macOS 采集器 | T04 | `collectors/macos.rs` | 目标 macOS 机器上真机验证；Electron 版本可从 framework 取到 |
| **T08** | Linux 采集器（desktop + 包管理器 + AppImage） | T04 | `collectors/linux.rs` | Ubuntu/Fedora 各测一次；AppImage 正确降级为 likely |
| **T09** | 去重合并 + 扫描编排（并行/取消/进度事件） | T05–T08 | `deduper.rs`、`scan/mod.rs` | 取消 <1s 生效；进度事件单调递增；无重复记录 |
| **T10** | 风险库构建脚本 + 风险评分模型 + 在线更新（签名校验） | T02 | `risk/*`、`scripts/*`、`docs/RISK_MODEL.md` | 评分纯函数可测；篡改的库被拒绝；过期提示生效 |
| **T11** | 前端：概览 / 列表 / 详情 / 风险 / 进度 / 设置 | T09, T10 | 完整 UI | 1 万条记录下列表滚动流畅（虚拟滚动） |
| **T12** | 报告导出（JSON/CSV/HTML）+ 打开文件夹 + 卸载入口（二次确认） | T11 | `report/*` | HTML 离线可开且无外链；导出不含 Key |
| **T13** | AI 替代品：凭据存储、客户端、提示词、解析、缓存、UI、免责 | T11 | `ai/*` | mock server 断言请求体无隐私字段；Key 不出现在日志/导出/前端返回 |
| **T14** | 性能优化、增量缓存（SQLite）、真机基准、打包签名、发布文档 | T12, T13 | v1.0 | 第 13.3 节全部指标达标 |

### 里程碑

- **M1（T01–T05）**：Windows MVP，能扫出本机 Electron 应用并显示版本。
- **M2（T06–T09）**：三平台覆盖 + 编排稳定。
- **M3（T10–T12）**：风险评估与报告导出，形成完整可用产品。
- **M4（T13–T14）**：AI 能力 + 打磨发布。

---

## 15. 风险与开放问题

| # | 风险 | 应对 |
|---|---|---|
| R1 | 裁剪/混淆版 Electron 抹掉了 UA 串，取不到 Electron 版本 | 降级用 Chromium 版本反查并标 `likely`；仍不行则 `unknown`，绝不猜 |
| R2 | `C:\Program Files\WindowsApps` 无枚举权限 | 用包清单信息降级判定 + note；允许用户以管理员身份重扫 |
| R3 | CVE 数据再分发许可不明 | 优先只用"是否 EOL"判定；漏洞明细需先确认数据源许可，否则改为用户手动联网查询 |
| R4 | AI 幻觉编造替代品与链接 | 不渲染可点击链接 + 强制免责标注 + 结构化字段校验 |
| R5 | 大二进制扫描拖慢全量扫描 | 分块 + memchr + 体积上限 + 并行 + 可取消；必要时只扫主可执行与 `node.dll` |
| R6 | 未签名分发被系统拦截 | 提前准备签名/公证；否则提供"忽略 SmartScreen"的安装说明 |
| R7 | 扫描被杀毒软件误报（读取大量二进制） | 签名 + 文档说明 + 只读行为；必要时提供"快速扫描（仅注册表）"模式 |
| R8 | 隐私：路径与用户名进入导出报告 | 导出提供"包含本机路径"开关；AI 请求绝不含路径 |

### 需在实现阶段先行验证的技术假设

1. 打包后的应用主二进制是否稳定包含 `Electron/x.y.z` 字符串（不同打包器/裁剪工具可能移除）。
2. macOS `Electron Framework.framework` 的 `Info.plist` 中哪个字段等于 Electron 版本。
3. 裸 Electron 发行包的 `version` 文件在常见打包器产物中是否保留。
4. MSIX 版 Electron 应用的目录结构与可读性。
5. 所选 Electron 发布数据接口与漏洞数据源的可访问性、稳定性与许可。
6. 基准清单中各应用是否真为 Electron（清单需实测，不可凭印象）。

---

## 16. 附录：关键实现提示

- **asar 头部格式**：文件起始为 4 个小端 uint32（pickle 头、header 大小、header 对象大小、header 字符串长度），随后是 JSON header；条目偏移相对"header 结束位置"。只读 header 即可拿到文件列表与 `package.json` 偏移。
- **Electron 判定最快路径**：先 `stat` 几个候选相对路径（`resources/app.asar`、`Contents/Resources/app.asar`、`Contents/Frameworks/Electron Framework.framework`），命中即确认，**跳过二进制扫描**——这是性能关键。
- **二进制扫描兜底**：仅当快速路径未命中且目录形态可疑（存在 ≥3 个运行库特征）时才扫主二进制。
- **所有 I/O 路径都要处理**：权限拒绝、文件被占用、路径过长（Windows 260/32767）、符号链接环、非 UTF-8 文件名。
- **不要 panic**：扫描器必须对任意畸形输入返回 `Err` 或 `unknown`。
