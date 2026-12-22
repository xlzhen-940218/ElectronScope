# 实现状态（交接用）

> v0.2：交接文档中列出的未完成项已全部落地（除明确标注"需对应平台/证书"的两项）。
> 本文件标注：哪些 PLAN 任务已落地、代码在哪、真机证据、以及剩余的后续项。

## 验证证据（本机 Windows 实测，2026-12-21）

| 检查 | 结果 |
|---|---|
| `cargo test` 单测 | 14 通过（riskdb 聚合/评分、AI 解析与隐私断言、缓存指纹、asar、二进制版本） |
| `cargo clippy --all-targets` | 0 警告 |
| `cargo fmt --check` | 通过 |
| `npm run build`（tsc + vite） | 通过 |
| `cargo build --release` | 产出 `src-tauri/target/release/electron-scope.exe` |
| 真机冒烟 `real_machine_scan` | 采集 2.0s + 判定 0.12s，检出本机 8 个 Electron 应用，评分正确 |
| 缓存端到端 | 落盘 13 条 → 二次扫描 1.9s，命中集一致 |
| GUI 启动 | release exe 启动，窗口标题正确、进程存活 |

真机样例（证明官方数据评分与漏洞维度生效）：
```
GitHub Desktop  4.0.1  electron=44.11.2  chromium=152.0.7977.169  low(10)   落后 1 个主版本
ZCode           4.2.1  electron=44.7.0   chromium=152.0.7977.130  low(10)
KeeprixEncoder  1.3.4  electron=35.1.2   chromium=134.0.6998.178  critical(80)  EOL 40 + 漏洞封顶 35 + 陈旧 5
qwen-work-cn    2.7.1  electron=38.8.6   chromium=140.0.7339.249  critical(75)  EOL 40 + 漏洞封顶 35
GitHub Desktop  3.4.13 electron=32.1.2   chromium=128.0.6613.162  critical(85)  EOL 40 + 漏洞封顶 35 + 陈旧 10
```

## PLAN 任务对照

| ID | 任务 | 状态 | 代码位置 |
|---|---|---|---|
| T01–T05 | 骨架/模型/检测/Windows 采集/编排 | ✅（v0.1 已完成） | 见 git 历史 |
| T06 | Windows MSIX | ✅ | `scan/collectors/windows.rs::from_msix` |
| T07 | macOS 采集器 | ⚠️ 代码就绪，CI 编译/clippy 覆盖；未在 mac 真机验证 | `scan/collectors/macos.rs` |
| T08 | Linux 采集器 | ✅ WSL Debian 13 真机验证通过（见下） | `scan/collectors/linux.rs` |
| T09 | 去重 + 编排 + 取消 + 并行 | ✅（v0.1） | `scan/mod.rs` |
| T10 | 风险库 + 漏洞维度 + 在线更新 | ✅ | `risk/mod.rs`、`risk/riskdb.rs`、`resources/riskdb/*` |
| T11 | 前端 UI | ✅ + i18n + AI 面板 | `src/App.tsx`、`src/lib/i18n.ts` |
| T12 | 导出 + 打开目录 | ✅（v0.1） | `report/mod.rs` |
| T13 | AI 替代品 | ✅ | `src-tauri/src/ai/`、`commands.rs` |
| T14 | 性能/缓存 | ✅ 并行 + 扫描缓存（2.2s 全量，见下） | `scan/cache.rs` |

## 本轮（v0.2）完成明细

### 1. T10 风险库（官方数据 + 漏洞维度）
- `scripts/build-riskdb.mjs`：拉取 https://releases.electronjs.org/releases.json （官方，MIT）
  聚合为主版本表 → `src-tauri/resources/riskdb/{releases,vulns}.json`，`include_str!` 内嵌。
- 当前数据（2026-12-21）：最新稳定主版本 **45**，支持窗口 3（45/44/43）；
  Chromium/Node 映射为官方精确值（43→150.0.7871.x、44→152.0.7977.x，与真机实测一致）。
- **EOL 判定修正了 off-by-one**：官方政策是"最新 3 个稳定主版本受支持"，
  即 `m + window <= latest` 为 EOL（原实现少算一个，45 出现后 42 已 EOL）。
- 漏洞维度（max 35）：内置条目为 **EOL 推断**（PLAN R3：CVE 再分发许可未定，
  不虚构 CVE 编号），每超出窗口 1 个主版本 +7（high），封顶 35；已实现完整评分
  管线与 `VulnHit` 契约（前端类型同步），接入经核实漏洞源后同一套评分直接生效。
- `update_risk_db` 命令：运行时下载官方 releases，Rust 侧按同一规则聚合，
  schema 校验 + 原子写入用户目录覆盖（`%APPDATA%/ElectronScope/riskdb/`），
  失败保留旧库；`reset_risk_db` 恢复内置。**Ed25519 签名校验未做**——官方源无签名
  机制，待有签名源后接入（见 PLAN §7.2）。
- 风险理由文案按 `settings.language` 输出 zh/en。

### 2. T13 AI 替代品
- `src-tauri/src/ai/mod.rs`：`keyring`（Win 凭据管理器）存 Key，前端只拿
  `hasKey` + 掩码（`sk-****abcd`）；`reqwest(rustls, blocking)` 由 Rust 侧发请求。
- 命令：`set_ai_key / clear_ai_key / get_ai_config / test_ai_connection / ai_suggest_alternatives`。
- 提示词仅含 应用名/版本/平台/Electron 版本（单测断言不含路径/用户名）；
  `temperature 0.2` + `response_format json_object`（端点不支持时 400 降级纯文本）；
  解析失败带"只输出 JSON"重试 1 次；字段归一化（非法 migrationEffort→medium，截断 8 条）。
- 缓存：`{appId}|{appVersion}` 7 天（`ai-cache.json`），可强制刷新。
- 前端：详情抽屉"找替代品/重新生成"，发送前 `confirm()` 弹窗说明将发送的内容，
  结果区显著免责标注、**纯文本不渲染链接**；设置页可配 Base URL/Model/超时/Key
  （保存/清除/测试连接，显示掩码状态）。

### 3. T06 MSIX
- PowerShell `Get-AppxPackage`（PLAN 允许的兜底路径）+ 10s 超时，与文件系统补扫
  **并行**执行；`InstallLocation` 可读 → 交 detector 正常判定；权限受限 →
  仅当身份名命中内置 Electron 名单时给 weight=2 的 `MsixManifest` 降级证据
  （Candidate 新增 `pre_evidence` 字段承载），判定阶段提升为 likely + note。

### 4. 展示名改善
- `enrich()`：asar package.json 与 `resources/app/package.json`（VS Code 式布局）
  的 `productName/name` 优先作为展示名，原目录名留 notes；真机验证
  `net45/win-unpacked` 类目录名已变为 `GitHub Desktop/ZCode/Etcher` 等。

### 5. 增量缓存（PLAN §6.8）
- `scan/cache.rs`：`scan-cache.json` 存上次记录（risk 剥离，始终按当前风险库重算）
  + 每候选 mtime 指纹（install_dir / 主 exe / asar）。
- **启动秒开**：`AppState::new()` 载入缓存并重估风险，`get_apps` 立即有数据。
- **增量扫描**：指纹未变的命中直接复用（跳过判定/二进制扫描/体积统计）。
- **与 PLAN 的偏差**：用 JSON 文件而非 SQLite(rusqlite)——几十条记录的规模下
  SQLite 的 C 编译依赖是纯开销；条目上万时可再迁移。

### 6. i18n（PLAN §10）
- 前端 `src/lib/i18n.ts`（zh-CN/en-US，`useSyncExternalStore`，默认跟随系统）；
  后端风险理由/漏洞摘要按 `settings.language` 输出（auto 视为 zh）。

### 7. 正式图标
- `scripts/make-icon.mjs`（纯 Node 内置 zlib 编码 PNG）生成 1024² 原子轨道图标
  → `npm run tauri icon` 产出全平台图标集（ico/icns/png）。已嵌入 release exe。

### 8. 性能优化（T14 补充，真机瓶颈修复）
- 病根：文件系统补扫对每目录 3 次 `exists()` stat + 每条目 `is_dir()` stat。
- 改法：一次 `read_dir` 同时完成"子目录收集 + 签名判断"（Windows `file_type()`
  随枚举免费返回）；扩充剪枝名单（`Packages/Temp/Cache/SquirrelTemp/.git/...`）；
  MSIX PowerShell 与补扫并行。真机：采集 30–48s → **2.0s**，全量扫描 **2.2s**
  （PLAN §13.3 指标 <30s 达标）。

## 发布（GitHub Actions）

- `.github/workflows/release.yml`（唯一工作流，CI 已按需移除）：推 `v*` 标签 →
  独立 job 用 `gh` CLI 创建**正式 Release（非草稿，自动发布）** → 四平台矩阵
  （Windows x64 NSIS+MSI、Windows arm64 NSIS、Linux x64/arm64 deb+rpm+AppImage）
  用 tauri-action 构建并凭 releaseId 上传附件（避免并发建 Release 的 already_exists 竞态）。
  `bundle.active` 已改 `true`。
- ⚠️ **踩坑记录**：
  1. release 产物必须 `--features custom-protocol`，否则前端不内嵌、窗口连 devUrl
     报"localhost 拒绝连接"。CI/发布工作流与 `tauri build` 均已带上；本机裸
     `cargo build --release` 时注意。
  2. **附件静默不上传**：用跨 job 输出传 `releaseId` 时该值为空，tauri-action 打印
     `No releaseId or tagName provided, skipping all uploads...` 却仍让 job 成功
     （安装包已构建、Release 已建、就是没附件）。现改为**按 `tagName` 关联已存在的
     正式 Release**（`releaseDraft: false`），不依赖跨 job 输出。

## WSL Debian 13 真机验证（T08 Linux，✅ 2026-12-21）

在 WSL Debian 13 (trixie) 装齐 webkit2gtk-4.1 等构建依赖与 rustup 后，用真实
Electron 应用跑通完整管线（等价 CI ubuntu 腿 + 真机冒烟）：

| 检查 | 结果 |
|---|---|
| `cargo fmt --check` | EXIT=0 |
| `cargo clippy --all-targets -- -D warnings` | EXIT=0（修复后，见下） |
| `cargo test` | EXIT=0（14 通过） |
| `cargo build --release --features custom-protocol` | EXIT=0 |
| 真机冒烟 | 2.6s，命中 2：**Visual Studio Code** 1.151.1（Electron 43.8.13 / Chromium 150.0.7871.250）、**Obsidian** 1.15.1（Electron 43.8.9），均 Confirmed / X64 / low |
| 负例 | Discord 官方 deb（2026 起为仅启动器的存根包，无 Electron 载荷）**未被误报** ✓ |
| 缓存 | 二次扫描缓存全命中，结果一致 |

### Linux 实测暴露并修复的问题
1. **`exe_from_exec` 编译错误**（`Vec<&str>` push `String`）——linux 模块首次参与
   编译即暴露，已修。
2. **`.desktop` 解析吞掉 `[Desktop Action]` 段**：VS Code 的 desktop 文件带
   `[Desktop Action new-empty-window]`（Name=New Empty Window），原解析逐行覆盖
   导致应用名显示为动作名。现只解析 `[Desktop Entry]` 主段、首值优先。
3. **`/usr/share` 不在补扫根**：deb 版 VS Code 装在 `/usr/share/code`，原根目录
   漏扫。现统一收进 `collectors::default_roots`（同时消除 Linux 侧 dead code 警告，
   clippy -D warnings 通过），补扫改为 Windows 同款一次 `read_dir` 模式 + 文档/
   图标/字体等巨树剪枝。
4. **CI 教训**：`generate_context!` 编译期要求 `frontendDist(../dist)` 存在——
   cargo 步骤之前必须先构建前端（ci.yml rust job 已补 `npm ci + npm run build`）。
   本地验证脚本注意 bash `set -e` 对 `cmd && echo` 列表非末位失败不生效的陷阱
   （已改为显式逐项报告退出码）。
5. **CI 首跑修复（2026-12-21）**：`fingerprint_stable_and_handles_missing` 用共享
   `temp_dir()` 根断言指纹稳定，被同进程其他测试并发创建/删除子项干扰 mtime 而
   随机失败——改为测试专用子目录；actions 升级 checkout@v5 / setup-node@v5
   （Node 24 运行时，消除 Node 20 弃用警告），构建 Node 统一 24 LTS。

## 明确未完成 / 后续项

1. **macOS 真机验证（T07）**：代码就绪、参与 CI 编译/clippy；仍需真机跑冒烟
   （本机无 mac，无法代验）。
2. **代码签名 / 公证**：需要 EV 证书 / Apple 开发者账号，无法在开发机完成；
   CI 发布工作流已就绪，证书 secrets 就绪后补 env 即可（PLAN §12）。
3. **漏洞明细（真实 CVE）**：等选定数据源并确认再分发许可（PLAN R3），
   替换 `build-riskdb.mjs` 的 vulns 生成段即可，评分管线已就绪。
4. **风险库 Ed25519 签名校验**：等官方/自建签名源。
5. **加固项维度（PLAN §7.1 的 10 分）**：P2，asar integrity/contextIsolation 判定未做。
6. **Squirrel 同名多版本的噪音**：同一应用多版本按 PLAN 保留多条，但无主 exe 的
   残留记录（如 Update.exe 目录）可进一步合并/过滤。

## 关键实现提示（已验证）

- **扫描耗时大头在采集而非判定**（本轮实测：采集 48s vs 判定 1s）。补扫务必
  一次 `read_dir` 拿齐 file_type，勿逐项 `exists()`。
- **EOL 判定**：`m + supported_window <= latest`（支持窗口 = 最新 N 个稳定主版本）。
- **release 构建必须带 `custom-protocol` feature**（前端内嵌），见踩坑记录。
- **asar 头布局**（`scan/asar.rs` 顶部注释）：`u32=4 | u32=H | u32=P | u32=L | JSON`，
  数据区起点 `8+align4(H)`；单测覆盖。
- **Tauri 事件**：`scan://progress`、`scan://app-found`、`scan://finished`；`lib/api.ts` 已封装。
- **命令返回值** 需 `Serialize`；`error::Error` 手动实现 Serialize。
- **风险库再生成**：`npm run riskdb -- <path-to-releases.json>`（先 curl 下载官方数据）。
- **CI 目标基线**：`cargo fmt --check`、`cargo clippy --all-targets`（当前 0 警告，
  新代码请保持）、`cargo test`、`npm run build`。
