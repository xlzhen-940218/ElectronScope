# ElectronScope

用 **Rust + Tauri 2** 编写的本机 Electron 应用盘点工具：扫描电脑、识别哪些应用基于 Electron、提取应用/Electron/Chromium 版本与架构、评估版本风险（含漏洞维度），支持导出报告与 AI 替代品推荐。

设计方案见 [`docs/PLAN.md`](docs/PLAN.md)，实现进度见 [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md)。

## 功能

- **检测**：注册表 Uninstall + Squirrel + MSIX + 文件系统补扫（全量扫描秒级完成），多证据链判定，显式排除浏览器/CEF 误报
- **版本**：应用 / Electron / Chromium / Node / 架构；Chromium/Node 由官方发布数据精确映射
- **风险**：生命周期(40) + 漏洞(35) + 陈旧度(15) 可解释评分；内置官方 releases 聚合风险库（含数据版本号），支持在线更新与恢复内置
- **AI 替代品**（可选）：自配 OpenAI 兼容端点，Key 只进系统凭据库，仅发送应用名/版本/平台，结果带免责标注且不渲染链接
- **导出**：JSON / CSV / 单文件自包含 HTML；**缓存**：启动秒开 + 目录指纹增量扫描
- **界面**：中文 / English 可切换（默认跟随系统）

## 环境要求

- Rust（stable ≥1.80，MSVC 工具链；Windows 上需 VS 2022 Build Tools）
- Node.js 24 LTS / npm（CI 与发布流程统一使用 24）
- Windows：WebView2 Runtime（Win10/11 通常自带）

## 快速开始

```bash
# 1. 安装前端依赖
npm install

# 2. 开发模式（热更新，启动 GUI）
npm run tauri dev

# 3. 生产构建安装包
npm run tauri build
```

## 仅后端 / 校验

```bash
cd src-tauri
cargo check                    # 类型与编译
cargo clippy --all-targets     # lint（当前 0 警告，请保持）
cargo test                     # 单元测试（风险库/评分/AI 解析/缓存/asar/二进制版本）
cargo test --release -- --ignored --nocapture real_machine_scan   # 真机冒烟：全管线 + 缓存端到端
```

## 数据 / 资源脚本

```bash
# 重新生成内置风险库（先自行下载官方 releases.json）
curl -o /tmp/releases.json https://releases.electronjs.org/releases.json
npm run riskdb -- /tmp/releases.json

# 重新生成应用图标（1024² 源图 + 全平台图标集）
npm run icon
```

## 安装与签名说明（请先阅读）

安装包未经 Apple / Microsoft 官方开发者签名认证，**系统会阻止安装或首次运行**。请阅读以下说明并自行确认接受风险后再安装（继续安装即视为已了解并接受）：

| 平台 | 现象 | 放行方式 |
|---|---|---|
| Windows | SmartScreen：「Windows 已保护你的电脑」 | 点击「更多信息」→「仍要运行」 |
| Linux | 无拦截 | deb / rpm 直接安装；AppImage 需 `chmod +x` 后运行 |

- **macOS 不随 Release 分发**：Gatekeeper 对未签名 / 自签名包的静默安装限制严格，
  需要 Developer ID 证书 + 公证才能平滑分发。macOS 用户可从源码自行构建：
  `npm install && npm run tauri build`（构建出的 .app 首次打开：右键 → 打开，
  或终端 `xattr -cr /Applications/ElectronScope.app`）。
- **Windows**：NSIS / MSI 安装包未签名。
- 本工具**全程只读**：不卸载、不修改、不删除、不执行任何被扫描的程序；默认不联网。
- 企业 / 正式分发建议用受信任的 Developer ID 证书重新签名并公证。

## CI / 发布

- **CI**（`.github/workflows/ci.yml`，push/PR 触发）：三平台矩阵跑 `cargo fmt --check`、
  `cargo clippy --all-targets -- -D warnings`、`cargo test`、前端 tsc+vite；
  Windows 额外做 release exe 启动冒烟。
- **发布**（`.github/workflows/release.yml`，推送 `v*` 标签触发）：tauri-action 三平台
  构建安装包（Windows NSIS+MSI / macOS dmg / Linux deb+rpm+AppImage），产出
  **draft Release**，到 Releases 页核对后手动 Publish。安装包未签名，
  SmartScreen/Gatekeeper 提示属预期（PLAN R6）；证书就绪后补 secrets 即可签名。
- ⚠️ **本机构建注意**：release 产物必须带 `custom-protocol` feature
  （`cargo build --release --features custom-protocol`），否则前端资源不内嵌、
  窗口会去连 devUrl（localhost:5173）报"无法访问"。`npm run tauri build` 会自动带上。

```bash
# 发布一个版本
git tag v0.1.0 && git push origin v0.1.0
```

## 目录结构

```
src/                  前端 React + TS（App.tsx 主界面 / lib/api.ts 后端封装 / lib/i18n.ts 双语 / types.ts 契约）
src-tauri/
  src/
    model.rs          数据结构（serde camelCase，前后端共用契约）
    scan/             检测引擎：collectors/ 三平台采集、detector 证据判定、asar、binary、cache 增量缓存
    risk/             评分模型 + riskdb（官方发布数据内嵌 / 用户覆盖 / 在线更新）
    ai/               AI 替代品（keyring 凭据 + reqwest 客户端 + 提示词/解析/缓存）
    report/           JSON / CSV / HTML 导出
    commands.rs       Tauri 命令层（start_scan / export_report / ai_* / risk db ...）
    settings.rs       设置持久化（AI Key 绝不落此文件）
  resources/riskdb/   内置风险库（scripts/build-riskdb.mjs 生成，官方 MIT 数据）
  icons/              app.png 源图 + tauri icon 产出的全平台图标
scripts/              build-riskdb.mjs（风险库聚合）/ make-icon.mjs（图标绘制）
```

## 检测原理（摘要）

1. **采集候选**：Windows 读注册表 Uninstall（HKLM 64/32 + HKCU）+ Squirrel + MSIX（PowerShell，受限降级）+ 文件系统补扫（一次 read_dir 同时收集与判签，深度 5）。
2. **证据判定**：`app.asar` / `resources/app/package.json` / `Electron Framework.framework` / `LICENSE.electron.txt` 为强证据；Chromium 运行库集合为中证据；MSIX 受限时凭清单给降级中证据。
3. **防误报**：显式排除 Chromium 系浏览器与 CEF（`libcef`）；无强证据不判定为 Electron。
4. **版本提取**：主二进制内 `Electron/x.y.z`、`Chrome/x.y.z.w` 字符串；asar/解包 `package.json` 兜底；架构读文件头（PE/Mach-O/ELF）。
5. **风险**：按官方支持窗口（最新 3 个稳定主版本，数据随风险库刷新）+ 漏洞条目 + 陈旧度打分，每条可解释、可追溯数据版本。

## 安全边界

- 全程**只读**：不卸载、不修改、不删除、不执行被扫描程序。
- 默认不联网。仅两个用户显式动作联网：更新风险库（官方 releases 数据）、AI 搜索（用户自配端点）。
- AI Key 只存系统凭据库，不出现在配置文件 / 日志 / 导出报告 / 前端返回中。
