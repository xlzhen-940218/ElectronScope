// 轻量 i18n（PLAN §10）：zh-CN / en-US，默认跟随系统。
// 模块级语言 + useSyncExternalStore，无需 Provider 包裹。

import { useSyncExternalStore } from "react";

type Lang = "zh" | "en";

const zh = {
  appSubtitle: "本机 Electron 应用盘点 · 风险与版本",
  scanCancel: "取消",
  scanStart: "开始扫描",
  scanRescan: "重新扫描",
  scanDone: "扫描完成",
  scanStartFailed: "启动扫描失败: ",
  initFailed: "初始化失败: ",
  tabOverview: "概览",
  tabApps: "应用",
  tabRisk: "风险",
  tabSettings: "设置",
  searchPlaceholder: "搜索名称 / 厂商 / Electron 版本",
  confAll: "全部置信度",
  confConfirmed: "已确认",
  confLikely: "可能",
  confUnknown: "未确认",
  exportOk: "已导出: ",
  exportFailed: "导出失败: ",
  overviewApps: "Electron 应用",
  overviewConfirmed: "已确认",
  overviewHighRisk: "高风险 (C+H)",
  overviewSize: "占用空间",
  overviewTop: "占用最大的应用",
  thName: "名称",
  thPublisher: "厂商",
  thAppVersion: "应用版本",
  thElectron: "Electron",
  thChromium: "Chromium",
  thConfidence: "置信度",
  thSize: "大小",
  thRisk: "风险",
  verUnknown: "未识别",
  emptyHint: "尚未发现 Electron 应用。点击右上角「开始扫描」扫描本机。",
  emptyCached: "已从缓存载入上次扫描结果，可点击「重新扫描」获取最新数据。",
  pubUnknown: "未知厂商",
  reveal: "在文件夹中显示",
  kvPlatformArch: "平台 / 架构",
  kvSource: "来源",
  kvAppVersion: "应用版本",
  kvElectronVersion: "Electron 版本",
  kvChromiumVersion: "Chromium 版本",
  kvNodeVersion: "Node 版本",
  kvSize: "大小",
  kvConfidence: "置信度",
  kvInstallDir: "安装目录",
  evidenceTitle: "判定证据",
  evidenceWeight: "权重",
  evidenceNone: "无",
  riskTitle: "风险评估：",
  riskDbLabel: "风险库",
  riskNone: "未发现明显风险项。",
  vulnTitle: "命中风险条目",
  vulnInferred: "推断条目：由「停止安全更新」状态得出，非具体 CVE。",
  vulnFixedIn: "修复于",
  aiSection: "AI 替代品",
  aiIntro: "由 AI 根据应用名 / 版本 / 平台 / Electron 版本推荐非 Electron 或更轻量的替代品。",
  aiFind: "找替代品",
  aiRefresh: "重新生成",
  aiConfirmTitle: "发送前确认",
  aiConfirmText: "将向 {url} 发送「{name} {ver}（{platform}，Electron {ev}）」这一小段信息，不含本机路径。是否继续？",
  aiNeedConfig: "需先在设置中配置 Base URL、Model 与 API Key。",
  aiLoading: "正在请求 AI…",
  aiDisclaimer: "AI 生成，未经核实，请自行确认。不提供下载链接，请自行搜索。",
  aiFailed: "AI 请求失败: ",
  settingsDeep: "深度文件系统扫描（查找便携 / 绿色版）",
  settingsDeepHint: "关闭后仅扫描注册表 / 应用包，速度更快但可能漏掉免安装应用。",
  settingsLang: "语言 / Language",
  settingsAiTitle: "AI 替代品",
  settingsAiBaseUrl: "Base URL",
  settingsAiBaseUrlPh: "https://...  (OpenAI 兼容)",
  settingsAiModel: "Model",
  settingsAiTimeout: "请求超时（秒）",
  settingsAiKey: "API Key",
  settingsAiKeyPh: "仅存系统凭据库，保存后无法再查看明文",
  settingsAiSetKey: "保存密钥",
  settingsAiClearKey: "清除密钥",
  settingsAiTest: "测试连接",
  settingsAiHint: "API Key 只进系统凭据库（Windows 凭据管理器），绝不写入配置文件 / 日志 / 导出报告。请求由后端发出，仅携带应用名/版本/平台。",
  settingsAiKeySaved: "密钥已存入系统凭据库",
  settingsAiKeyCleared: "密钥已清除",
  settingsAiTesting: "正在测试…",
  settingsRiskTitle: "风险库",
  riskBaseline: "基线主版本",
  riskLatest: "最新稳定",
  riskEntries: "风险条目",
  riskOriginBuiltin: "随应用内置",
  riskOriginUser: "已更新",
  riskUpdate: "更新风险库",
  riskReset: "恢复内置库",
  riskUpdating: "正在更新…",
  riskUpdated: "风险库已更新",
  riskUpdateFailed: "更新失败: ",
  riskStale: "风险库已超过 90 天未更新，建议更新。",
  settingsSave: "保存设置",
  settingsSaved: "设置已保存",
  confirm: "确认",
  cancel: "取消",
  close: "关闭",
  hasKey: "已配置",
  noKey: "未配置",
};

type Dict = typeof zh;

const en: Dict = {
  appSubtitle: "Local Electron app inventory · versions & risk",
  scanCancel: "Cancel",
  scanStart: "Start scan",
  scanRescan: "Rescan",
  scanDone: "Scan finished",
  scanStartFailed: "Failed to start scan: ",
  initFailed: "Init failed: ",
  tabOverview: "Overview",
  tabApps: "Apps",
  tabRisk: "Risk",
  tabSettings: "Settings",
  searchPlaceholder: "Search name / publisher / Electron version",
  confAll: "All confidence",
  confConfirmed: "Confirmed",
  confLikely: "Likely",
  confUnknown: "Unknown",
  exportOk: "Exported: ",
  exportFailed: "Export failed: ",
  overviewApps: "Electron apps",
  overviewConfirmed: "Confirmed",
  overviewHighRisk: "High risk (C+H)",
  overviewSize: "Disk usage",
  overviewTop: "Largest apps",
  thName: "Name",
  thPublisher: "Publisher",
  thAppVersion: "App version",
  thElectron: "Electron",
  thChromium: "Chromium",
  thConfidence: "Confidence",
  thSize: "Size",
  thRisk: "Risk",
  verUnknown: "Not identified",
  emptyHint: "No Electron apps found yet. Click “Start scan” to scan this machine.",
  emptyCached: "Loaded last scan from cache. Click “Rescan” for fresh data.",
  pubUnknown: "Unknown publisher",
  reveal: "Reveal in folder",
  kvPlatformArch: "Platform / Arch",
  kvSource: "Source",
  kvAppVersion: "App version",
  kvElectronVersion: "Electron version",
  kvChromiumVersion: "Chromium version",
  kvNodeVersion: "Node version",
  kvSize: "Size",
  kvConfidence: "Confidence",
  kvInstallDir: "Install directory",
  evidenceTitle: "Evidence",
  evidenceWeight: "Weight",
  evidenceNone: "None",
  riskTitle: "Risk assessment: ",
  riskDbLabel: "Risk DB",
  riskNone: "No notable risk items.",
  vulnTitle: "Matched risk entries",
  vulnInferred: "Inferred from end-of-support status; not specific CVEs.",
  vulnFixedIn: "Fixed in",
  aiSection: "AI alternatives",
  aiIntro: "Ask AI for non-Electron (or lighter) alternatives based on app name / version / platform / Electron version only.",
  aiFind: "Find alternatives",
  aiRefresh: "Regenerate",
  aiConfirmTitle: "Confirm before send",
  aiConfirmText: "About to send “{name} {ver} ({platform}, Electron {ev})” — nothing else, no local paths — to {url}. Continue?",
  aiNeedConfig: "Configure Base URL, Model and API Key in Settings first.",
  aiLoading: "Requesting AI…",
  aiDisclaimer: "AI-generated, not verified. No download links are rendered — search on your own.",
  aiFailed: "AI request failed: ",
  settingsDeep: "Deep filesystem scan (portable / unpacked apps)",
  settingsDeepHint: "When off, only registry / app packages are scanned: faster but may miss portable apps.",
  settingsLang: "Language / 语言",
  settingsAiTitle: "AI alternatives",
  settingsAiBaseUrl: "Base URL",
  settingsAiBaseUrlPh: "https://...  (OpenAI-compatible)",
  settingsAiModel: "Model",
  settingsAiTimeout: "Request timeout (s)",
  settingsAiKey: "API Key",
  settingsAiKeyPh: "Stored only in the system credential vault; not viewable afterwards",
  settingsAiSetKey: "Save key",
  settingsAiClearKey: "Clear key",
  settingsAiTest: "Test connection",
  settingsAiHint: "The key lives only in the system credential store — never in config files, logs or exports. Requests are made by the backend and carry only app name/version/platform.",
  settingsAiKeySaved: "Key stored in system credential vault",
  settingsAiKeyCleared: "Key cleared",
  settingsAiTesting: "Testing…",
  settingsRiskTitle: "Risk database",
  riskBaseline: "Baseline major",
  riskLatest: "Latest stable",
  riskEntries: "Risk entries",
  riskOriginBuiltin: "Bundled",
  riskOriginUser: "Updated",
  riskUpdate: "Update risk DB",
  riskReset: "Restore bundled",
  riskUpdating: "Updating…",
  riskUpdated: "Risk DB updated",
  riskUpdateFailed: "Update failed: ",
  riskStale: "Risk DB is older than 90 days; consider updating.",
  settingsSave: "Save settings",
  settingsSaved: "Settings saved",
  confirm: "OK",
  cancel: "Cancel",
  close: "Close",
  hasKey: "Configured",
  noKey: "Not set",
};

const dicts: Record<Lang, Dict> = { zh, en };

let lang: Lang = typeof navigator !== "undefined" && navigator.language?.toLowerCase().startsWith("zh") !== false
  ? "zh"
  : "en";
const listeners = new Set<() => void>();

export function setLangFromSetting(setting: string | undefined) {
  const next: Lang = setting === "en" ? "en" : setting === "zh" ? "zh" : lang;
  if (next !== lang) {
    lang = next;
    listeners.forEach((l) => l());
  }
}

function subscribe(cb: () => void) {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

export type TKey = keyof Dict;

export function useT(): (k: TKey, vars?: Record<string, string | number>) => string {
  useSyncExternalStore(subscribe, () => lang);
  return (k, vars) => {
    let s: string = dicts[lang][k] ?? zh[k] ?? k;
    if (vars) {
      for (const [key, val] of Object.entries(vars)) {
        s = s.replace(`{${key}}`, String(val));
      }
    }
    return s;
  };
}
