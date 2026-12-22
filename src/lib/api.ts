import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  AiConfigView,
  AppRecord,
  RiskDbInfo,
  ScanProgress,
  Settings,
  Suggestion,
} from "../types";

export const api = {
  startScan: (options?: object) =>
    invoke<string>("start_scan", { options: options ?? null }),
  cancelScan: () => invoke<void>("cancel_scan"),
  getApps: () => invoke<AppRecord[]>("get_apps"),
  scanStatus: () => invoke<{ scanning: boolean }>("scan_status"),
  getSettings: () => invoke<Settings>("get_settings"),
  saveSettings: (patch: Settings) => invoke<Settings>("save_settings", { patch }),
  reveal: (path: string) => invoke<void>("reveal_in_folder", { path }),

  // ---- 风险库 ----
  getRiskDbInfo: () => invoke<RiskDbInfo>("get_risk_db_info"),
  updateRiskDb: () => invoke<RiskDbInfo>("update_risk_db"),
  resetRiskDb: () => invoke<RiskDbInfo>("reset_risk_db"),

  // ---- AI 替代品（Key 只进系统凭据库，前端永远拿不到明文）----
  getAiConfig: () => invoke<AiConfigView>("get_ai_config"),
  setAiKey: (key: string) => invoke<AiConfigView>("set_ai_key", { key }),
  clearAiKey: () => invoke<void>("clear_ai_key"),
  // baseUrl/model 传入时优先生效（设置页"未保存即可测试当前输入"）
  testAiConnection: (baseUrl?: string, model?: string) =>
    invoke<string>("test_ai_connection", {
      baseUrl: baseUrl ?? null,
      model: model ?? null,
    }),
  aiSuggest: (appId: string, lang: string, forceRefresh = false) =>
    invoke<Suggestion[]>("ai_suggest_alternatives", { appId, lang, forceRefresh }),

  onProgress: (cb: (p: ScanProgress) => void): Promise<UnlistenFn> =>
    listen<ScanProgress>("scan://progress", (e) => cb(e.payload)),
  onFinished: (cb: (s: unknown) => void): Promise<UnlistenFn> =>
    listen("scan://finished", (e) => cb(e.payload)),

  async exportReport(format: "json" | "csv" | "html", includePaths: boolean) {
    const filter =
      format === "json"
        ? [{ name: "JSON", extensions: ["json"] }]
        : format === "csv"
          ? [{ name: "CSV", extensions: ["csv"] }]
          : [{ name: "HTML", extensions: ["html"] }];
    const path = await save({
      title: "导出报告",
      defaultPath: `electron-report.${format}`,
      filters: filter,
    });
    if (!path) return false;
    await invoke("export_report", { format, path, includePaths });
    return path as string;
  },

  pickFolder: () => open({ directory: true, multiple: false }),
};

export function human(bytes: number | null): string {
  if (bytes == null) return "-";
  const U = ["B", "KB", "MB", "GB", "TB"];
  let b = bytes;
  let i = 0;
  while (b >= 1024 && i < 4) {
    b /= 1024;
    i++;
  }
  return `${b.toFixed(1)}${U[i]}`;
}
