import { useEffect, useRef, useState } from "react";
import { openUrl } from "@tauri-apps/plugin-opener";
import { api } from "../lib/api";
import { useT } from "../lib/i18n";
import type { AppRecord, Settings, Suggestion } from "../types";

const EFFORT_KEY: Record<string, "effortLow" | "effortMedium" | "effortHigh"> = {
  low: "effortLow",
  medium: "effortMedium",
  high: "effortHigh",
};
const EFFORT_CLASS: Record<string, string> = {
  low: "effort-low",
  medium: "effort-medium",
  high: "effort-high",
};

function platformIcon(p: string): string {
  const s = p.toLowerCase();
  if (s.includes("win")) return "⊞";
  if (s.includes("mac") || s.includes("ios")) return "";
  if (s.includes("lin")) return "🐧";
  if (s.includes("android")) return "🤖";
  if (s.includes("web")) return "🌐";
  return "•";
}

/** AI 平替面板：一键发起、骨架屏、紧凑图标化结果（纯文本不渲染链接）。 */
export function AiPanel({
  app,
  settings,
  flash,
  autoTrigger = false,
}: {
  app: AppRecord;
  settings: Settings | null;
  flash: (m: string) => void;
  /** 从表格 ⚡ / 页面进入时自动发起一次 */
  autoTrigger?: boolean;
}) {
  const t = useT();
  const [ai, setAi] = useState<Suggestion[] | null>(null);
  const [busy, setBusy] = useState(false);
  const triggered = useRef(false);

  const configured = !!settings?.aiBaseUrl && !!settings?.aiModel;

  const request = async (force: boolean) => {
    if (!configured) {
      flash(t("aiNeedConfig"));
      return;
    }
    setBusy(true);
    try {
      const lang = settings?.language === "en" ? "en" : "zh";
      setAi(await api.aiSuggest(app.id, lang, force));
    } catch (e) {
      flash(t("aiFailed") + String(e));
    } finally {
      setBusy(false);
    }
  };

  // ⚡ 入口：挂载时自动发起一次
  useEffect(() => {
    if (autoTrigger && !triggered.current && configured) {
      triggered.current = true;
      void request(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoTrigger, configured]);

  return (
    <div>
      <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 10 }}>
        <button className="btn sm primary" onClick={() => request(false)} disabled={busy}>
          {t("aiFind")}
        </button>
        {ai && !busy && (
          <button className="btn ghost sm" onClick={() => request(true)}>
            {t("aiRefresh")}
          </button>
        )}
        {busy && (
          <>
            <span className="spin" style={{ color: "var(--accent)" }} />
            <span className="muted">{t("aiLoading")}</span>
          </>
        )}
      </div>

      {ai && <div className="ai-disclaimer">⚠ {t("aiDisclaimer")}</div>}

      {busy && (
        <div>
          <div className="skel" style={{ width: "60%" }} />
          <div className="skel" style={{ width: "90%" }} />
          <div className="skel" style={{ width: "80%" }} />
        </div>
      )}

      {ai?.map((s, i) => (
        <div className="ai-card" key={i}>
          <div className="head">
            <span className="name">{s.name}</span>
            {s.vendor && <span className="muted" style={{ fontSize: 12 }}>{s.vendor}</span>}
            <span
              className={"badge " + (s.isElectron ? "b-high" : "b-low")}
              title={s.isElectron ? t("aiIsElectron") : t("aiNative")}
            >
              {s.isElectron ? "Electron" : t("aiNative")}
            </span>
            <span
              className={"effort " + (EFFORT_CLASS[s.migrationEffort] ?? "effort-medium")}
              title={t(EFFORT_KEY[s.migrationEffort] ?? "effortMedium")}
            >
              {t(EFFORT_KEY[s.migrationEffort] ?? "effortMedium")}
            </span>
            <span className="row-actions" style={{ marginLeft: "auto" }}>
              {[...new Set(s.platforms.map(platformIcon))].join(" ")}
            </span>
          </div>
          {(s.githubUrl || s.websiteUrl) && (
            <div className="ai-links">
              {s.githubUrl && (
                <button
                  className="ai-link"
                  title={s.githubUrl}
                  onClick={() => openUrl(s.githubUrl!).catch(() => {})}
                >
                  🔗 GitHub
                </button>
              )}
              {s.websiteUrl && (
                <button
                  className="ai-link"
                  title={s.websiteUrl}
                  onClick={() => openUrl(s.websiteUrl!).catch(() => {})}
                >
                  🌐 {t("aiWebsite")}
                </button>
              )}
              <span className="muted url-text">{s.githubUrl ?? s.websiteUrl}</span>
            </div>
          )}
          {s.why && <div className="why">{s.why}</div>}
          {s.caveats && <div className="caveat">⚠ {s.caveats}</div>}
        </div>
      ))}
    </div>
  );
}
