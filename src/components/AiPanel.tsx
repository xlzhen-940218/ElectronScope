import { useEffect, useRef, useState } from "react";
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

/** AI 替代品面板：免责置顶、发送前确认、骨架屏、结果卡片化（纯文本不渲染链接）。 */
export function AiPanel({
  app,
  settings,
  flash,
  autoTrigger = false,
}: {
  app: AppRecord;
  settings: Settings | null;
  flash: (m: string) => void;
  /** 从表格 ⚡ 进入时自动发起一次请求（仍会弹确认） */
  autoTrigger?: boolean;
}) {
  const t = useT();
  const [ai, setAi] = useState<Suggestion[] | null>(null);
  const [busy, setBusy] = useState(false);
  const triggered = useRef(false);

  const configured = !!settings?.aiBaseUrl && !!settings?.aiModel;

  const askAi = async (force: boolean) => {
    if (!configured) {
      flash(t("aiNeedConfig"));
      return;
    }
    const text = t("aiConfirmText", {
      name: app.name,
      ver: app.appVersion ?? "-",
      platform: app.platform,
      ev: app.electronVersion ?? "-",
      url: settings!.aiBaseUrl,
    });
    if (!window.confirm(`${t("aiConfirmTitle")}\n\n${text}`)) return;
    await request(force);
  };

  const request = async (force: boolean) => {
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

  // ⚡ 入口：挂载时自动发起一次（确认弹窗照常出现）
  useEffect(() => {
    if (autoTrigger && !triggered.current && configured) {
      triggered.current = true;
      void request(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoTrigger, configured]);

  return (
    <div>
      <div className="muted" style={{ fontSize: 13, marginBottom: 8 }}>
        {t("aiIntro")}
      </div>
      <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
        <button className="btn sm" onClick={() => askAi(false)} disabled={busy}>
          {t("aiFind")}
        </button>
        {ai && !busy && (
          <button className="btn ghost sm" onClick={() => askAi(true)}>
            {t("aiRefresh")}
          </button>
        )}
        {busy && <span className="muted">{t("aiLoading")}</span>}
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
            {s.vendor && <span className="muted">{s.vendor}</span>}
            <span className={"badge " + (s.isElectron ? "b-high" : "b-low")}>
              {s.isElectron ? t("aiIsElectron") : t("aiNotElectron")}
            </span>
            <span className={"effort " + (EFFORT_CLASS[s.migrationEffort] ?? "effort-medium")}>
              {t(EFFORT_KEY[s.migrationEffort] ?? "effortMedium")}
            </span>
          </div>
          <div className="head" style={{ marginTop: 6 }}>
            <span className="tag">{t("aiPlatforms")}: {s.platforms.join(", ") || "-"}</span>
          </div>
          {s.why && <div className="why">{s.why}</div>}
          {s.caveats && <div className="caveat">⚠ {s.caveats}</div>}
        </div>
      ))}
    </div>
  );
}
