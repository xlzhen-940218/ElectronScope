import { useMemo, useState } from "react";
import { human } from "../lib/api";
import { useT } from "../lib/i18n";
import type { AppRecord, Settings } from "../types";
import { AiPanel } from "./AiPanel";

/** AI 平替页：选应用 → 占用摘要 → 平替建议。 */
export function AiPage({
  apps,
  settings,
  flash,
}: {
  apps: AppRecord[];
  settings: Settings | null;
  flash: (m: string) => void;
}) {
  const t = useT();
  const [appId, setAppId] = useState<string | null>(null);

  // 默认选磁盘占用最大的应用（最需要平替的）
  const sorted = useMemo(
    () => [...apps].sort((a, b) => (b.sizeBytes ?? 0) - (a.sizeBytes ?? 0)),
    [apps],
  );
  const app = sorted.find((a) => a.id === appId) ?? sorted[0] ?? null;

  return (
    <>
      <div className="card" style={{ marginBottom: 16 }}>
        <h3>{t("pageAi")}</h3>
        <div className="row">
          <label>{t("aiPickApp")}</label>
          <select
            className="select"
            style={{ width: "100%" }}
            value={app?.id ?? ""}
            onChange={(e) => setAppId(e.target.value)}
          >
            {sorted.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} · {human(a.sizeBytes)}
                {a.runtime ? ` · ${human(a.runtime.privateBytes)}` : ""}
              </option>
            ))}
          </select>
          <div className="hint">{t("aiPickHint")}</div>
        </div>
        {app && (
          <div className="kv-mini">
            <b>{t("kvAppVersion")}</b>
            <span className="mono">{app.appVersion ?? "-"}</span>
            <b>{t("kvElectronVersion")}</b>
            <span className="mono">
              {app.electronVersion ?? <span className="muted">{t("verUnknown")}</span>}
            </span>
            <b>{t("kvSize")}</b>
            <span>{human(app.sizeBytes)}</span>
            <b>{t("thMemory")}</b>
            <span>
              {app.runtime
                ? `${human(app.runtime.privateBytes)} (${t("procCount", { n: app.runtime.processCount })})`
                : app.estMemoryBytes
                  ? `≈ ${human(app.estMemoryBytes)} (${t("memEstTag")})`
                  : t("notRunning")}
            </span>
          </div>
        )}
      </div>

      {app ? (
        <AiPanel key={app.id} app={app} settings={settings} flash={flash} />
      ) : (
        <div className="empty">
          <div className="big">⚛</div>
          <div className="title">{t("emptyHint")}</div>
        </div>
      )}
    </>
  );
}
