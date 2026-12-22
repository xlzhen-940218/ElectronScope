import { useMemo, useState } from "react";
import { human } from "../lib/api";
import { useT } from "../lib/i18n";
import type { AppRecord, Settings } from "../types";
import { AiPanel } from "./AiPanel";

/** AI 平替页：选应用 → 图标化占用摘要 → 平替建议。 */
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

  const memChip = (a: AppRecord) =>
    a.runtime
      ? `🧠 ${human(a.runtime.privateBytes)} ×${a.runtime.processCount}`
      : a.estMemoryBytes
        ? `🧠 ≈ ${human(a.estMemoryBytes)}`
        : `🧠 ${t("notRunning")}`;

  return (
    <>
      <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", marginBottom: 16 }}>
        <select
          className="select"
          style={{ minWidth: 280 }}
          value={app?.id ?? ""}
          onChange={(e) => setAppId(e.target.value)}
        >
          {sorted.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name} · 💾 {human(a.sizeBytes)}
            </option>
          ))}
        </select>
        {app && (
          <>
            <span className="tag" title={t("kvSize")}>💾 {human(app.sizeBytes)}</span>
            <span className="tag" title={t("thMemory")}>{memChip(app)}</span>
            {app.electronVersion && (
              <span className="tag" title={t("kvElectronVersion")}>🔷 Electron {app.electronVersion}</span>
            )}
            <span className="tag" title={t("kvAppVersion")}>v {app.appVersion ?? "-"}</span>
          </>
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
