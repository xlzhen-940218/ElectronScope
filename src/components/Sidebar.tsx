import { useT } from "../lib/i18n";

export type Tab = "overview" | "apps" | "ai" | "risk" | "settings";

/** 原子轨道品牌图标（与 app.png 同款意象的内联 SVG）。 */
function AtomIcon({ size = 30 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true">
      <rect x="2" y="2" width="60" height="60" rx="14" fill="#141a30" />
      <g fill="none" stroke="#38e0ff" strokeWidth="2.4" opacity="0.95">
        <ellipse cx="32" cy="32" rx="20" ry="8" transform="rotate(30 32 32)" />
        <ellipse cx="32" cy="32" rx="20" ry="8" transform="rotate(-30 32 32)" />
      </g>
      <circle cx="32" cy="32" r="4.2" fill="#7af0ff" />
      <circle cx="15" cy="24" r="2.6" fill="#ffffff" />
      <circle cx="49" cy="40" r="2.6" fill="#ffffff" />
    </svg>
  );
}

export function Sidebar({
  tab,
  onTab,
  scanning,
  appsCount,
  onStartScan,
  onCancel,
}: {
  tab: Tab;
  onTab: (t: Tab) => void;
  scanning: boolean;
  appsCount: number;
  onStartScan: () => void;
  onCancel: () => void;
}) {
  const t = useT();
  const items: { key: Tab; label: string; ico: string; count?: number }[] = [
    { key: "overview", label: t("tabOverview"), ico: "◧" },
    { key: "apps", label: t("tabApps"), ico: "▤", count: appsCount },
    { key: "ai", label: t("tabAi"), ico: "⚡" },
    { key: "risk", label: t("tabRisk"), ico: "⚠" },
    { key: "settings", label: t("tabSettings"), ico: "⚙" },
  ];
  return (
    <nav className="sidebar">
      <div className="brand">
        <AtomIcon />
        <div>
          <div className="name">ElectronScope</div>
          <div className="muted" style={{ fontSize: 11 }}>
            {t("appSubtitle")}
          </div>
        </div>
      </div>
      <div className="nav-group">{t("navMenu")}</div>
      {items.map((it) => (
        <button
          key={it.key}
          className={"nav-item" + (tab === it.key ? " active" : "")}
          onClick={() => onTab(it.key)}
        >
          <span className="ico">{it.ico}</span>
          <span>{it.label}</span>
          {it.count !== undefined && <span className="count">{it.count}</span>}
        </button>
      ))}
      <div className="spacer" />
      <div className="scan-box">
        {scanning ? (
          <button className="btn" onClick={onCancel}>
            {t("scanCancel")}
          </button>
        ) : (
          <button className="btn primary" onClick={onStartScan}>
            {appsCount > 0 ? t("scanRescan") : t("scanStart")}
          </button>
        )}
      </div>
    </nav>
  );
}
