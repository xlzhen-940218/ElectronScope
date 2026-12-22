import { human } from "../lib/api";
import { useT } from "../lib/i18n";
import type { AppRecord } from "../types";
import { AppTable } from "./AppTable";
import { DistributionBar } from "./DistributionBar";

const RISK_COLORS: Record<string, string> = {
  critical: "#b42318",
  high: "#eaaa08",
  medium: "#f79009",
  low: "#12b76a",
  unknown: "#98a2b3",
};

export function Overview({
  apps,
  onOpen,
  onReveal,
  onOpenAi,
}: {
  apps: AppRecord[];
  onOpen: (a: AppRecord) => void;
  onReveal: (p: string) => void;
  onOpenAi: (a: AppRecord) => void;
}) {
  const t = useT();
  const totalSize = apps.reduce((s, a) => s + (a.sizeBytes ?? 0), 0);
  const confirmed = apps.filter((a) => a.confidence === "confirmed").length;
  const highRisk = apps.filter(
    (a) => a.risk?.level === "critical" || a.risk?.level === "high",
  ).length;
  const eol = apps.filter((a) => a.risk?.eol).length;
  const scored = apps.filter((a) => a.risk && a.risk.level !== "unknown");
  const avgScore =
    scored.length > 0
      ? Math.round(scored.reduce((s, a) => s + (a.risk?.score ?? 0), 0) / scored.length)
      : 0;

  // 风险等级分布
  const riskItems = (["critical", "high", "medium", "low", "unknown"] as const).map((lv) => ({
    label: t(("riskLevel" + lv.charAt(0).toUpperCase() + lv.slice(1)) as "riskLevelCritical"),
    count: apps.filter((a) => (a.risk?.level ?? "unknown") === lv).length,
    color: RISK_COLORS[lv],
  }));

  // Electron 主版本分布（Top 8 + 其他）
  const majorCount = new Map<number, number>();
  for (const a of apps) {
    const m = Number((a.electronVersion ?? "").split(".")[0]);
    if (m > 0) majorCount.set(m, (majorCount.get(m) ?? 0) + 1);
  }
  const majors = [...majorCount.entries()].sort((a, b) => b[0] - a[0]);
  const topMajors = majors.slice(0, 8);
  const restSum = majors.slice(8).reduce((s, [, c]) => s + c, 0);
  const electronItems = [
    ...topMajors.map(([m, c], i) => ({
      label: `Electron ${m}`,
      count: c,
      color: `hsl(212 72% ${Math.max(34, 52 - i * 5)}%)`,
    })),
    ...(restSum > 0
      ? [{ label: `${t("distElectron")} +`, count: restSum, color: "#98a2b3" }]
      : []),
  ];

  const top = [...apps].sort((a, b) => (b.sizeBytes ?? 0) - (a.sizeBytes ?? 0)).slice(0, 5);
  const running = apps.filter((a) => a.runtime);
  const runtimeTotal = running.reduce((s, a) => s + (a.runtime?.privateBytes ?? 0), 0);
  const runtimeProcs = running.reduce((s, a) => s + (a.runtime?.processCount ?? 0), 0);

  return (
    <>
      <div className="cards">
        <div className="card stat">
          <div className="n">{apps.length}</div>
          <div className="l">{t("overviewApps")}</div>
        </div>
        <div className="card stat">
          <div className="n conf-confirmed">{confirmed}</div>
          <div className="l">{t("overviewConfirmed")}</div>
        </div>
        <div className="card stat">
          <div className="n" style={{ color: highRisk > 0 ? "var(--critical)" : undefined }}>
            {highRisk}
          </div>
          <div className="l">{t("overviewHighRisk")}</div>
          <div className="d">
            {t("eolCount")}: {eol} · {t("avgScore")}: {avgScore}
          </div>
        </div>
        <div className="card stat">
          <div className="n">{human(totalSize)}</div>
          <div className="l">{t("overviewSize")}</div>
        </div>
        <div className="card stat">
          <div className="n">{running.length > 0 ? human(runtimeTotal) : "-"}</div>
          <div className="l">{t("runtimeTotal")}</div>
          <div className="d">
            {running.length > 0
              ? `${running.length} ${t("overviewApps")} · ${runtimeProcs} ${t("procCountShort")}`
              : t("notRunning")}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <DistributionBar title={t("distRisk")} items={riskItems} emptyText={t("distEmpty")} />
        <DistributionBar
          title={t("distElectron")}
          items={electronItems}
          emptyText={t("distEmpty")}
        />
      </div>

      <div className="section-title">{t("overviewTop")}</div>
      <AppTable
        apps={top}
        selectedId={null}
        onOpen={onOpen}
        onReveal={onReveal}
        onOpenAi={onOpenAi}
      />
    </>
  );
}
