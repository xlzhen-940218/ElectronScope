import { useT } from "../lib/i18n";
import type { AppRecord, VulnHit } from "../types";
import { AppTable } from "./AppTable";

/** 风险视图：EOL/均分摘要 + 漏洞按条目聚合 + 风险降序表格。 */
export function RiskView({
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
  const eol = apps.filter((a) => a.risk?.eol).length;
  const scored = apps.filter((a) => a.risk && a.risk.level !== "unknown");
  const avgScore =
    scored.length > 0
      ? Math.round(scored.reduce((s, a) => s + (a.risk?.score ?? 0), 0) / scored.length)
      : 0;

  // 漏洞按条目聚合：id -> { severity, inferred, apps[] }
  const agg = new Map<string, { sev: string; inferred: boolean; apps: string[] }>();
  for (const a of apps) {
    for (const v of a.risk?.vulns ?? []) {
      const cur = agg.get(v.id) ?? { sev: v.severity, inferred: v.inferred, apps: [] };
      if (!cur.apps.includes(a.name)) cur.apps.push(a.name);
      agg.set(v.id, cur);
    }
  }
  const vulnRows: (VulnHit & { count: number; apps: string[] })[] = [...agg.entries()]
    .map(([id, v]) => ({
      id,
      severity: v.sev,
      inferred: v.inferred,
      summary: "",
      fixedIn: null,
      count: v.apps.length,
      apps: v.apps,
    }))
    .sort((a, b) => b.count - a.count);

  return (
    <>
      <div className="cards">
        <div className="card stat">
          <div className="n" style={{ color: eol > 0 ? "var(--critical)" : undefined }}>
            {eol}
          </div>
          <div className="l">{t("eolCount")}</div>
        </div>
        <div className="card stat">
          <div className="n">{avgScore}</div>
          <div className="l">{t("avgScore")}</div>
        </div>
        <div className="card stat">
          <div className="n">{vulnRows.length}</div>
          <div className="l">{t("vulnAgg")}</div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 20 }}>
        <h3>{t("vulnAgg")}</h3>
        <div className="hint" style={{ marginBottom: 8 }}>
          {t("vulnAggHint")}
        </div>
        {vulnRows.length === 0 ? (
          <div className="muted" style={{ fontSize: 13 }}>
            {t("noVulns")}
          </div>
        ) : (
          vulnRows.map((v) => (
            <div key={v.id} className="vuln">
              <div className="meta">
                <span className={"badge b-" + v.severity}>{v.severity}</span>
                <b>{v.id}</b>
                <span className="muted">
                  × {v.count} {t("vulnAffectedApps")}
                </span>
                {v.inferred && <span className="tag">inferred</span>}
              </div>
              <div className="muted" style={{ fontSize: 12 }}>
                {v.apps.join(" · ")}
              </div>
            </div>
          ))
        )}
      </div>

      <AppTable
        apps={apps}
        selectedId={null}
        onOpen={onOpen}
        onReveal={onReveal}
        onOpenAi={onOpenAi}
      />
    </>
  );
}
