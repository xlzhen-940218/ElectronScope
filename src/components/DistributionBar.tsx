/** 纯 CSS 堆叠分布条 + 图例（概览页 Electron 版本 / 风险分布用）。 */
export interface DistItem {
  label: string;
  count: number;
  color: string;
}

export function DistributionBar({
  title,
  items,
  emptyText,
}: {
  title: string;
  items: DistItem[];
  emptyText: string;
}) {
  const total = items.reduce((s, it) => s + it.count, 0);
  return (
    <div className="card">
      <h3>{title}</h3>
      {total === 0 ? (
        <div className="muted" style={{ fontSize: 13 }}>
          {emptyText}
        </div>
      ) : (
        <>
          <div className="dist-bar">
            {items
              .filter((it) => it.count > 0)
              .map((it) => (
                <i
                  key={it.label}
                  style={{ width: `${(it.count / total) * 100}%`, background: it.color }}
                  title={`${it.label}: ${it.count}`}
                />
              ))}
          </div>
          <div className="dist-legend">
            {items
              .filter((it) => it.count > 0)
              .map((it) => (
                <span key={it.label}>
                  <span className="dot" style={{ background: it.color }} />
                  {it.label} <span className="cnt">({it.count})</span>
                </span>
              ))}
          </div>
        </>
      )}
    </div>
  );
}
