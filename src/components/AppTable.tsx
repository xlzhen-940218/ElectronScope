import { useMemo, useRef, useState } from "react";
import { human } from "../lib/api";
import { useT } from "../lib/i18n";
import type { AppRecord } from "../types";

type SortKey =
  | "name"
  | "publisher"
  | "appVersion"
  | "electronVersion"
  | "sizeBytes"
  | "memory"
  | "risk";
const ROW_H = 38;
const VIRTUAL_THRESHOLD = 200;
const OVERSCAN = 8;

export function AppTable({
  apps,
  selectedId,
  onOpen,
  onReveal,
  onOpenAi,
}: {
  apps: AppRecord[];
  selectedId: string | null;
  onOpen: (a: AppRecord) => void;
  onReveal: (p: string) => void;
  onOpenAi?: (a: AppRecord) => void;
}) {
  const t = useT();
  const [sort, setSort] = useState<{ key: SortKey; dir: 1 | -1 } | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewH, setViewH] = useState(600);

  const sorted = useMemo(() => {
    if (!sort) return apps;
    const { key, dir } = sort;
    const val = (a: AppRecord): string | number => {
      switch (key) {
        case "name":
          return a.name.toLowerCase();
        case "publisher":
          return (a.publisher ?? "").toLowerCase();
        case "appVersion":
          return a.appVersion ?? "";
        case "electronVersion":
          return a.electronVersion ?? "";
        case "sizeBytes":
          return a.sizeBytes ?? 0;
        case "memory":
          return a.runtime?.privateBytes ?? a.estMemoryBytes ?? -1;
        case "risk":
          return a.risk?.score ?? -1;
      }
    };
    return [...apps].sort((a, b) => {
      const va = val(a);
      const vb = val(b);
      if (typeof va === "number" && typeof vb === "number") return (va - vb) * dir;
      return String(va).localeCompare(String(vb)) * dir;
    });
  }, [apps, sort]);

  const toggleSort = (key: SortKey) => {
    setSort((cur) =>
      cur?.key === key ? (cur.dir === 1 ? { key, dir: -1 } : null) : { key, dir: 1 },
    );
  };
  const arrow = (key: SortKey) =>
    sort?.key === key ? (sort.dir === 1 ? "▲" : "▼") : "";

  // 轻量虚拟滚动：行数超阈值时窗口化渲染
  const virtual = sorted.length > VIRTUAL_THRESHOLD;
  const start = virtual ? Math.max(0, Math.floor(scrollTop / ROW_H) - OVERSCAN) : 0;
  const end = virtual
    ? Math.min(sorted.length, Math.ceil((scrollTop + viewH) / ROW_H) + OVERSCAN)
    : sorted.length;
  const slice = virtual ? sorted.slice(start, end) : sorted;

  const Th = ({
    k,
    label,
    num,
    width,
  }: {
    k: SortKey;
    label: string;
    num?: boolean;
    width?: number;
  }) => (
    <th
      className={"sortable" + (num ? " num" : "")}
      style={width ? { width } : undefined}
      onClick={() => toggleSort(k)}
    >
      {label}
      <span className="arrow">{arrow(k)}</span>
    </th>
  );

  return (
    <>
      <div className="table-count">{t("tableCount", { total: String(sorted.length), hidden: "" })}</div>
      <div
        className="table-wrap"
        ref={(el) => {
          wrapRef.current = el;
          if (el && el.clientHeight !== viewH) setViewH(el.clientHeight);
        }}
        onScroll={(e) => setScrollTop((e.target as HTMLDivElement).scrollTop)}
      >
        <table className="fixed">
          <thead>
            <tr>
              <Th k="name" label={t("thName")} />
              <Th k="publisher" label={t("thPublisher")} width={110} />
              <Th k="appVersion" label={t("thAppVersion")} width={92} />
              <Th k="electronVersion" label={t("thElectron")} width={92} />
              <Th k="sizeBytes" label={t("thSize")} num width={86} />
              <Th k="memory" label={t("thMemory")} num width={116} />
              <Th k="risk" label={t("thRisk")} num width={104} />
              <th style={{ width: 150 }}>{t("thAction")}</th>
            </tr>
          </thead>
          <tbody>
            {virtual && start > 0 && (
              <tr style={{ height: start * ROW_H }}>
                <td colSpan={8} />
              </tr>
            )}
            {slice.map((a) => {
              const lvl = a.risk?.level ?? "unknown";
              return (
                <tr
                  key={a.id}
                  className={selectedId === a.id ? "selected" : ""}
                  onClick={() => onOpen(a)}
                >
                  <td style={{ fontWeight: 600 }} title={a.name}>
                    {a.name}
                  </td>
                  <td className="muted" title={a.publisher ?? ""}>
                    {a.publisher ?? "-"}
                  </td>
                  <td className="mono">{a.appVersion ?? "-"}</td>
                  <td className="mono">
                    {a.electronVersion ?? <span className="muted">{t("verUnknown")}</span>}
                  </td>
                  <td className="num">{human(a.sizeBytes)}</td>
                  <td className="num">
                    {a.runtime ? (
                      <span title={`${t("procCount", { n: a.runtime.processCount })}`}>
                        {human(a.runtime.privateBytes)}
                        <span className="muted" style={{ fontSize: 11 }}>
                          {" "}
                          ×{a.runtime.processCount}
                        </span>
                      </span>
                    ) : a.estMemoryBytes ? (
                      <span className="muted" title={t("memEstHint")}>
                        ≈ {human(a.estMemoryBytes)}
                      </span>
                    ) : (
                      <span className="muted">-</span>
                    )}
                  </td>
                  <td>
                    <span className={"badge b-" + lvl}>
                      {lvl}
                      {a.risk ? " " + a.risk.score : ""}
                    </span>
                  </td>
                  <td className="row-actions">
                    <button
                      className="btn sm"
                      title={t("aiFind")}
                      onClick={(e) => {
                        e.stopPropagation();
                        onOpenAi?.(a);
                      }}
                    >
                      平替
                    </button>
                    <button
                      className="btn ghost sm"
                      title={t("reveal")}
                      onClick={(e) => {
                        e.stopPropagation();
                        onReveal(a.installDir);
                      }}
                    >
                      📂
                    </button>
                  </td>
                </tr>
              );
            })}
            {slice.length === 0 && (
              <tr>
                <td colSpan={8} className="muted" style={{ textAlign: "center", padding: 32 }}>
                  {t("emptyHint")}
                </td>
              </tr>
            )}
            {virtual && end < sorted.length && (
              <tr style={{ height: (sorted.length - end) * ROW_H }}>
                <td colSpan={8} />
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}
