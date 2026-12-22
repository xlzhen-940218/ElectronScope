import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AiPage } from "./components/AiPage";
import { AppTable } from "./components/AppTable";
import { DetailDrawer } from "./components/DetailDrawer";
import { Overview } from "./components/Overview";
import { RiskView } from "./components/RiskView";
import { ScanProgress } from "./components/ScanProgress";
import { SettingsPanel } from "./components/SettingsPanel";
import { Sidebar, type Tab } from "./components/Sidebar";
import { Toast } from "./components/Toast";
import { api } from "./lib/api";
import { setLangFromSetting, useT } from "./lib/i18n";
import type { AppRecord, Confidence, ScanProgress as ProgressData, Settings } from "./types";

type ConfFilter = "main" | "all" | Confidence;

export default function App() {
  const t = useT();
  const [apps, setApps] = useState<AppRecord[]>([]);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ProgressData | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [query, setQuery] = useState("");
  const [conf, setConf] = useState<ConfFilter>("main");
  const [selected, setSelected] = useState<AppRecord | null>(null);
  const [aiAutoOpen, setAiAutoOpen] = useState(false);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [fromCache, setFromCache] = useState(false);
  const toastTimer = useRef<number | null>(null);

  const flash = useCallback((m: string) => {
    setToast(m);
    if (toastTimer.current !== null) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 3500);
  }, []);

  // 主题：settings.theme + 跟随系统
  useEffect(() => {
    const apply = () => {
      const pref = settings?.theme ?? "auto";
      const sysDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
      document.documentElement.dataset.theme =
        pref === "auto" ? (sysDark ? "dark" : "light") : pref;
    };
    apply();
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [settings?.theme]);

  const reload = useCallback(async () => {
    setApps(await api.getApps());
  }, []);

  useEffect(() => {
    (async () => {
      try {
        const st = await api.scanStatus();
        setScanning(st.scanning);
        const loaded = await api.getApps();
        setApps(loaded);
        if (!st.scanning && loaded.length > 0) setFromCache(true);
        const s = await api.getSettings();
        setSettings(s);
        setLangFromSetting(s.language);
      } catch (e) {
        flash(t("initFailed") + String(e));
      }
    })();
    const un1 = api.onProgress((p) => setProgress(p));
    const un2 = api.onFinished(async () => {
      setScanning(false);
      setProgress(null);
      setFromCache(false);
      await reload();
      flash(t("scanDone"));
    });
    return () => {
      un1.then((f) => f());
      un2.then((f) => f());
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reload]);

  // apps 刷新后同步抽屉数据；应用已消失则关闭抽屉
  useEffect(() => {
    setSelected((cur) => {
      if (!cur) return cur;
      return apps.find((a) => a.id === cur.id) ?? null;
    });
  }, [apps]);

  const startScan = async () => {
    setScanning(true);
    setFromCache(false);
    setTab("apps");
    try {
      await api.startScan({
        deepFilesystem: settings?.deepFilesystem ?? true,
        extraRoots: settings?.extraRoots ?? [],
      });
    } catch (e) {
      setScanning(false);
      flash(t("scanStartFailed") + String(e));
    }
  };

  const doExport = async (fmt: "json" | "csv" | "html") => {
    try {
      const r = await api.exportReport(fmt, true);
      if (r) flash(t("exportOk") + r);
    } catch (e) {
      flash(t("exportFailed") + String(e));
    }
  };

  const doReveal = useCallback(
    async (p: string) => {
      try {
        await api.reveal(p);
      } catch (e) {
        flash(t("revealFailed") + String(e));
      }
    },
    [flash, t],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return apps.filter((a) => {
      if (conf === "main") {
        // 默认视图隐藏未确认应用（PLAN §6.1）
        if (a.confidence === "unknown") return false;
      } else if (conf !== "all" && a.confidence !== conf) {
        return false;
      }
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        (a.publisher ?? "").toLowerCase().includes(q) ||
        (a.electronVersion ?? "").toLowerCase().includes(q)
      );
    });
  }, [apps, query, conf]);

  const riskSorted = useMemo(() => {
    return [...filtered].sort((a, b) => {
      const al = a.risk?.level ?? "unknown";
      const bl = b.risk?.level ?? "unknown";
      const order: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
      if (al !== bl) return order[bl] - order[al];
      return (b.risk?.score ?? 0) - (a.risk?.score ?? 0);
    });
  }, [filtered]);

  const titles: Record<Tab, { title: string; sub: string }> = {
    overview: { title: t("pageOverview"), sub: t("subtitleOverview") },
    apps: { title: t("pageApps"), sub: t("subtitleApps") },
    ai: { title: t("pageAi"), sub: t("subtitleAi") },
    risk: { title: t("pageRisk"), sub: t("subtitleRisk") },
    settings: { title: t("pageSettings"), sub: t("subtitleSettings") },
  };

  return (
    <div className="shell">
      <Sidebar
        tab={tab}
        onTab={setTab}
        scanning={scanning}
        appsCount={apps.length}
        onStartScan={startScan}
        onCancel={() => api.cancelScan()}
      />

      <div className="main">
        <header className="page-head">
          <div>
            <h1>{titles[tab].title}</h1>
            <div className="sub">
              {titles[tab].sub}
              {fromCache && ` · ${t("cachedHint")}`}
            </div>
          </div>
          <div className="spacer" />
          <div className="page-actions">
            {scanning && progress && <ScanProgress progress={progress} />}
          </div>
        </header>

        <div className="page-body">
          {tab === "overview" && (
            <Overview
              apps={filtered}
              onOpen={(a) => {
                setAiAutoOpen(false);
                setSelected(a);
              }}
              onReveal={doReveal}
              onOpenAi={(a) => {
                setAiAutoOpen(true);
                setSelected(a);
              }}
            />
          )}

          {tab === "ai" && settings && (
            <AiPage apps={filtered} settings={settings} flash={flash} />
          )}

          {(tab === "apps" || tab === "risk") && (
            <>
              <div className="toolbar">
                <input
                  className="input"
                  placeholder={t("searchPlaceholder")}
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
                <select
                  className="select"
                  value={conf}
                  onChange={(e) => setConf(e.target.value as ConfFilter)}
                >
                  <option value="main">{t("confMain")}</option>
                  <option value="confirmed">{t("confConfirmed")}</option>
                  <option value="likely">{t("confLikely")}</option>
                  <option value="unknown">{t("confUnknown")}</option>
                  <option value="all">{t("confAll")}</option>
                </select>
                <div style={{ flex: 1 }} />
                <button className="btn sm" onClick={() => doExport("csv")}>CSV</button>
                <button className="btn sm" onClick={() => doExport("json")}>JSON</button>
                <button className="btn sm" onClick={() => doExport("html")}>HTML</button>
              </div>
              {tab === "apps" ? (
                <AppTable
                  apps={filtered}
                  selectedId={selected?.id ?? null}
                  onOpen={(a) => {
                    setAiAutoOpen(false);
                    setSelected(a);
                  }}
                  onReveal={doReveal}
                  onOpenAi={(a) => {
                    setAiAutoOpen(true);
                    setSelected(a);
                  }}
                />
              ) : (
                <RiskView
                  apps={riskSorted}
                  onOpen={(a) => {
                    setAiAutoOpen(false);
                    setSelected(a);
                  }}
                  onReveal={doReveal}
                  onOpenAi={(a) => {
                    setAiAutoOpen(true);
                    setSelected(a);
                  }}
                />
              )}
            </>
          )}

          {tab === "settings" && settings && (
            <SettingsPanel
              settings={settings}
              onSaved={async (s) => {
                const saved = await api.saveSettings(s);
                setSettings(saved);
                setLangFromSetting(saved.language);
                flash(t("settingsSaved"));
              }}
              flash={flash}
            />
          )}

          {apps.length === 0 && !scanning && tab !== "settings" && (
            <div className="empty">
              <div className="big">⚛</div>
              <div className="title">{t("emptyHint")}</div>
              <div>{t("scanStart")} →</div>
            </div>
          )}
        </div>
      </div>

      {selected && (
        <DetailDrawer
          app={selected}
          settings={settings}
          onClose={() => {
            setSelected(null);
            setAiAutoOpen(false);
          }}
          onReveal={doReveal}
          flash={flash}
          autoOpenAi={aiAutoOpen}
        />
      )}

      {toast && <Toast message={toast} />}
    </div>
  );
}
