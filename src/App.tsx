import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, human } from "./lib/api";
import { setLangFromSetting, useT } from "./lib/i18n";
import type {
  AiConfigView,
  AppRecord,
  Confidence,
  RiskDbInfo,
  ScanProgress,
  Settings,
  Suggestion,
} from "./types";

type Tab = "overview" | "apps" | "risk" | "settings";
type ConfFilter = "main" | "all" | Confidence;

const LEVEL_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  unknown: 0,
};

const PHASE_KEY: Record<string, "phaseEnumerate" | "phaseDetect" | "phaseVersion" | "phaseMerge" | "phaseAssess" | "phaseDone"> = {
  enumerate: "phaseEnumerate",
  detect: "phaseDetect",
  version: "phaseVersion",
  merge: "phaseMerge",
  assess: "phaseAssess",
  done: "phaseDone",
};

export default function App() {
  const t = useT();
  const [apps, setApps] = useState<AppRecord[]>([]);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [query, setQuery] = useState("");
  const [conf, setConf] = useState<ConfFilter>("main");
  const [selected, setSelected] = useState<AppRecord | null>(null);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [fromCache, setFromCache] = useState(false);
  const toastTimer = useRef<number | null>(null);

  const flash = useCallback((m: string) => {
    setToast(m);
    if (toastTimer.current !== null) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 3500);
  }, []);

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
        // 启动即有数据且未在扫描 → 来自缓存（秒开）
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

  // apps 刷新后同步抽屉数据；应用已消失（卸载/过滤变化）则关闭抽屉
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

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    let list = apps.filter((a) => {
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
    if (tab === "risk") {
      list = [...list].sort((a, b) => {
        const al = a.risk?.level ?? "unknown";
        const bl = b.risk?.level ?? "unknown";
        if (al !== bl) return LEVEL_ORDER[bl] - LEVEL_ORDER[al];
        return (b.risk?.score ?? 0) - (a.risk?.score ?? 0);
      });
    }
    return list;
  }, [apps, query, conf, tab]);

  const stats = useMemo(() => {
    const c = { confirmed: 0, likely: 0, unknown: 0, totalSize: 0 };
    const levels: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
    for (const a of apps) {
      c[a.confidence]++;
      c.totalSize += a.sizeBytes ?? 0;
      levels[a.risk?.level ?? "unknown"]++;
    }
    return { ...c, levels };
  }, [apps]);

  return (
    <div className="app">
      <div className="topbar">
        <h1>ElectronScope</h1>
        <span className="muted">{t("appSubtitle")}</span>
        {!scanning && fromCache && (
          <span className="muted" style={{ fontSize: 12 }}>
            · {t("cachedHint")}
          </span>
        )}
        <div className="spacer" />
        {scanning && progress && (
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <div
              className={"progress" + (progress.total === 0 ? " indeterminate" : "")}
            >
              <i
                style={
                  progress.total
                    ? { width: `${(progress.scanned / progress.total) * 100}%` }
                    : undefined
                }
              />
            </div>
            <span className="muted" style={{ fontSize: 12 }}>
              {t(PHASE_KEY[progress.phase] ?? "phaseDetect")} ·{" "}
              {progress.scanned}/{progress.total} · {progress.found} ✓
            </span>
          </div>
        )}
        {scanning ? (
          <button className="btn" onClick={() => api.cancelScan()}>
            {t("scanCancel")}
          </button>
        ) : (
          <button className="btn primary" onClick={startScan}>
            {apps.length ? t("scanRescan") : t("scanStart")}
          </button>
        )}
      </div>

      <div className="tabs">
        {(
          [
            ["overview", t("tabOverview")],
            ["apps", `${t("tabApps")} (${apps.length})`],
            ["risk", t("tabRisk")],
            ["settings", t("tabSettings")],
          ] as [Tab, string][]
        ).map(([k, label]) => (
          <div
            key={k}
            className={"tab" + (tab === k ? " active" : "")}
            onClick={() => setTab(k)}
          >
            {label}
          </div>
        ))}
      </div>

      <div className="content">
        {tab === "overview" && (
          <Overview stats={stats} apps={apps} onOpen={setSelected} />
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
                onChange={(e) => setConf(e.target.value as typeof conf)}
              >
                <option value="main">{t("confMain")}</option>
                <option value="confirmed">{t("confConfirmed")}</option>
                <option value="likely">{t("confLikely")}</option>
                <option value="unknown">{t("confUnknown")}</option>
                <option value="all">{t("confAll")}</option>
              </select>
              <div className="spacer" style={{ flex: 1 }} />
              <button className="btn" onClick={() => doExport("csv")}>CSV</button>
              <button className="btn" onClick={() => doExport("json")}>JSON</button>
              <button className="btn" onClick={() => doExport("html")}>HTML</button>
            </div>
            <AppTable apps={filtered} selected={selected} onOpen={setSelected} />
          </>
        )}
        {tab === "settings" && settings && (
          <SettingsPanel
            settings={settings}
            flash={flash}
            onSaved={async (s) => {
              const saved = await api.saveSettings(s);
              setSettings(saved);
              setLangFromSetting(saved.language);
              flash(t("settingsSaved"));
            }}
          />
        )}

        {apps.length === 0 && !scanning && tab !== "settings" && (
          <div className="empty">{t("emptyHint")}</div>
        )}
      </div>

      {selected && (
        <>
          <div className="overlay" onClick={() => setSelected(null)} />
          <DetailDrawer
            app={selected}
            settings={settings}
            onClose={() => setSelected(null)}
            flash={flash}
            onReveal={async (p) => {
              try {
                await api.reveal(p);
              } catch (e) {
                flash(t("exportFailed") + String(e));
              }
            }}
          />
        </>
      )}

      {toast && (
        <div
          style={{
            position: "fixed",
            bottom: 20,
            left: "50%",
            transform: "translateX(-50%)",
            background: "#111",
            color: "#fff",
            padding: "10px 18px",
            borderRadius: 10,
            zIndex: 30,
          }}
        >
          {toast}
        </div>
      )}
    </div>
  );
}

function Overview({
  stats,
  apps,
  onOpen,
}: {
  stats: {
    confirmed: number;
    likely: number;
    unknown: number;
    totalSize: number;
    levels: Record<string, number>;
  };
  apps: AppRecord[];
  onOpen: (a: AppRecord) => void;
}) {
  const t = useT();
  const top = [...apps].sort((a, b) => (b.sizeBytes ?? 0) - (a.sizeBytes ?? 0)).slice(0, 5);
  return (
    <>
      <div className="cards">
        <div className="card">
          <div className="n">{apps.length}</div>
          <div className="l">{t("overviewApps")}</div>
        </div>
        <div className="card">
          <div className="n conf-confirmed">{stats.confirmed}</div>
          <div className="l">{t("overviewConfirmed")}</div>
        </div>
        <div className="card">
          <div className="n" style={{ color: "var(--critical)" }}>
            {stats.levels.critical + stats.levels.high}
          </div>
          <div className="l">{t("overviewHighRisk")}</div>
        </div>
        <div className="card">
          <div className="n">{human(stats.totalSize)}</div>
          <div className="l">{t("overviewSize")}</div>
        </div>
      </div>
      <div className="section-title">{t("overviewTop")}</div>
      <AppTable apps={top} selected={null} onOpen={onOpen} />
    </>
  );
}

function AppTable({
  apps,
  selected,
  onOpen,
}: {
  apps: AppRecord[];
  selected: AppRecord | null;
  onOpen: (a: AppRecord) => void;
}) {
  const t = useT();
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t("thName")}</th>
            <th>{t("thPublisher")}</th>
            <th>{t("thAppVersion")}</th>
            <th>{t("thElectron")}</th>
            <th>{t("thChromium")}</th>
            <th>{t("thConfidence")}</th>
            <th className="num">{t("thSize")}</th>
            <th>{t("thRisk")}</th>
          </tr>
        </thead>
        <tbody>
          {apps.map((a) => {
            const lvl = a.risk?.level ?? "unknown";
            return (
              <tr
                key={a.id}
                className={selected?.id === a.id ? "selected" : ""}
                onClick={() => onOpen(a)}
              >
                <td>{a.name}</td>
                <td className="muted">{a.publisher ?? "-"}</td>
                <td>{a.appVersion ?? "-"}</td>
                <td>{a.electronVersion ?? <span className="muted">{t("verUnknown")}</span>}</td>
                <td className="muted">{a.chromiumVersion ?? "-"}</td>
                <td className={"conf-" + a.confidence}>{a.confidence}</td>
                <td className="num">{human(a.sizeBytes)}</td>
                <td>
                  <span className={"badge b-" + lvl}>
                    {lvl}
                    {a.risk ? " " + a.risk.score : ""}
                  </span>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function DetailDrawer({
  app,
  settings,
  onClose,
  onReveal,
  flash,
}: {
  app: AppRecord;
  settings: Settings | null;
  onClose: () => void;
  onReveal: (p: string) => void;
  flash: (m: string) => void;
}) {
  const t = useT();
  const [ai, setAi] = useState<Suggestion[] | null>(null);
  const [aiBusy, setAiBusy] = useState(false);

  const configured =
    !!settings?.aiBaseUrl && !!settings?.aiModel;

  const askAi = async (force: boolean) => {
    if (!configured) {
      flash(t("aiNeedConfig"));
      return;
    }
    const ev = app.electronVersion ?? "-";
    const text = t("aiConfirmText", {
      name: app.name,
      ver: app.appVersion ?? "-",
      platform: app.platform,
      ev,
      url: settings!.aiBaseUrl,
    });
    if (!window.confirm(`${t("aiConfirmTitle")}\n\n${text}`)) return;
    setAiBusy(true);
    try {
      const lang = settings?.language === "en" ? "en" : "zh";
      const out = await api.aiSuggest(app.id, lang, force);
      setAi(out);
    } catch (e) {
      flash(t("aiFailed") + String(e));
    } finally {
      setAiBusy(false);
    }
  };

  return (
    <div className="drawer">
      <div style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
        <div style={{ flex: 1 }}>
          <h2>{app.name}</h2>
          <div className="muted">{app.publisher ?? t("pubUnknown")}</div>
        </div>
        <button className="btn ghost" onClick={onClose}>
          ✕
        </button>
      </div>

      {app.notes.length > 0 && (
        <div className="note">{app.notes.join(" · ")}</div>
      )}

      <div className="kv">
        <b>{t("kvPlatformArch")}</b>
        <span>
          {app.platform} / {app.arch ?? "unknown"}
        </span>
        <b>{t("kvSource")}</b>
        <span>{app.source}</span>
        <b>{t("kvAppVersion")}</b>
        <span>{app.appVersion ?? "-"}</span>
        <b>{t("kvElectronVersion")}</b>
        <span>{app.electronVersion ?? t("verUnknown")}</span>
        <b>{t("kvChromiumVersion")}</b>
        <span>{app.chromiumVersion ?? "-"}</span>
        <b>{t("kvNodeVersion")}</b>
        <span>{app.nodeVersion ?? "-"}</span>
        <b>{t("kvSize")}</b>
        <span>{human(app.sizeBytes)}</span>
        <b>{t("kvConfidence")}</b>
        <span className={"conf-" + app.confidence}>{app.confidence}</span>
        <b>{t("kvInstallDir")}</b>
        <span style={{ wordBreak: "break-all" }}>{app.installDir}</span>
      </div>

      <div style={{ display: "flex", gap: 8 }}>
        <button className="btn" onClick={() => onReveal(app.installDir)}>
          {t("reveal")}
        </button>
      </div>

      <div className="section-title">{t("evidenceTitle")}</div>
      {app.evidence.map((e, i) => (
        <div className="ev" key={i}>
          <span className="w">
            {t("evidenceWeight")} {e.weight}
          </span>
          <span>{e.detail}</span>
        </div>
      ))}
      {app.evidence.length === 0 && <div className="muted">{t("evidenceNone")}</div>}

      {app.risk && (
        <>
          <div className="section-title">
            {t("riskTitle")}
            <span className={"badge b-" + app.risk.level}>
              {app.risk.level} {app.risk.score}
            </span>
            <span className="muted" style={{ fontSize: 12, marginLeft: 8 }}>
              {t("riskDbLabel")} {app.risk.dataVersion}
            </span>
          </div>
          {app.risk.reasons.map((r, i) => (
            <div className="reason" key={i}>
              <div>
                <b>{r.title}</b> <span className="p">+{r.points}</span>
              </div>
              <div className="muted">{r.detail}</div>
            </div>
          ))}
          {app.risk.reasons.length === 0 && (
            <div className="muted">{t("riskNone")}</div>
          )}
          {app.risk.vulns.length > 0 && (
            <>
              <div className="section-title">
                {t("vulnTitle")} ({app.risk.vulns.length})
              </div>
              {app.risk.vulns.map((v) => (
                <div className="reason" key={v.id}>
                  <div>
                    <span className={"badge b-" + (v.severity === "high" ? "high" : "medium")}>
                      {v.severity}
                    </span>{" "}
                    <b>{v.id}</b>
                    {v.fixedIn && (
                      <span className="muted">
                        {" "}
                        · {t("vulnFixedIn")} {v.fixedIn}
                      </span>
                    )}
                  </div>
                  <div className="muted">
                    {v.summary}
                    {v.inferred && (
                      <div style={{ fontSize: 12, opacity: 0.8 }}>{t("vulnInferred")}</div>
                    )}
                  </div>
                </div>
              ))}
            </>
          )}
        </>
      )}

      <div className="section-title">{t("aiSection")}</div>
      <div className="muted" style={{ fontSize: 13, marginBottom: 8 }}>
        {t("aiIntro")}
      </div>
      <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
        <button className="btn" onClick={() => askAi(false)} disabled={aiBusy}>
          {t("aiFind")}
        </button>
        {ai && !aiBusy && (
          <button className="btn ghost" onClick={() => askAi(true)}>
            {t("aiRefresh")}
          </button>
        )}
        {aiBusy && <span className="muted">{t("aiLoading")}</span>}
      </div>
      {ai && (
        <>
          <div
            style={{
              margin: "10px 0",
              padding: "8px 10px",
              background: "var(--critical-bg, #fff7f7)",
              border: "1px solid var(--critical, #b91c1c)",
              borderRadius: 8,
              fontSize: 13,
            }}
          >
            ⚠ {t("aiDisclaimer")}
          </div>
          {ai.map((s, i) => (
            <div className="reason" key={i}>
              <div>
                <b>{s.name}</b>
                {s.vendor && <span className="muted"> · {s.vendor}</span>}
                <span className="muted" style={{ fontSize: 12 }}>
                  {" "}
                  · [{s.platforms.join(", ")}] ·{" "}
                  {s.isElectron ? "Electron" : "non-Electron"} · effort: {s.migrationEffort}
                </span>
              </div>
              {s.why && <div>{s.why}</div>}
              {s.caveats && <div className="muted">⚠ {s.caveats}</div>}
            </div>
          ))}
        </>
      )}
    </div>
  );
}

function SettingsPanel({
  settings,
  onSaved,
  flash,
}: {
  settings: Settings;
  onSaved: (s: Settings) => Promise<void>;
  flash: (m: string) => void;
}) {
  const t = useT();
  const [s, setS] = useState<Settings>(settings);
  const [aiCfg, setAiCfg] = useState<AiConfigView | null>(null);
  const [riskDb, setRiskDb] = useState<RiskDbInfo | null>(null);
  const [keyInput, setKeyInput] = useState("");
  const [testing, setTesting] = useState(false);
  const [dbBusy, setDbBusy] = useState(false);

  useEffect(() => {
    api.getAiConfig().then(setAiCfg).catch(() => setAiCfg(null));
    api.getRiskDbInfo().then(setRiskDb).catch(() => setRiskDb(null));
  }, []);

  const dbStale = riskDb
    ? Date.now() - new Date(riskDb.generatedAt).getTime() > 90 * 24 * 3600 * 1000
    : false;

  const saveKey = async () => {
    if (!keyInput.trim()) return;
    try {
      const cfg = await api.setAiKey(keyInput.trim());
      setAiCfg(cfg);
      setKeyInput("");
      flash(t("settingsAiKeySaved"));
    } catch (e) {
      flash(String(e));
    }
  };

  const clearKey = async () => {
    try {
      await api.clearAiKey();
      const cfg = await api.getAiConfig();
      setAiCfg(cfg);
      flash(t("settingsAiKeyCleared"));
    } catch (e) {
      flash(String(e));
    }
  };

  const testConn = async () => {
    setTesting(true);
    try {
      // 用当前输入框的值测试（未保存也可测）
      const msg = await api.testAiConnection(s.aiBaseUrl, s.aiModel);
      flash(msg);
    } catch (e) {
      flash(String(e));
    } finally {
      setTesting(false);
    }
  };

  const updateDb = async (reset: boolean) => {
    setDbBusy(true);
    try {
      const info = reset ? await api.resetRiskDb() : await api.updateRiskDb();
      setRiskDb(info);
      if (!reset) flash(t("riskUpdated"));
    } catch (e) {
      flash(t("riskUpdateFailed") + String(e));
    } finally {
      setDbBusy(false);
    }
  };

  return (
    <div className="settings-row">
      <label>
        <input
          type="checkbox"
          checked={s.deepFilesystem}
          onChange={(e) => setS({ ...s, deepFilesystem: e.target.checked })}
        />{" "}
        {t("settingsDeep")}
      </label>
      <div className="hint">{t("settingsDeepHint")}</div>

      <label>{t("extraRoots")}</label>
      {s.extraRoots.length === 0 && (
        <div className="muted" style={{ fontSize: 13 }}>
          {t("extraRootsEmpty")}
        </div>
      )}
      {s.extraRoots.map((r) => (
        <div key={r} style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 4 }}>
          <span style={{ flex: 1, wordBreak: "break-all", fontSize: 13 }}>{r}</span>
          <button
            className="btn ghost"
            onClick={() => setS({ ...s, extraRoots: s.extraRoots.filter((x) => x !== r) })}
          >
            {t("extraRootsRemove")}
          </button>
        </div>
      ))}
      <div style={{ marginTop: 6 }}>
        <button
          className="btn"
          onClick={async () => {
            try {
              const d = await api.pickFolder();
              if (d) {
                setS({ ...s, extraRoots: [...new Set([...s.extraRoots, String(d)])] });
              }
            } catch (e) {
              flash(String(e));
            }
          }}
        >
          {t("extraRootsAdd")}
        </button>
      </div>
      <div className="hint">{t("extraRootsHint")}</div>

      <label>{t("settingsLang")}</label>
      <select className="select" value={s.language} onChange={(e) => setS({ ...s, language: e.target.value })}>
        <option value="auto">Auto</option>
        <option value="zh">中文</option>
        <option value="en">English</option>
      </select>

      <div className="section-title">{t("settingsAiTitle")}</div>
      <label>{t("settingsAiBaseUrl")}</label>
      <input
        className="input"
        placeholder={t("settingsAiBaseUrlPh")}
        value={s.aiBaseUrl}
        onChange={(e) => setS({ ...s, aiBaseUrl: e.target.value })}
      />
      <label>{t("settingsAiModel")}</label>
      <input
        className="input"
        value={s.aiModel}
        onChange={(e) => setS({ ...s, aiModel: e.target.value })}
      />
      <label>{t("settingsAiTimeout")}</label>
      <input
        className="input"
        type="number"
        min={5}
        max={300}
        value={s.aiTimeoutSecs}
        onChange={(e) => setS({ ...s, aiTimeoutSecs: Number(e.target.value) || 30 })}
      />
      <label>
        {t("settingsAiKey")}
        {aiCfg && (
          <span
            className="muted"
            style={{ marginLeft: 8, fontSize: 12 }}
          >
            {aiCfg.hasKey ? `${t("hasKey")} (${aiCfg.keyMask})` : t("noKey")}
          </span>
        )}
      </label>
      <div style={{ display: "flex", gap: 8 }}>
        <input
          className="input"
          type="password"
          placeholder={t("settingsAiKeyPh")}
          value={keyInput}
          onChange={(e) => setKeyInput(e.target.value)}
        />
        <button className="btn" onClick={saveKey} disabled={!keyInput.trim()}>
          {t("settingsAiSetKey")}
        </button>
        <button className="btn ghost" onClick={clearKey} disabled={!aiCfg?.hasKey}>
          {t("settingsAiClearKey")}
        </button>
        <button className="btn ghost" onClick={testConn} disabled={testing}>
          {testing ? t("settingsAiTesting") : t("settingsAiTest")}
        </button>
      </div>
      <div className="hint">{t("settingsAiHint")}</div>

      <div className="section-title">{t("settingsRiskTitle")}</div>
      {riskDb && (
        <div className="kv" style={{ marginBottom: 8 }}>
          <b>{t("riskDbLabel")}</b>
          <span>
            {riskDb.dataVersion} ({riskDb.origin === "user" ? t("riskOriginUser") : t("riskOriginBuiltin")})
          </span>
          <b>{t("riskLatest")}</b>
          <span>
            Electron {riskDb.latestStableMajor} · window {riskDb.supportedWindow}
          </span>
          <b>{t("riskEntries")}</b>
          <span>{riskDb.vulnCount}</span>
        </div>
      )}
      {dbStale && <div className="hint">⏰ {t("riskStale")}</div>}
      <div style={{ display: "flex", gap: 8 }}>
        <button className="btn" onClick={() => updateDb(false)} disabled={dbBusy}>
          {dbBusy ? t("riskUpdating") : t("riskUpdate")}
        </button>
        <button className="btn ghost" onClick={() => updateDb(true)} disabled={dbBusy}>
          {t("riskReset")}
        </button>
      </div>

      <div style={{ marginTop: 20 }}>
        <button className="btn primary" onClick={() => onSaved(s)}>
          {t("settingsSave")}
        </button>
      </div>
    </div>
  );
}
