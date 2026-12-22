import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { useT } from "../lib/i18n";
import type { AiConfigView, RiskDbInfo, Settings } from "../types";

/** 设置页：分区卡片（扫描 / 外观 / AI 替代品 / 风险库）。 */
export function SettingsPanel({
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

  const save = async () => {
    try {
      await onSaved(s);
    } catch (e) {
      flash(String(e));
    }
  };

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
      setAiCfg(await api.getAiConfig());
      flash(t("settingsAiKeyCleared"));
    } catch (e) {
      flash(String(e));
    }
  };

  const testConn = async () => {
    setTesting(true);
    try {
      // 用当前输入框的值测试（未保存也可测）
      flash(await api.testAiConnection(s.aiBaseUrl, s.aiModel));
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

  const addFolder = async () => {
    try {
      const d = await api.pickFolder();
      if (d) setS({ ...s, extraRoots: [...new Set([...s.extraRoots, String(d)])] });
    } catch (e) {
      flash(String(e));
    }
  };

  return (
    <div className="settings-page">
      {/* ---- 扫描 ---- */}
      <div className="card">
        <h3>{t("cardScan")}</h3>
        <div className="row">
          <label className="check">
            <input
              type="checkbox"
              checked={s.deepFilesystem}
              onChange={(e) => setS({ ...s, deepFilesystem: e.target.checked })}
            />
            {t("settingsDeep")}
          </label>
          <div className="hint">{t("settingsDeepHint")}</div>
        </div>
        <div className="row">
          <label>{t("extraRoots")}</label>
          {s.extraRoots.length === 0 && (
            <div className="muted" style={{ fontSize: 13 }}>
              {t("extraRootsEmpty")}
            </div>
          )}
          {s.extraRoots.map((r) => (
            <div className="path-row" key={r}>
              <span className="p">{r}</span>
              <button
                className="btn ghost sm"
                onClick={() => setS({ ...s, extraRoots: s.extraRoots.filter((x) => x !== r) })}
              >
                {t("extraRootsRemove")}
              </button>
            </div>
          ))}
          <div className="row-inline">
            <button className="btn sm" onClick={addFolder}>
              {t("extraRootsAdd")}
            </button>
          </div>
          <div className="hint">{t("extraRootsHint")}</div>
        </div>
      </div>

      {/* ---- 外观与语言 ---- */}
      <div className="card">
        <h3>{t("cardAppearance")}</h3>
        <div className="row">
          <label>{t("themeLabel")}</label>
          <select
            className="select"
            value={s.theme}
            onChange={(e) => setS({ ...s, theme: e.target.value })}
          >
            <option value="auto">{t("themeAuto")}</option>
            <option value="light">{t("themeLight")}</option>
            <option value="dark">{t("themeDark")}</option>
          </select>
        </div>
        <div className="row">
          <label>{t("settingsLang")}</label>
          <select
            className="select"
            value={s.language}
            onChange={(e) => setS({ ...s, language: e.target.value })}
          >
            <option value="auto">Auto</option>
            <option value="zh">中文</option>
            <option value="en">English</option>
          </select>
        </div>
      </div>

      {/* ---- AI 替代品 ---- */}
      <div className="card">
        <h3>{t("settingsAiTitle")}</h3>
        <div className="row">
          <label>{t("settingsAiBaseUrl")}</label>
          <input
            className="input"
            style={{ width: "100%" }}
            placeholder={t("settingsAiBaseUrlPh")}
            value={s.aiBaseUrl}
            onChange={(e) => setS({ ...s, aiBaseUrl: e.target.value })}
          />
        </div>
        <div className="row">
          <label>{t("settingsAiModel")}</label>
          <input
            className="input"
            style={{ width: "100%" }}
            value={s.aiModel}
            onChange={(e) => setS({ ...s, aiModel: e.target.value })}
          />
        </div>
        <div className="row">
          <label>{t("settingsAiTimeout")}</label>
          <input
            className="input"
            type="number"
            min={5}
            max={300}
            value={s.aiTimeoutSecs}
            onChange={(e) => setS({ ...s, aiTimeoutSecs: Number(e.target.value) || 30 })}
          />
        </div>
        <div className="row">
          <label>
            {t("settingsAiKey")}
            {aiCfg && (
              <span className="muted" style={{ marginLeft: 8, fontWeight: 400, fontSize: 12 }}>
                {aiCfg.hasKey ? `${t("hasKey")} (${aiCfg.keyMask})` : t("noKey")}
              </span>
            )}
          </label>
          <div className="row-inline">
            <input
              className="input"
              style={{ flex: 1, minWidth: 200 }}
              type="password"
              placeholder={t("settingsAiKeyPh")}
              value={keyInput}
              onChange={(e) => setKeyInput(e.target.value)}
            />
            <button className="btn sm" onClick={saveKey} disabled={!keyInput.trim()}>
              {t("settingsAiSetKey")}
            </button>
            <button className="btn ghost sm" onClick={clearKey} disabled={!aiCfg?.hasKey}>
              {t("settingsAiClearKey")}
            </button>
            <button className="btn ghost sm" onClick={testConn} disabled={testing}>
              {testing ? (
                <>
                  <span className="spin" /> {t("settingsAiTesting")}
                </>
              ) : (
                t("settingsAiTest")
              )}
            </button>
          </div>
          <div className="hint">{t("settingsAiHint")}</div>
        </div>
      </div>

      {/* ---- 风险库 ---- */}
      <div className="card">
        <h3>{t("settingsRiskTitle")}</h3>
        {riskDb && (
          <div className="kv-mini" style={{ marginBottom: 10 }}>
            <b>{t("riskDbLabel")}</b>
            <span>
              {riskDb.dataVersion} (
              {riskDb.origin === "user" ? t("riskOriginUser") : t("riskOriginBuiltin")})
            </span>
            <b>{t("riskLatest")}</b>
            <span>
              Electron {riskDb.latestStableMajor} · {t("riskEntries")} {riskDb.vulnCount}
            </span>
            <b>—</b>
            <span className="muted" style={{ fontSize: 12 }}>
              {riskDb.generatedAt}
            </span>
          </div>
        )}
        {dbStale && <div className="hint" style={{ marginBottom: 8 }}>⏰ {t("riskStale")}</div>}
        <div className="row-inline">
          <button className="btn sm" onClick={() => updateDb(false)} disabled={dbBusy}>
            {dbBusy ? (
              <>
                <span className="spin" /> {t("riskUpdating")}
              </>
            ) : (
              t("riskUpdate")
            )}
          </button>
          <button className="btn ghost sm" onClick={() => updateDb(true)} disabled={dbBusy}>
            {t("riskReset")}
          </button>
        </div>
      </div>

      <div>
        <button className="btn primary" onClick={save}>
          {t("settingsSave")}
        </button>
      </div>
    </div>
  );
}
