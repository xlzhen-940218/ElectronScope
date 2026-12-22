import { useEffect } from "react";
import { human } from "../lib/api";
import { useT } from "../lib/i18n";
import type { AppRecord, Settings } from "../types";
import { AiPanel } from "./AiPanel";

export function DetailDrawer({
  app,
  settings,
  onClose,
  onReveal,
  flash,
  autoOpenAi = false,
}: {
  app: AppRecord;
  settings: Settings | null;
  onClose: () => void;
  onReveal: (p: string) => void;
  flash: (m: string) => void;
  /** 从表格 ⚡ 进入时：AI 分区默认展开 */
  autoOpenAi?: boolean;
}) {
  const t = useT();

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      flash(t("copied"));
    } catch {
      try {
        const ta = document.createElement("textarea");
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
        flash(t("copied"));
      } catch {
        flash(t("copyFailed"));
      }
    }
  };

  const PathRow = ({ p }: { p: string }) => (
    <span className="path">
      <span style={{ wordBreak: "break-all" }}>{p}</span>
      <button className="copy-btn" title={t("copy")} onClick={() => copy(p)}>
        ⧉
      </button>
    </span>
  );

  return (
    <>
      <div className="overlay" onClick={onClose} />
      <div className="drawer">
        <div style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <h2>{app.name}</h2>
            <div className="sub">
              {app.publisher ?? t("pubUnknown")} · {app.platform} / {app.arch ?? "unknown"} ·{" "}
              <span className={"conf-" + app.confidence}>{app.confidence}</span>
            </div>
          </div>
          <button className="btn ghost" onClick={onClose} title={t("close")}>
            ✕
          </button>
        </div>

        {app.notes.length > 0 && <div className="note">{app.notes.join(" · ")}</div>}

        <details className="sec" open>
          <summary>{t("secBasic")}</summary>
          <div className="sec-body">
            <div className="kv">
              <b>{t("kvSource")}</b>
              <span>{app.source}</span>
              <b>{t("kvAppVersion")}</b>
              <span className="mono">{app.appVersion ?? "-"}</span>
              <b>{t("kvElectronVersion")}</b>
              <span className="mono">
                {app.electronVersion ?? <span className="muted">{t("verUnknown")}</span>}
              </span>
              <b>{t("kvChromiumVersion")}</b>
              <span className="mono">{app.chromiumVersion ?? "-"}</span>
              <b>{t("kvNodeVersion")}</b>
              <span className="mono">{app.nodeVersion ?? "-"}</span>
              <b>{t("kvSize")}</b>
              <span>{human(app.sizeBytes)}</span>
              <b>{t("thMemory")}</b>
              <span>
                {app.runtime ? (
                  <>
                    {human(app.runtime.privateBytes)}{" "}
                    <span className="muted">
                      ({t("procCount", { n: app.runtime.processCount })} · WS{" "}
                      {human(app.runtime.workingSetBytes)})
                    </span>
                  </>
                ) : app.estMemoryBytes ? (
                  <>
                    ≈ {human(app.estMemoryBytes)}{" "}
                    <span className="muted" style={{ fontSize: 12 }}>
                      ({t("memEstTag")})
                    </span>
                  </>
                ) : (
                  <span className="muted">{t("notRunning")}</span>
                )}
              </span>
              <b>{t("kvInstallDir")}</b>
              <PathRow p={app.installDir} />
              {app.mainExecutable && (
                <>
                  <b>EXE</b>
                  <PathRow p={app.mainExecutable} />
                </>
              )}
            </div>
            <button className="btn sm" onClick={() => onReveal(app.installDir)}>
              📂 {t("reveal")}
            </button>
          </div>
        </details>

        <details className="sec" open>
          <summary>
            {t("evidenceTitle")} ({app.evidence.length})
          </summary>
          <div className="sec-body">
            {app.evidence.map((e, i) => (
              <div className="ev" key={i}>
                <span className="w">
                  {t("evidenceWeight")} {e.weight}
                </span>
                <span>{e.detail}</span>
              </div>
            ))}
            {app.evidence.length === 0 && <div className="muted">{t("evidenceNone")}</div>}
          </div>
        </details>

        {app.risk && (
          <details className="sec" open>
            <summary>
              {t("secRisk")}
              <span className={"badge b-" + app.risk.level} style={{ marginLeft: "auto" }}>
                {app.risk.level} {app.risk.score}
              </span>
            </summary>
            <div className="sec-body">
              <div className="muted" style={{ fontSize: 12, marginBottom: 8 }}>
                {t("riskDbLabel")} {app.risk.dataVersion} · {t("riskLatest")}:{" "}
                {app.risk.latestStable ?? "-"}
              </div>
              {app.risk.reasons.map((r, i) => (
                <div className="reason" key={i}>
                  <div>
                    <b>{r.title}</b> <span className="p">+{r.points}</span>
                  </div>
                  <div className="muted">{r.detail}</div>
                </div>
              ))}
              {app.risk.reasons.length === 0 && <div className="muted">{t("riskNone")}</div>}

              {app.risk.vulns.length > 0 && (
                <>
                  <div className="section-title">
                    {t("vulnTitle")} ({app.risk.vulns.length})
                  </div>
                  {app.risk.vulns.map((v) => (
                    <div className="vuln" key={v.id}>
                      <div className="meta">
                        <span className={"badge b-" + (v.severity === "high" || v.severity === "critical" ? v.severity : "medium")}>
                          {v.severity}
                        </span>
                        <b>{v.id}</b>
                        {v.fixedIn && (
                          <span className="muted">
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
            </div>
          </details>
        )}

        <details className="sec" open={autoOpenAi || undefined}>
          <summary>{t("aiSection")}</summary>
          <div className="sec-body">
            <AiPanel app={app} settings={settings} flash={flash} autoTrigger={autoOpenAi} />
          </div>
        </details>
      </div>
    </>
  );
}
