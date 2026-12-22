import { useT } from "../lib/i18n";
import type { ScanProgress as ProgressData } from "../types";

const PHASE_KEY: Record<
  string,
  "phaseEnumerate" | "phaseDetect" | "phaseVersion" | "phaseMerge" | "phaseAssess" | "phaseDone"
> = {
  enumerate: "phaseEnumerate",
  detect: "phaseDetect",
  version: "phaseVersion",
  merge: "phaseMerge",
  assess: "phaseAssess",
  done: "phaseDone",
};

export function ScanProgress({ progress }: { progress: ProgressData }) {
  const t = useT();
  const indeterminate = progress.total === 0;
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
      <div className={"progress" + (indeterminate ? " indeterminate" : "")}>
        <i
          style={
            progress.total ? { width: `${(progress.scanned / progress.total) * 100}%` } : undefined
          }
        />
      </div>
      <span className="muted" style={{ fontSize: 12, whiteSpace: "nowrap" }}>
        {t(PHASE_KEY[progress.phase] ?? "phaseDetect")} · {progress.scanned}/{progress.total} ·{" "}
        {progress.found} ✓
      </span>
    </div>
  );
}
