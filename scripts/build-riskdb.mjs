// 从 Electron 官方 releases.json 构建内置风险库。
// 用法：node scripts/build-riskdb.mjs <path-to-releases.json>
// 数据源：https://releases.electronjs.org/releases.json（Electron 官方，MIT）。
// 产出：
//   src-tauri/resources/riskdb/releases.json —— 按主版本聚合的 stable 发布信息
//   src-tauri/resources/riskdb/vulns.json    —— 由“超出支持窗口”推导的漏洞条目
//     （PLAN R3：CVE 明细的再分发许可未定，此处不虚构 CVE 编号，只产出
//      可解释的 EOL 推断条目；接入经核实漏洞源后由本脚本替换生成逻辑即可。）
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const input = process.argv[2];
if (!input) {
  console.error("用法: node scripts/build-riskdb.mjs <path-to-releases.json>");
  process.exit(1);
}
const all = JSON.parse(readFileSync(input, "utf8"));
if (!Array.isArray(all) || all.length === 0) {
  console.error("输入不是非空数组，终止。");
  process.exit(1);
}

const STABLE = /^\d+\.\d+\.\d+$/;
const majorOf = (v) => Number(v.split(".")[0]);

// 每个主版本：最新 stable 补丁（该主版本仍在维护的证据）与首个 stable（发布日期）
const byMajor = new Map(); // major -> { latest, first }
for (const r of all) {
  if (!STABLE.test(r.version)) continue;
  const m = majorOf(r.version);
  let e = byMajor.get(m);
  if (!e) {
    e = { latest: r, first: r };
    byMajor.set(m, e);
  } else {
    if (r.fullDate > e.latest.fullDate) e.latest = r;
    if (r.fullDate < e.first.fullDate) e.first = r;
  }
}
const majors = [...byMajor.keys()].sort((a, b) => b - a);
if (majors.length === 0) {
  console.error("没有 stable 版本，终止。");
  process.exit(1);
}

// 支持窗口：Electron 官方政策 = 最新 3 个稳定主版本。
// 用“最近 90 天内仍有 stable 补丁”的最近 3 个主版本做数据校验，不一致则告警。
const SUPPORTED_WINDOW = 3;
const now = new Date(all.reduce((acc, r) => (r.fullDate > acc ? r.fullDate : acc), ""));
const active = majors.filter((m) => {
  const d = new Date(byMajor.get(m).latest.fullDate);
  return now - d <= 90 * 24 * 3600 * 1000;
});
if (active.length > SUPPORTED_WINDOW) {
  console.warn(
    `警告: 近 90 天仍有更新的主版本有 ${active.length} 个 (${active.join(",")})，` +
      `超出官方 ${SUPPORTED_WINDOW} 个支持窗口，请人工核对。`,
  );
}
const latestStableMajor = Math.max(...active.slice(0, SUPPORTED_WINDOW));
console.log(`最新稳定主版本: ${latestStableMajor}；近期仍活跃: ${active.join(",")}`);

// 聚合 majors 表（保留全部历史主版本，供 Chromium/Node 推导）
const majorsOut = {};
for (const m of majors) {
  const { latest, first } = byMajor.get(m);
  majorsOut[String(m)] = {
    chromium: latest.chrome ?? null,
    node: latest.node ?? null,
    latestPatch: latest.version,
    latestPatchDate: latest.date,
    initialRelease: first.date,
  };
}

const dataVersion = `official-releases-${new Date().toISOString().slice(0, 10)}`;
const releases = {
  dataVersion,
  generatedAt: new Date().toISOString(),
  source: "https://releases.electronjs.org/releases.json",
  license: "MIT (Electron project release data)",
  latestStableMajor,
  supportedWindow: SUPPORTED_WINDOW,
  majors: majorsOut,
};

// 漏洞维度：EOL 推断条目。主版本每落后支持窗口一个，+1 条 high(7 分)，上限由评分端裁剪。
// 官方政策 = 最新 3 个稳定主版本受支持：m + 3 <= latest 即 EOL。
// 不虚构 CVE 编号；summary 明确说明这是“停止安全更新”状态推断，未引用具体 CVE。
const vulns = [];
for (const m of majors) {
  if (m + SUPPORTED_WINDOW <= latestStableMajor) {
    vulns.push({
      id: `eol-major-${m}`,
      electronRange: `<${m + 1}.0.0`,
      severity: "high",
      cvss: null,
      summary: `Electron ${m} 已超出官方支持窗口，停止安全更新；期间 Chromium 公布的安全漏洞不再获得修复。`,
      fixedIn: null,
      inferred: true,
      source: "Electron support policy (inferred)",
    });
  }
}

const outDir = join(root, "src-tauri", "resources", "riskdb");
mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, "releases.json"), JSON.stringify(releases, null, 1) + "\n");
writeFileSync(join(outDir, "vulns.json"), JSON.stringify({ dataVersion, vulns }, null, 1) + "\n");
console.log(
  `已写出 ${majorsOut[Object.keys(majorsOut).length - 1] ? Object.keys(majorsOut).length : 0} 个主版本、${vulns.length} 条 EOL 推断漏洞条目`,
);
