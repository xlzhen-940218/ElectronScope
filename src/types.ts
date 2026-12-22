// 与 src-tauri/src/model.rs 的 serde 契约保持一致（camelCase）。

export type Platform = "windows" | "macos" | "linux";
export type Arch = "x64" | "arm64" | "ia32" | "universal" | "unknown";
export type InstallSource =
  | "package"
  | "desktop"
  | "appbundle"
  | "msix"
  | "registry"
  | "filesystem";
export type Confidence = "unknown" | "likely" | "confirmed";
export type RiskLevel = "low" | "medium" | "high" | "critical" | "unknown";
export type EvidenceKind =
  | "asar_present"
  | "app_dir_layout"
  | "electron_framework"
  | "electron_ua_string"
  | "electron_license"
  | "runtime_libs"
  | "pe_resource"
  | "asar_package_json"
  | "msix_manifest"
  | "name_heuristic";

export interface Evidence {
  kind: EvidenceKind;
  weight: number;
  detail: string;
}

export interface RiskReason {
  code: string;
  title: string;
  detail: string;
  points: number;
}

export interface VulnHit {
  id: string;
  severity: string;
  summary: string;
  fixedIn: string | null;
  inferred: boolean;
}

export interface RiskAssessment {
  score: number;
  level: RiskLevel;
  reasons: RiskReason[];
  eol: boolean;
  majorsBehind: number | null;
  latestStable: string | null;
  dataVersion: string;
  vulns: VulnHit[];
}

/** 运行时占用快照（扫描时刻采样；应用未运行 = null） */
export interface RuntimeInfo {
  processCount: number;
  workingSetBytes: number;
  privateBytes: number;
}

export interface AppRecord {
  id: string;
  name: string;
  publisher: string | null;
  platform: Platform;
  source: InstallSource;
  installDir: string;
  mainExecutable: string | null;
  appVersion: string | null;
  electronVersion: string | null;
  chromiumVersion: string | null;
  nodeVersion: string | null;
  arch: Arch | null;
  sizeBytes: number | null;
  installDate: string | null;
  lastModified: string | null;
  evidence: Evidence[];
  confidence: Confidence;
  isElectron: boolean;
  risk: RiskAssessment | null;
  runtime: RuntimeInfo | null;
  /** 未运行时的内存估算（启发式，UI 需带「估算」标注） */
  estMemoryBytes: number | null;
  notes: string[];
}

export interface ScanProgress {
  scanId: string;
  phase: string;
  scanned: number;
  total: number;
  found: number;
  current: string | null;
}

export interface Settings {
  deepFilesystem: boolean;
  includeBrowsers: boolean;
  language: string;
  extraRoots: string[];
  aiBaseUrl: string;
  aiModel: string;
  aiTimeoutSecs: number;
  theme: "auto" | "light" | "dark" | string;
}

export interface AiConfigView {
  hasKey: boolean;
  keyMask: string;
  baseUrl: string;
  model: string;
  timeoutSecs: number;
}

export interface Suggestion {
  name: string;
  vendor: string;
  platforms: string[];
  isElectron: boolean;
  why: string;
  migrationEffort: "low" | "medium" | "high" | string;
  caveats: string;
  githubUrl: string | null;
  websiteUrl: string | null;
}

export interface RiskDbInfo {
  dataVersion: string;
  generatedAt: string;
  source: string;
  latestStableMajor: number;
  supportedWindow: number;
  majorCount: number;
  vulnCount: number;
  origin: "builtin" | "user";
}
