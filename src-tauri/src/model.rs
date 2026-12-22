use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Windows,
    Macos,
    Linux,
}

impl Default for Platform {
    fn default() -> Self {
        if cfg!(windows) {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::Macos
        } else {
            Platform::Linux
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    X64,
    Arm64,
    Ia32,
    Universal,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallSource {
    Package,
    Desktop,
    Appbundle,
    Msix,
    Registry,
    Filesystem,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// resources/app.asar 存在
    AsarPresent,
    /// resources/app/package.json 存在（VS Code 式布局）
    AppDirLayout,
    /// macOS Electron Framework.framework 存在
    ElectronFramework,
    /// 主二进制内匹配到 Electron/x.y.z
    ElectronUaString,
    /// LICENSE.electron.txt 存在
    ElectronLicense,
    /// Chromium/Electron 运行库文件集合
    RuntimeLibs,
    /// PE 资源含 Electron 标识
    PeResource,
    /// asar 内 package.json 声明 electron 依赖
    AsarPackageJson,
    /// MSIX 包清单声明（WindowsApps 权限受限时的降级证据）
    MsixManifest,
    /// 名称命中内置 Electron 应用名单
    NameHeuristic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub kind: EvidenceKind,
    /// 强=3 中=2 弱=1
    pub weight: u8,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Unknown,
    Likely,
    Confirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
    /// Electron 版本未识别，无法评估
    Unknown,
}

/// 运行时占用快照（扫描时刻采样；只读统计，不干预进程）。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeInfo {
    /// 该应用当前运行的进程数（主进程 + GPU/renderer 等子进程）
    pub process_count: u32,
    /// 工作集合计（字节）
    pub working_set_bytes: u64,
    /// 私有内存合计（字节；Linux 上为 RSS）
    pub private_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskReason {
    pub code: String,
    pub title: String,
    pub detail: String,
    pub points: u8,
}

/// 命中的漏洞/风险条目。`inferred = true` 表示由 EOL 状态推断，非具体 CVE。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnHit {
    pub id: String,
    pub severity: String,
    pub summary: String,
    pub fixed_in: Option<String>,
    #[serde(default)]
    pub inferred: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessment {
    pub score: u8,
    pub level: RiskLevel,
    pub reasons: Vec<RiskReason>,
    pub eol: bool,
    pub majors_behind: Option<u32>,
    pub latest_stable: Option<String>,
    pub data_version: String,
    #[serde(default)]
    pub vulns: Vec<VulnHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRecord {
    pub id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub platform: Platform,
    pub source: InstallSource,
    pub install_dir: PathBuf,
    pub main_executable: Option<PathBuf>,
    pub app_version: Option<String>,
    pub electron_version: Option<String>,
    pub chromium_version: Option<String>,
    pub node_version: Option<String>,
    pub arch: Option<Arch>,
    pub size_bytes: Option<u64>,
    pub install_date: Option<DateTime<Utc>>,
    pub last_modified: Option<DateTime<Utc>>,
    pub evidence: Vec<Evidence>,
    pub confidence: Confidence,
    pub is_electron: bool,
    pub risk: Option<RiskAssessment>,
    /// 运行中进程内存占用（应用未运行时为 None）
    #[serde(default)]
    pub runtime: Option<RuntimeInfo>,
    /// 未运行时的内存估算值（启发式：磁盘×0.4+120MB，带「估算」标注展示）
    #[serde(default)]
    pub est_memory_bytes: Option<u64>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanPhase {
    Enumerate,
    Detect,
    Version,
    Merge,
    Assess,
    Done,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgress {
    pub scan_id: String,
    pub phase: ScanPhase,
    pub scanned: u32,
    pub total: u32,
    pub found: u32,
    pub current: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ScanOptions {
    /// 是否执行文件系统补扫（找便携/绿色版）
    pub deep_filesystem: bool,
    /// 额外扫描根目录
    pub extra_roots: Vec<PathBuf>,
    /// 目录深度上限
    pub max_depth: Option<usize>,
    /// 是否扫描已知浏览器（默认排除）
    pub include_browsers: Option<bool>,
}

pub fn stable_id(key: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(key.as_bytes());
    let out = h.finalize();
    let mut s = String::with_capacity(16);
    for b in &out[..8] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
