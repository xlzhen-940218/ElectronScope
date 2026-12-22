use crate::model::{InstallSource, Platform};
use chrono::{DateTime, Utc};
use std::path::PathBuf;

/// 采集器产出的“候选应用”，尚未做 Electron 判定。
#[derive(Debug, Clone)]
pub struct Candidate {
    pub name: String,
    pub publisher: Option<String>,
    pub source: InstallSource,
    pub install_dir: PathBuf,
    pub main_executable: Option<PathBuf>,
    pub app_version: Option<String>,
    pub install_date: Option<DateTime<Utc>>,
    pub notes: Vec<String>,
    /// 采集器已掌握的非文件系统证据（如 MSIX 清单声明），
    /// 在判定阶段并入。仅 weight>=2 的条目可把 unknown 提升为 likely。
    pub pre_evidence: Vec<crate::model::Evidence>,
}

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;

/// 文件系统补扫的默认根目录（按平台）。
pub fn default_roots(platform: Platform) -> Vec<PathBuf> {
    let mut v = Vec::new();
    match platform {
        #[cfg(windows)]
        Platform::Windows => {
            for env in [
                "ProgramFiles",
                "ProgramFiles(x86)",
                "LOCALAPPDATA",
                "APPDATA",
            ] {
                if let Some(p) = std::env::var_os(env) {
                    let pb = PathBuf::from(p);
                    if pb.exists() {
                        v.push(pb);
                    }
                }
            }
        }
        #[cfg(not(windows))]
        Platform::Windows => {}

        Platform::Macos => {
            v.push(PathBuf::from("/Applications"));
            if let Some(h) = dirs::home_dir() {
                v.push(h.join("Applications"));
            }
        }

        // deb/rpm 布局：/opt(Discord 类) /usr/lib /usr/share(VS Code 类) + 用户级
        #[cfg(target_os = "linux")]
        Platform::Linux => {
            v.push(PathBuf::from("/opt"));
            v.push(PathBuf::from("/usr/lib"));
            v.push(PathBuf::from("/usr/share"));
            if let Some(h) = dirs::home_dir() {
                v.push(h.join(".local/share"));
            }
        }
        #[cfg(not(target_os = "linux"))]
        Platform::Linux => {}
    }
    v
}

pub fn collect(platform: Platform, extra_roots: &[std::path::PathBuf]) -> Vec<Candidate> {
    match platform {
        #[cfg(windows)]
        Platform::Windows => windows::collect(extra_roots),
        #[cfg(target_os = "macos")]
        Platform::Macos => macos::collect(extra_roots),
        #[cfg(target_os = "linux")]
        Platform::Linux => linux::collect(extra_roots),
        _ => Vec::new(),
    }
}
