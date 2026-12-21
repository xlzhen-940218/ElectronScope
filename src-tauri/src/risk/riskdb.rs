//! 内置风险库：官方 Electron 发布数据（构建期经 scripts/build-riskdb.mjs 聚合）。
//! 运行时优先加载用户目录覆盖（`update_risk_db` 写入），无效则回退内置。
//!
//! 数据来源 https://releases.electronjs.org/releases.json（MIT）。
//! vulns.json 目前为「超出支持窗口」的 EOL 推断条目（见 PLAN §7.2 / R3：
//! 具体 CVE 明细的再分发许可未确认前不虚构编号），接入经核实漏洞源后替换。

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

const BUILTIN_RELEASES: &str = include_str!("../../resources/riskdb/releases.json");
const BUILTIN_VULNS: &str = include_str!("../../resources/riskdb/vulns.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MajorInfo {
    pub chromium: Option<String>,
    pub node: Option<String>,
    pub latest_patch: String,
    pub latest_patch_date: String,
    pub initial_release: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleasesDb {
    pub data_version: String,
    pub generated_at: String,
    pub source: String,
    pub latest_stable_major: u32,
    pub supported_window: u32,
    pub majors: HashMap<String, MajorInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnEntry {
    pub id: String,
    #[serde(default)]
    pub electron_range: Option<String>,
    pub severity: String, // critical | high | medium | low
    #[serde(default)]
    pub cvss: Option<f32>,
    pub summary: String,
    #[serde(default)]
    pub fixed_in: Option<String>,
    #[serde(default)]
    pub inferred: bool,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnsDb {
    pub data_version: String,
    pub vulns: Vec<VulnEntry>,
}

/// 合并后的风险库视图（releases + vulns 必须来自同一代数据，以 releases 的版本为准）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskDbInfo {
    pub data_version: String,
    pub generated_at: String,
    pub source: String,
    pub latest_stable_major: u32,
    pub supported_window: u32,
    pub major_count: usize,
    pub vuln_count: usize,
    /// builtin | user（用户目录覆盖）
    pub origin: &'static str,
}

pub struct RiskDb {
    pub releases: ReleasesDb,
    pub vulns: VulnsDb,
    pub origin: &'static str,
}

impl RiskDb {
    pub fn info(&self) -> RiskDbInfo {
        RiskDbInfo {
            data_version: self.releases.data_version.clone(),
            generated_at: self.releases.generated_at.clone(),
            source: self.releases.source.clone(),
            latest_stable_major: self.releases.latest_stable_major,
            supported_window: self.releases.supported_window,
            major_count: self.releases.majors.len(),
            vuln_count: self.vulns.vulns.len(),
            origin: self.origin,
        }
    }
}

fn override_dir() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("ElectronScope").join("riskdb"))
}

fn parse_releases(s: &str) -> Result<ReleasesDb> {
    let db: ReleasesDb = serde_json::from_str(s)
        .map_err(|e| Error::Settings(format!("风险库 releases 解析失败: {e}")))?;
    if db.majors.is_empty() || db.latest_stable_major == 0 || db.supported_window == 0 {
        return Err(Error::Settings("风险库 releases 结构不完整".into()));
    }
    Ok(db)
}

fn parse_vulns(s: &str) -> Result<VulnsDb> {
    let db: VulnsDb = serde_json::from_str(s)
        .map_err(|e| Error::Settings(format!("风险库 vulns 解析失败: {e}")))?;
    Ok(db)
}

fn builtin() -> RiskDb {
    // 内置库随代码一起发布，解析失败属编译期事故，panic 是合理行为。
    let releases = parse_releases(BUILTIN_RELEASES).expect("内置 releases.json 损坏");
    let vulns = parse_vulns(BUILTIN_VULNS).expect("内置 vulns.json 损坏");
    RiskDb {
        releases,
        vulns,
        origin: "builtin",
    }
}

/// 加载风险库：用户目录覆盖优先（两份文件齐全且可解析才生效）。
pub fn load() -> &'static RiskDb {
    static DB: OnceLock<RiskDb> = OnceLock::new();
    DB.get_or_init(|| {
        if let Some(dir) = override_dir() {
            let (r, v) = (dir.join("releases.json"), dir.join("vulns.json"));
            if let (Ok(rs), Ok(vs)) = (std::fs::read_to_string(&r), std::fs::read_to_string(&v)) {
                // 覆盖文件损坏：保留内置，不失败扫描
                if let (Ok(releases), Ok(vulns)) = (parse_releases(&rs), parse_vulns(&vs)) {
                    return RiskDb {
                        releases,
                        vulns,
                        origin: "user",
                    };
                }
            }
        }
        builtin()
    })
}

/// 丢弃用户覆盖，回到内置库。
pub fn reset_to_builtin() -> Result<()> {
    if let Some(dir) = override_dir() {
        let _ = std::fs::remove_file(dir.join("releases.json"));
        let _ = std::fs::remove_file(dir.join("vulns.json"));
    }
    Ok(())
}

/// `update_risk_db` 的落盘入口：写入用户覆盖目录（原子替换）。
/// 注意：官方 releases 数据源无签名机制，这里做 schema 校验 + 下载完整性
/// （非空、可解析、主版本号单调合理）；Ed25519 签名校验待官方签名源就绪后接入。
pub fn install_override(releases_txt: &str, vulns_txt: &str) -> Result<RiskDbInfo> {
    let releases = parse_releases(releases_txt)?;
    let vulns = parse_vulns(vulns_txt)?;
    let dir = override_dir().ok_or_else(|| Error::Settings("无法定位配置目录".into()))?;
    std::fs::create_dir_all(&dir).map_err(|e| Error::Settings(e.to_string()))?;
    let tmp_r = dir.join("releases.json.tmp");
    let tmp_v = dir.join("vulns.json.tmp");
    std::fs::write(&tmp_r, releases_txt).map_err(|e| Error::Settings(e.to_string()))?;
    std::fs::write(&tmp_v, vulns_txt).map_err(|e| Error::Settings(e.to_string()))?;
    std::fs::rename(&tmp_r, dir.join("releases.json"))
        .map_err(|e| Error::Settings(e.to_string()))?;
    std::fs::rename(&tmp_v, dir.join("vulns.json")).map_err(|e| Error::Settings(e.to_string()))?;
    Ok(RiskDb {
        releases,
        vulns,
        origin: "user",
    }
    .info())
}

impl RiskDb {
    /// Electron 版本 → (chromium, node)，来自官方数据；未收录（更新的主版本）返回 None。
    pub fn chromium_node(&self, electron_version: &str) -> (Option<String>, Option<String>) {
        let major = electron_version
            .split('.')
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        match self.releases.majors.get(&major.to_string()) {
            Some(m) => (m.chromium.clone(), m.node.clone()),
            None => (None, None),
        }
    }

    /// 命中某 Electron 版本的漏洞条目。electronRange 目前支持 `<X.0.0` 前缀形态。
    pub fn vulns_for(&self, electron_version: &str) -> Vec<&VulnEntry> {
        let major = electron_version
            .split('.')
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        self.vulns
            .vulns
            .iter()
            .filter(|v| match &v.electron_range {
                Some(r) => {
                    let r = r.trim();
                    if let Some(rest) = r.strip_prefix('<') {
                        let bound = rest
                            .trim()
                            .split('.')
                            .next()
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(0);
                        major < bound
                    } else {
                        false
                    }
                }
                None => false,
            })
            .collect()
    }
}

// ---- 在线更新（用户显式触发）----

/// 官方 releases 全量数据。无签名机制 —— 见 install_override 注释。
const OFFICIAL_RELEASES_URL: &str = "https://releases.electronjs.org/releases.json";
static STABLE_RE: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"^\d+\.\d+\.\d+$").expect("stable 版本正则"));

/// 下载官方 releases.json 并按 scripts/build-riskdb.mjs 相同规则聚合，
/// 通过 schema 校验后原子写入用户覆盖目录。任何一步失败都保留旧库。
pub fn update_from_official() -> Result<RiskDbInfo> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| Error::Settings(format!("HTTP 客户端初始化失败: {e}")))?;
    let txt = client
        .get(OFFICIAL_RELEASES_URL)
        .send()
        .map_err(|e| Error::Settings(format!("下载失败: {e}")))?
        .error_for_status()
        .map_err(|e| Error::Settings(format!("下载失败: {e}")))?
        .text()
        .map_err(|e| Error::Settings(format!("读取响应失败: {e}")))?;
    let (releases, vulns) = aggregate_official(&txt)?;
    install_override(
        &serde_json::to_string(&releases)?,
        &serde_json::to_string(&vulns)?,
    )
}

/// 官方全量 releases 数组 → (ReleasesDb, VulnsDb)。与构建脚本同一套规则。
fn aggregate_official(txt: &str) -> Result<(ReleasesDb, VulnsDb)> {
    let raw: Vec<serde_json::Value> = serde_json::from_str(txt)
        .map_err(|e| Error::Settings(format!("官方数据不是合法 JSON: {e}")))?;
    if raw.is_empty() {
        return Err(Error::Settings("官方数据为空，拒绝更新".into()));
    }

    // (major, latestFullDate, latest, firstFullDate)
    let mut latest: HashMap<u32, (String, serde_json::Value)> = HashMap::new();
    let mut first: HashMap<u32, String> = HashMap::new();
    for r in &raw {
        let ver = match r.get("version").and_then(|v| v.as_str()) {
            Some(v) => v,
            None => continue,
        };
        if !STABLE_RE.is_match(ver) {
            continue;
        }
        let major: u32 = ver
            .split('.')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let fd = r.get("fullDate").and_then(|v| v.as_str()).unwrap_or("");
        if fd.is_empty() {
            continue;
        }
        match latest.get(&major) {
            Some((cur, _)) if fd <= cur.as_str() => {}
            _ => {
                latest.insert(major, (fd.to_string(), r.clone()));
            }
        }
        match first.get(&major) {
            Some(cur) if fd >= cur.as_str() => {}
            _ => {
                first.insert(major, fd.to_string());
            }
        }
    }
    if latest.is_empty() {
        return Err(Error::Settings(
            "官方数据中没有 stable 版本，拒绝更新".into(),
        ));
    }

    // 最近 90 天仍有 stable 补丁的主版本，取最新 3 个为支持窗口，最新者即基线
    let mut majors_desc: Vec<u32> = latest.keys().copied().collect();
    majors_desc.sort_unstable_by(|a, b| b.cmp(a));
    let now = chrono::Utc::now();
    let active: Vec<u32> = majors_desc
        .iter()
        .copied()
        .filter(|m| {
            let (fd, _) = &latest[m];
            chrono::DateTime::parse_from_rfc3339(fd)
                .map(|t| now.signed_duration_since(t).num_days() <= 90)
                .unwrap_or(false)
        })
        .collect();
    if active.is_empty() {
        return Err(Error::Settings(
            "官方数据异常：近期无活跃主版本，拒绝更新".into(),
        ));
    }
    let supported_window = 3u32;
    let latest_stable_major = active
        .iter()
        .take(supported_window as usize)
        .copied()
        .max()
        .unwrap();
    let data_version = format!("official-releases-{}", now.format("%Y-%m-%d"));

    let mut majors_out = HashMap::new();
    for m in &majors_desc {
        let (fd, r) = &latest[m];
        majors_out.insert(
            m.to_string(),
            MajorInfo {
                chromium: r
                    .get("chrome")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                node: r
                    .get("node")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                latest_patch: r
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                latest_patch_date: r
                    .get("date")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| fd.clone()),
                initial_release: first
                    .get(m)
                    .map(|s| s[..10].to_string())
                    .unwrap_or_default(),
            },
        );
    }

    let releases = ReleasesDb {
        data_version: data_version.clone(),
        generated_at: now.to_rfc3339(),
        source: OFFICIAL_RELEASES_URL.into(),
        latest_stable_major,
        supported_window,
        majors: majors_out,
    };

    // 漏洞维度：与构建脚本相同的 EOL 推断条目（不虚构 CVE 编号）。
    // 支持窗口 = 最新 N 个稳定主版本，m + window <= latest 即 EOL。
    let vulns: Vec<VulnEntry> = majors_desc
        .iter()
        .copied()
        .filter(|m| m + supported_window <= latest_stable_major)
        .map(|m| VulnEntry {
            id: format!("eol-major-{m}"),
            electron_range: Some(format!("<{}.0.0", m + 1)),
            severity: "high".into(),
            cvss: None,
            summary: format!(
                "Electron {m} 已超出官方支持窗口，停止安全更新；期间 Chromium 公布的安全漏洞不再获得修复。"
            ),
            fixed_in: None,
            inferred: true,
            source: "Electron support policy (inferred)".into(),
        })
        .collect();
    let vulns_db = VulnsDb {
        data_version,
        vulns,
    };
    Ok((releases, vulns_db))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_rejects_empty_and_garbage() {
        assert!(aggregate_official("[]").is_err());
        assert!(aggregate_official("not json").is_err());
        assert!(aggregate_official(
            r#"[{"version":"1-nightly","fullDate":"2026-01-01T00:00:00Z"}]"#
        )
        .is_err());
    }

    #[test]
    fn aggregate_computes_latest_and_vulns() {
        // 构造：45/44/43 活跃（最近更新），42 落后支持窗口；补丁日期随 patch 号递增
        let mut txt = String::from("[");
        for (major, patch, days_ago) in [
            (45u32, 2u32, 5i64),
            (44, 9, 5),
            (43, 1, 5),
            (42, 11, 60),
            (41, 7, 120),
        ] {
            for p in 0..=patch {
                let date = (chrono::Utc::now()
                    - chrono::Duration::days(days_ago + i64::from(patch - p)))
                .format("%Y-%m-%dT00:00:00.000Z");
                let d = date.to_string();
                txt.push_str(&format!(
                    r#"{{"version":"{major}.{p}.0","date":"{}","fullDate":"{d}","node":"22.0.0","chrome":"150.0.0.1"}},"#,
                    &d[..10]
                ));
            }
        }
        txt.push_str(r#"{"version":"47.0.0-nightly.1","fullDate":"2026-12-20T00:00:00.000Z"}"#);
        txt.push(']');
        let (rel, vulns) = aggregate_official(&txt).unwrap();
        assert_eq!(rel.latest_stable_major, 45);
        assert_eq!(rel.supported_window, 3);
        let m45 = rel.majors.get("45").unwrap();
        assert_eq!(m45.latest_patch, "45.2.0");
        assert_eq!(m45.chromium.as_deref(), Some("150.0.0.1"));
        // 42/41 为 EOL → 各一条推断漏洞；45/44/43 无
        assert!(vulns.vulns.iter().any(|v| v.id == "eol-major-42"));
        assert!(vulns.vulns.iter().any(|v| v.id == "eol-major-41"));
        assert!(!vulns.vulns.iter().any(|v| v.id == "eol-major-43"));
        let db = RiskDb {
            releases: rel,
            vulns,
            origin: "builtin",
        };
        let hits = db.vulns_for("42.0.0");
        assert!(hits.iter().any(|v| v.id == "eol-major-42"));
        assert!(db.vulns_for("45.0.0").is_empty());
        let (cr, _) = db.chromium_node("44.1.0");
        assert_eq!(cr.as_deref(), Some("150.0.0.1"));
    }
}
