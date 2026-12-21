//! 扫描缓存（PLAN §6.8 的落地实现）。
//!
//! 目标：启动秒开 + 增量扫描。实现为配置目录下的单个 JSON 文件：
//! - 记录上次扫描的 AppRecord（不含 risk，评估始终按当前风险库重算）；
//! - 记录每个候选目录的 mtime 指纹，目录未变则跳过判定/二进制扫描/体积统计。
//!
//! 说明：PLAN 原文写 SQLite(rusqlite)。此处改为 JSON 文件——数据量为几十条记录
//! 级别，SQLite 的 C 编译依赖对单文件读写是纯开销；如未来条目上万可再迁移。

use crate::error::{Error, Result};
use crate::model::AppRecord;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// 缓存文件格式版本；不兼容时整体丢弃。
const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct CacheFile {
    format_version: u32,
    saved_at: String,
    records: Vec<CachedRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedRecord {
    /// 与 stable_id 相同的主键输入（主 exe 小写路径，或 name|publisher）。
    key: String,
    fingerprint: String,
    record: AppRecord,
}

pub struct ScanCache {
    by_key: HashMap<String, CachedRecord>,
}

pub fn cache_path() -> Result<PathBuf> {
    let dir = dirs::config_dir()
        .ok_or_else(|| Error::Settings("无法定位配置目录".into()))?
        .join("ElectronScope");
    std::fs::create_dir_all(&dir).map_err(|e| Error::Settings(e.to_string()))?;
    Ok(dir.join("scan-cache.json"))
}

/// 启动时加载：格式不合法/损坏一律回退为空缓存（绝不 panic）。
pub fn load() -> ScanCache {
    let empty = ScanCache {
        by_key: HashMap::new(),
    };
    let Ok(path) = cache_path() else {
        return empty;
    };
    let Ok(txt) = std::fs::read_to_string(path) else {
        return empty;
    };
    let parsed: Option<CacheFile> = serde_json::from_str(&txt).ok();
    let file = match parsed {
        Some(f) if f.format_version == FORMAT_VERSION => f,
        _ => return empty,
    };
    ScanCache {
        by_key: file
            .records
            .into_iter()
            .map(|r| (r.key.clone(), r))
            .collect(),
    }
}

/// 扫描完成后保存（risk 字段剥离，评估按当前风险库即时重算）。
pub fn save(apps: &[AppRecord]) -> Result<()> {
    let records: Vec<CachedRecord> = apps
        .iter()
        .map(|a| CachedRecord {
            key: key_of_record(a),
            fingerprint: fingerprint(&a.install_dir, a.main_executable.as_deref()),
            record: AppRecord {
                risk: None,
                ..a.clone()
            },
        })
        .collect();
    let file = CacheFile {
        format_version: FORMAT_VERSION,
        saved_at: chrono::Utc::now().to_rfc3339(),
        records,
    };
    let path = cache_path()?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string(&file)?)
        .map_err(|e| Error::Settings(e.to_string()))?;
    std::fs::rename(&tmp, path).map_err(|e| Error::Settings(e.to_string()))?;
    Ok(())
}

impl ScanCache {
    /// 目录未变化则返回缓存记录（调用方直接复用，跳过判定与版本提取）。
    pub fn reuse_if_unchanged(
        &self,
        install_dir: &Path,
        main_exe: Option<&Path>,
        key: &str,
    ) -> Option<AppRecord> {
        let cached = self.by_key.get(key)?;
        if cached.fingerprint != fingerprint(install_dir, main_exe) {
            return None;
        }
        Some(cached.record.clone())
    }

    /// 启动秒开：只取上次记录，不校验指纹。
    pub fn into_records(self) -> Vec<AppRecord> {
        self.by_key.into_values().map(|c| c.record).collect()
    }
}

/// 启动即取上次扫描记录（含指纹数据一并载入后的记录列表）。
pub fn load_records() -> Vec<AppRecord> {
    load().into_records()
}

fn key_of_record(a: &AppRecord) -> String {
    a.main_executable
        .as_ref()
        .map(|p| p.to_string_lossy().to_lowercase())
        .unwrap_or_else(|| {
            format!(
                "{}|{}",
                a.name.to_lowercase(),
                a.publisher.clone().unwrap_or_default().to_lowercase()
            )
        })
}

/// mtime 指纹：安装目录 + 主 exe + asar 三处的绝对时间戳（秒）。
/// 任一路径缺失记为 "-"。目录内其他文件变化不触发重扫——判定证据
/// （asar/exe）未变时结论不变；代价是应用内文件变化不刷新 size/lastModified，
/// 下次指纹变化（目录本身 mtime 或 asar/exe 更新）时会整体重算。
fn fingerprint(install_dir: &Path, main_exe: Option<&Path>) -> String {
    let abs = |p: &Path| -> String {
        p.metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .map(|t| {
                t.duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
                    .to_string()
            })
            .unwrap_or_else(|| "-".into())
    };
    let asar = install_dir.join("resources/app.asar");
    format!(
        "{}|{}|{}",
        abs(install_dir),
        main_exe.map(abs).unwrap_or_else(|| "-".into()),
        abs(&asar)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_stable_and_handles_missing() {
        // 专用子目录：共享的 temp 根会因其他测试并发创建/删除子项而改变 mtime，
        // 导致两次指纹不一致（CI 实测踩坑）
        let dir = std::env::temp_dir().join(format!("es_fp_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f1 = fingerprint(&dir, None);
        let f2 = fingerprint(&dir, None);
        assert_eq!(f1, f2, "同一目录两次指纹应一致");
        assert_eq!(f1.split('|').count(), 3);
        // 缺失路径记为 "-"
        let missing = dir.join("nonexistent-xyz");
        let f3 = fingerprint(&missing, None);
        assert!(f3.starts_with("-|-|-"), "缺失路径记为 \"-\"，实际 {f3}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
