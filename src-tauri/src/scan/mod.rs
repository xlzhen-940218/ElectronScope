//! 扫描编排：采集 → 判定 → 版本富化 → 去重。平台无关。

pub mod asar;
pub mod binary;
pub mod cache;
pub mod collectors;
pub mod detector;
pub mod procinfo;

use crate::model::{
    stable_id, AppRecord, Arch, Confidence, Evidence, EvidenceKind, InstallSource, Platform,
    ScanOptions, ScanPhase, ScanProgress,
};
use collectors::Candidate;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// 进度与取消回调。命令层用 AppHandle 实现；单测用 mock。
pub trait Reporter: Send + Sync {
    fn progress(&self, p: ScanProgress);
    fn found(&self, r: &AppRecord);
    fn cancelled(&self) -> bool {
        false
    }
}

#[cfg(test)]
pub struct NullReporter;
#[cfg(test)]
impl Reporter for NullReporter {
    fn progress(&self, _: ScanProgress) {}
    fn found(&self, _: &AppRecord) {}
}

// ---- Electron -> (chromium, node) 映射：来自内置风险库（官方发布数据聚合）----
// 未收录的主版本（比风险库更新）返回 None，不臆测。
fn electron_map(e: &str) -> (Option<String>, Option<String>) {
    crate::risk::riskdb::load().chromium_node(e)
}

/// 解包目录 package.json（VS Code 式 resources/app/ 布局）。
fn app_dir_package_json(dir: &Path) -> Option<serde_json::Value> {
    let p = dir.join("resources/app/package.json");
    let txt = std::fs::read_to_string(p).ok()?;
    serde_json::from_str(&txt).ok()
}

/// 从 asar 的 package.json 读取 version / devDependencies.electron / name / productName。
fn asar_package_json(dir: &Path) -> Option<serde_json::Value> {
    let asar_path = dir.join("resources/app.asar");
    if !asar_path.exists() {
        return None;
    }
    let a = asar::Asar::open_header_only(&asar_path).ok()?;
    let pj = a.read_text(&asar_path, "package.json", 1 << 20)?;
    serde_json::from_str(&pj).ok()
}

/// 从 package.json Value 中取字符串字段（去 ^/~ 前缀用于 electron 版本）。
fn pj_str(v: &serde_json::Value, field: &str) -> Option<String> {
    v.get(field)
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn dir_size(dir: &Path, cap: u64) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    let mut files = 0usize;
    while let Some(d) = stack.pop() {
        if total > cap {
            break;
        }
        let rd = match std::fs::read_dir(&d) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for e in rd.flatten() {
            if files > 20000 {
                return total;
            }
            let p = e.path();
            if let Ok(m) = std::fs::symlink_metadata(&p) {
                if m.is_dir() {
                    stack.push(p);
                } else {
                    total += m.len();
                    files += 1;
                }
            }
        }
    }
    total
}

fn last_modified(dir: &Path) -> Option<chrono::DateTime<chrono::Utc>> {
    std::fs::metadata(dir)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(chrono::DateTime::<chrono::Utc>::from)
}

fn enrich(c: Candidate, cancel: &AtomicBool) -> Option<AppRecord> {
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let mut det = detector::detect(&c.install_dir, c.main_executable.as_deref());
    let mut notes = c.notes;

    // 采集器降级证据（如 MSIX 清单）：并入证据链；weight>=2 可把 unknown 提升为 likely
    if !c.pre_evidence.is_empty() {
        let boost = c.pre_evidence.iter().any(|e| e.weight >= 2);
        det.evidence.extend(c.pre_evidence);
        if boost && det.confidence == Confidence::Unknown && !det.is_electron {
            det.confidence = Confidence::Likely;
        }
    }

    // 1) package.json（asar 优先，其次解包 app/ 目录）—— 廉价，先取版本与展示名
    let pj = asar_package_json(&c.install_dir).or_else(|| app_dir_package_json(&c.install_dir));
    let pj_version = pj.as_ref().and_then(|v| pj_str(v, "version"));
    let pj_electron = pj.as_ref().and_then(|v| {
        v.get("devDependencies")
            .and_then(|d| d.get("electron"))
            .and_then(|x| x.as_str())
            .map(|s| s.trim_start_matches(['^', '~']).trim().to_string())
            .filter(|s| !s.is_empty())
    });
    let mut electron = pj_electron;
    let mut chromium: Option<String> = None;
    let mut node: Option<String> = None;

    // 展示名改善：文件系统补扫只能拿到目录名（如 app-3.7.2 / win-unpacked），
    // 优先换成 package.json 的 productName/name，原始目录名留 notes 备查。
    let mut display_name = c.name.clone();
    if c.source == InstallSource::Filesystem {
        let name = pj
            .as_ref()
            .and_then(|v| pj_str(v, "productName").or_else(|| pj_str(v, "name")));
        if let Some(n) = name {
            if !n.is_empty() {
                notes.push(format!("目录名 {}", c.name));
                display_name = n;
            }
        }
    }

    // 2) 主二进制扫描 —— 仅当该目录已有 Electron 信号时才做（避免对任意大文件夹全量扫描）
    let has_signal = det.is_electron || det.confidence == Confidence::Likely;
    if has_signal {
        if let Some(exe) = c.main_executable.as_ref() {
            if electron.is_none() || chromium.is_none() {
                let (e, cr) = binary::extract_versions(exe);
                if electron.is_none() {
                    if let Some(e) = e {
                        electron = Some(e);
                        det.evidence.push(Evidence {
                            kind: EvidenceKind::ElectronUaString,
                            weight: 3,
                            detail: "主二进制内含 Electron/x.y.z 字符串".into(),
                        });
                        if !det.is_electron {
                            det.is_electron = true;
                            det.confidence = Confidence::Confirmed;
                        }
                    }
                }
                if chromium.is_none() {
                    chromium = cr;
                }
            }
        }
    }

    // 未确认且非 Electron：丢弃
    if det.confidence == Confidence::Unknown && !det.is_electron {
        return None;
    }

    // 无 Electron 版本时不臆测 chromium/node
    if let Some(e) = &electron {
        let (cr, nd) = electron_map(e);
        if chromium.is_none() {
            chromium = cr;
        }
        if node.is_none() {
            node = nd;
        }
    }

    // 未运行时的内存估算（启发式，UI 带「估算」标注；运行中的记录由采样阶段填 runtime）
    let disk_bytes = dir_size(&c.install_dir, 2u64 << 30);
    let est_memory_bytes = if det.is_electron && disk_bytes > 0 {
        Some(procinfo::estimate_for_disk(disk_bytes))
    } else {
        None
    };

    let app_version = c.app_version.or(pj_version);
    let arch = det.arch.or_else(|| {
        c.main_executable
            .as_ref()
            .map(|p| binary::detect_arch(p))
            .filter(|a| *a != Arch::Unknown)
    });

    let id = stable_id(
        &c.main_executable
            .as_ref()
            .map(|p| p.to_string_lossy().to_lowercase())
            .unwrap_or_else(|| format!("{}|{}", c.name, c.publisher.clone().unwrap_or_default())),
    );

    notes.extend(det.notes);

    Some(AppRecord {
        id,
        name: display_name,
        publisher: c.publisher,
        platform: Platform::default(),
        source: c.source,
        install_dir: c.install_dir.clone(),
        main_executable: c.main_executable,
        app_version,
        electron_version: electron,
        chromium_version: chromium,
        node_version: node,
        arch,
        size_bytes: Some(disk_bytes),
        install_date: c.install_date,
        last_modified: last_modified(&c.install_dir),
        evidence: det.evidence,
        confidence: det.confidence,
        is_electron: det.is_electron,
        risk: None,
        runtime: None,
        est_memory_bytes,
        notes,
    })
}

/// 去重：按主 exe 路径优先，其次 name+publisher；高优先级来源覆盖。
fn dedupe(mut v: Vec<AppRecord>) -> Vec<AppRecord> {
    let rank = |s: InstallSource| -> u8 {
        match s {
            InstallSource::Registry => 5,
            InstallSource::Msix => 4,
            InstallSource::Appbundle => 4,
            InstallSource::Desktop => 3,
            InstallSource::Package => 2,
            InstallSource::Filesystem => 1,
        }
    };
    let key = |r: &AppRecord| -> String {
        r.main_executable
            .as_ref()
            .map(|p| p.to_string_lossy().to_lowercase())
            .unwrap_or_else(|| {
                format!(
                    "{}|{}",
                    r.name.to_lowercase(),
                    r.publisher.clone().unwrap_or_default().to_lowercase()
                )
            })
    };
    let mut map: std::collections::HashMap<String, AppRecord> = std::collections::HashMap::new();
    for rec in v.drain(..) {
        match map.get_mut(&key(&rec)) {
            Some(existing) => {
                if rank(rec.source) > rank(existing.source) {
                    existing.source = rec.source;
                }
                // 字段补全
                if existing.app_version.is_none() {
                    existing.app_version = rec.app_version;
                }
                if existing.electron_version.is_none() {
                    existing.electron_version = rec.electron_version;
                    existing.chromium_version = rec.chromium_version;
                    existing.node_version = rec.node_version;
                }
                if existing.publisher.is_none() {
                    existing.publisher = rec.publisher;
                }
                existing.evidence.extend(rec.evidence);
                existing.notes.extend(rec.notes);
                if rec.confidence > existing.confidence {
                    existing.confidence = rec.confidence;
                }
            }
            None => {
                map.insert(key(&rec), rec);
            }
        }
    }
    map.into_values().collect()
}

pub fn run(options: &ScanOptions, reporter: &dyn Reporter) -> Vec<AppRecord> {
    let cancel = AtomicBool::new(false);
    let t_collect = std::time::Instant::now();
    let mut candidates: Vec<Candidate> =
        collectors::collect(Platform::default(), &options.extra_roots);
    if !options.deep_filesystem {
        candidates.retain(|c| c.source != InstallSource::Filesystem);
    }
    eprintln!(
        "[scan] 采集 {} 个候选耗时 {} ms",
        candidates.len(),
        t_collect.elapsed().as_millis()
    );
    let total = candidates.len() as u32;

    reporter.progress(ScanProgress {
        scan_id: String::new(),
        phase: ScanPhase::Detect,
        scanned: 0,
        total,
        found: 0,
        current: None,
    });

    use rayon::prelude::*;
    let cache = cache::load();
    let scanned_ctr = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let found_ctr = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let reuse_ctr = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let t_enrich = std::time::Instant::now();
    let total_ref = total;
    let recs: Vec<AppRecord> = candidates
        .into_par_iter()
        .filter_map(|c| {
            if reporter.cancelled() || cancel.load(Ordering::Relaxed) {
                return None;
            }
            let n = scanned_ctr.fetch_add(1, Ordering::Relaxed) + 1;
            if n % 10 == 0 || n == total_ref {
                reporter.progress(ScanProgress {
                    scan_id: String::new(),
                    phase: ScanPhase::Detect,
                    scanned: n,
                    total: total_ref,
                    found: found_ctr.load(Ordering::Relaxed),
                    current: None,
                });
            }
            // 增量：目录指纹未变的上次命中直接复用（跳过判定/二进制扫描/体积统计）
            let key = c
                .main_executable
                .as_ref()
                .map(|p| p.to_string_lossy().to_lowercase())
                .unwrap_or_else(|| {
                    format!(
                        "{}|{}",
                        c.name.to_lowercase(),
                        c.publisher.clone().unwrap_or_default().to_lowercase()
                    )
                });
            let r = match cache.reuse_if_unchanged(
                &c.install_dir,
                c.main_executable.as_deref(),
                &key,
            ) {
                Some(rec) => {
                    reuse_ctr.fetch_add(1, Ordering::Relaxed);
                    Some(rec)
                }
                None => enrich(c, &cancel),
            };
            if r.is_some() {
                found_ctr.fetch_add(1, Ordering::Relaxed);
            }
            r
        })
        .collect();
    eprintln!(
        "[scan] 判定+版本耗时 {} ms，缓存复用 {}/{}",
        t_enrich.elapsed().as_millis(),
        reuse_ctr.load(Ordering::Relaxed),
        total_ref
    );

    for r in &recs {
        reporter.found(r);
    }
    let records = recs;
    let scanned = scanned_ctr.load(Ordering::Relaxed);

    reporter.progress(ScanProgress {
        scan_id: String::new(),
        phase: ScanPhase::Merge,
        scanned,
        total,
        found: records.len() as u32,
        current: None,
    });

    let mut merged = dedupe(records);

    // 运行时内存占用：一次全量快照，按 install_dir 前缀 / 主 exe 匹配聚合。
    // 应用未运行 → runtime = None；快照失败静默跳过（该数据是尽力而为的增强信息）。
    let procs = procinfo::snapshot();
    for a in merged.iter_mut() {
        if procs.is_empty() {
            break;
        }
        let (count, ws, private) =
            procinfo::aggregate_for(&procs, &a.install_dir, a.main_executable.as_deref());
        if count > 0 {
            a.runtime = Some(crate::model::RuntimeInfo {
                process_count: count,
                working_set_bytes: ws,
                private_bytes: private,
            });
            // 实测优先，估算值不再展示
            a.est_memory_bytes = None;
        }
    }

    reporter.progress(ScanProgress {
        scan_id: String::new(),
        phase: ScanPhase::Done,
        scanned,
        total,
        found: merged.len() as u32,
        current: None,
    });
    merged
}

#[cfg(test)]
mod smoke {
    use super::*;

    /// 真机冒烟：手动运行 `cargo test -- --ignored --nocapture`
    /// 打印本机检测到的 Electron 应用，验证整条管线。
    #[test]
    #[ignore]
    fn real_machine_scan() {
        let opts = ScanOptions {
            deep_filesystem: true,
            ..Default::default()
        };
        let t = std::time::Instant::now();
        let mut apps = run(&opts, &NullReporter);
        for a in apps.iter_mut() {
            a.risk = Some(crate::risk::assess_lang(a, "zh"));
        }
        let ms = t.elapsed().as_millis();
        println!("扫描耗时 {ms} ms，命中 {} 个 Electron 应用", apps.len());
        let mut confirmed = 0;
        for a in &apps {
            if a.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
            println!(
                "  [{:?}] {} | app={} electron={} chromium={} arch={:?} disk={} mem={} procs={} {}",
                a.confidence,
                a.name,
                a.app_version.as_deref().unwrap_or("-"),
                a.electron_version.as_deref().unwrap_or("未识别"),
                a.chromium_version.as_deref().unwrap_or("-"),
                a.arch,
                crate::report::human(a.size_bytes.unwrap_or(0)),
                a.runtime
                    .as_ref()
                    .map(|rt| crate::report::human(rt.private_bytes))
                    .unwrap_or_else(|| "-".into()),
                a.runtime.as_ref().map(|rt| rt.process_count).unwrap_or(0),
                a.risk
                    .as_ref()
                    .map(|r| format!(
                        "risk={}({})",
                        r.score,
                        format!("{:?}", r.level).to_lowercase()
                    ))
                    .unwrap_or_default()
            );
        }
        println!("其中已确认 {confirmed} 个");
        assert!(
            !apps.is_empty(),
            "未检测到任何 Electron 应用——请确认本机确实装有 Electron 应用"
        );

        // 增量缓存端到端验证：落盘后二次扫描，目录未变应全部命中缓存，显著快于首扫
        cache::save(&apps).expect("缓存落盘失败");
        let loaded = cache::load_records();
        println!("缓存已写入 {} 条", loaded.len());
        assert_eq!(loaded.len(), apps.len(), "缓存条数应与扫描结果一致");
        let t2 = std::time::Instant::now();
        let apps2 = run(&opts, &NullReporter);
        println!(
            "二次扫描（缓存命中）耗时 {} ms，命中 {}",
            t2.elapsed().as_millis(),
            apps2.len()
        );
        assert_eq!(apps2.len(), apps.len(), "缓存命中后的结果集应一致");
        assert!(
            t2.elapsed().as_secs() < 30,
            "缓存全命中时二次扫描应远快于首扫"
        );
    }
}
