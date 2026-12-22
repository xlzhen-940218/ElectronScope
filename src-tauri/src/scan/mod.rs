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

/// 去重合并：
/// 1. 记录先按质量排序（置信度 > 来源优先级 > 有 Electron 版本 > 有主 exe），
///    最优者为合并基底，字段用「非空补空」；
/// 2. 主键 = 规范化主 exe 路径（或 name|publisher）；
/// 3. 同树合并：install_dir 相同或互为前后缀，且弱记录（无 Electron 版本）
///    并入强记录——修复“同一安装被识别为两条”的情况（Squirrel 多版本
///    目录互不相同、且各自带版本信息，不受影响，仍保留多条）。
fn src_rank(s: InstallSource) -> u8 {
    match s {
        InstallSource::Registry => 5,
        InstallSource::Msix => 4,
        InstallSource::Appbundle => 4,
        InstallSource::Desktop => 3,
        InstallSource::Package => 2,
        InstallSource::Filesystem => 1,
    }
}

fn conf_rank(c: Confidence) -> u8 {
    match c {
        Confidence::Confirmed => 2,
        Confidence::Likely => 1,
        Confidence::Unknown => 0,
    }
}

fn dedupe(v: Vec<AppRecord>) -> Vec<AppRecord> {
    // 名称内嵌版本号（如 "ZCode 4.2.1"）通常来自目录名/弱来源，非规范展示名
    let name_has_version = |n: &str| -> u8 {
        if n.chars().any(|ch| ch.is_ascii_digit()) {
            1
        } else {
            0
        }
    };
    let arch_known = |a: &Option<Arch>| -> u8 {
        match a {
            Some(Arch::X64 | Arch::Arm64 | Arch::Ia32 | Arch::Universal) => 1,
            _ => 0,
        }
    };

    let mut records = v;
    records.sort_by(|a, b| {
        conf_rank(b.confidence)
            .cmp(&conf_rank(a.confidence))
            .then_with(|| src_rank(b.source).cmp(&src_rank(a.source)))
            .then_with(|| {
                b.electron_version
                    .is_some()
                    .cmp(&a.electron_version.is_some())
            })
            .then_with(|| arch_known(&b.arch).cmp(&arch_known(&a.arch)))
            .then_with(|| name_has_version(&a.name).cmp(&name_has_version(&b.name)))
            .then_with(|| {
                b.main_executable
                    .is_some()
                    .cmp(&a.main_executable.is_some())
            })
    });

    let norm_dir = |p: &std::path::Path| -> String {
        p.to_string_lossy()
            .to_lowercase()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_string()
    };
    let exe_key = |r: &AppRecord| -> String {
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
    // 路径相关：相同或互为前后缀（分隔符统一、边界对齐）
    fn dir_related(a: &str, b: &str) -> bool {
        let a = a.trim_end_matches('/');
        let b = b.trim_end_matches('/');
        if a == b {
            return true;
        }
        let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
        long.starts_with(short) && long.as_bytes().get(short.len()) == Some(&b'/')
    }

    #[cfg(test)]
    if std::env::var("ES_DEBUG_DEDUPE").is_ok() {
        for r in &records {
            eprintln!(
                "[dedupe] {} | src={:?} conf={:?} dir={} exe={:?} ev={:?} arch={:?}",
                r.name,
                r.source,
                r.confidence,
                norm_dir(&r.install_dir),
                r.main_executable,
                r.electron_version,
                r.arch
            );
        }
    }

    fn merge_fields(existing: &mut AppRecord, rec: AppRecord) {
        if src_rank(rec.source) > src_rank(existing.source) {
            existing.source = rec.source;
        }
        if existing.app_version.is_none() {
            existing.app_version = rec.app_version;
        }
        if existing.electron_version.is_none() {
            existing.electron_version = rec.electron_version.clone();
            existing.chromium_version = rec.chromium_version.clone();
            existing.node_version = rec.node_version.clone();
        }
        if existing.publisher.is_none() {
            existing.publisher = rec.publisher;
        }
        if existing.arch.is_none() {
            existing.arch = rec.arch;
        }
        if existing.main_executable.is_none() {
            existing.main_executable = rec.main_executable;
        }
        if existing.runtime.is_none() {
            existing.runtime = rec.runtime;
        }
        if existing.est_memory_bytes.is_none() {
            existing.est_memory_bytes = rec.est_memory_bytes;
        }
        // 展示名：基底名内嵌版本号（如 "ZCode 4.2.1"）而弱来源记录名更干净时，采用干净名
        let clean = |n: &str| -> bool { !n.chars().any(|ch| ch.is_ascii_digit()) };
        if clean(&rec.name) && !clean(&existing.name) {
            existing.name = rec.name;
        }
        existing.evidence.extend(rec.evidence);
        existing.notes.extend(rec.notes);
        if conf_rank(rec.confidence) > conf_rank(existing.confidence) {
            existing.confidence = rec.confidence;
        }
    }

    let mut map: std::collections::HashMap<String, AppRecord> = std::collections::HashMap::new();
    let mut dir_index: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for rec in records.drain(..) {
        let ek = exe_key(&rec);
        let dk = norm_dir(&rec.install_dir);

        let target = if map.contains_key(&ek) {
            Some(ek.clone())
        } else if let Some(tk) = dir_index.get(&dk).cloned() {
            Some(tk)
        } else {
            // 记录数小，线性找前后缀相关的已有树；只并入无 Electron 版本的弱记录
            let related = map
                .iter()
                .find(|(_, existing)| {
                    rec.electron_version.is_none()
                        && dir_related(&norm_dir(&existing.install_dir), &dk)
                })
                .map(|(k, _)| k.clone());
            related
        };

        if let Some(tk) = target {
            if let Some(existing) = map.get_mut(&tk) {
                merge_fields(existing, rec);
                dir_index.entry(dk).or_insert(tk);
                continue;
            }
        }
        dir_index.insert(dk.clone(), ek.clone());
        map.insert(ek, rec);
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

#[cfg(test)]
mod dedupe_tests {
    use super::*;
    use crate::model::{InstallSource, RuntimeInfo};

    fn rec(
        name: &str,
        dir: &str,
        exe: Option<&str>,
        ev: Option<&str>,
        src: InstallSource,
        conf: Confidence,
    ) -> AppRecord {
        AppRecord {
            id: String::new(),
            name: name.into(),
            publisher: None,
            platform: Platform::default(),
            source: src,
            install_dir: std::path::PathBuf::from(dir),
            main_executable: exe.map(std::path::PathBuf::from),
            app_version: None,
            electron_version: ev.map(|s| s.into()),
            chromium_version: None,
            node_version: None,
            arch: None,
            size_bytes: None,
            install_date: None,
            last_modified: None,
            evidence: Vec::new(),
            confidence: conf,
            is_electron: true,
            risk: None,
            runtime: Some(RuntimeInfo {
                process_count: 4,
                working_set_bytes: 1,
                private_bytes: 2,
            }),
            est_memory_bytes: None,
            notes: Vec::new(),
        }
    }

    #[test]
    fn merges_same_tree_weak_record() {
        let v = vec![
            rec(
                "ZCode 4.2.1",
                r"C:\Programs\ZCode",
                None,
                None,
                InstallSource::Filesystem,
                Confidence::Confirmed,
            ),
            rec(
                "ZCode",
                r"C:\Programs\ZCode",
                Some(r"C:\Programs\ZCode\ZCode.exe"),
                Some("44.7.0"),
                InstallSource::Registry,
                Confidence::Confirmed,
            ),
        ];
        let out = dedupe(v);
        assert_eq!(out.len(), 1, "同目录两条应合并为一条");
        let merged = &out[0];
        // 最优基底（registry + 有版本）的名字与版本保留
        assert_eq!(merged.name, "ZCode");
        assert_eq!(merged.electron_version.as_deref(), Some("44.7.0"));
        assert_eq!(merged.source, InstallSource::Registry);
    }

    #[test]
    fn merges_nested_tree_weak_record() {
        let v = vec![
            rec(
                "App",
                r"C:\Apps\App",
                Some(r"C:\Apps\App\app.exe"),
                Some("35.0.0"),
                InstallSource::Registry,
                Confidence::Confirmed,
            ),
            rec(
                "App 1.0",
                r"C:\Apps\App\bin",
                Some(r"C:\Apps\App\bin\stub.exe"),
                None,
                InstallSource::Filesystem,
                Confidence::Confirmed,
            ),
        ];
        let out = dedupe(v);
        assert_eq!(out.len(), 1, "嵌套子树的弱记录应并入");
        assert_eq!(out[0].name, "App");
        assert_eq!(
            out[0].main_executable.as_deref(),
            Some(std::path::Path::new(r"C:\Apps\App\app.exe"))
        );
    }

    #[test]
    fn keeps_multi_version_records() {
        // Squirrel 多版本：目录互不为前后缀（app-1.0 vs app-2.0），且各自带版本 → 保留多条
        let v = vec![
            rec(
                "App",
                r"C:\Apps\app-2.0",
                Some(r"C:\Apps\app-2.0\app.exe"),
                Some("35.0.0"),
                InstallSource::Filesystem,
                Confidence::Confirmed,
            ),
            rec(
                "App",
                r"C:\Apps\app-1.0",
                Some(r"C:\Apps\app-1.0\app.exe"),
                Some("30.0.0"),
                InstallSource::Filesystem,
                Confidence::Confirmed,
            ),
        ];
        let out = dedupe(v);
        assert_eq!(out.len(), 2, "不同版本目录应保留多条");
    }

    #[test]
    fn keeps_strong_sibling_record() {
        // 同树但强记录（有 Electron 版本）不并入：可能是嵌套的独立应用
        let v = vec![
            rec(
                "Outer",
                r"C:\Tools",
                Some(r"C:\Tools\outer.exe"),
                Some("35.0.0"),
                InstallSource::Registry,
                Confidence::Confirmed,
            ),
            rec(
                "Inner",
                r"C:\Tools\inner",
                Some(r"C:\Tools\inner\inner.exe"),
                Some("40.0.0"),
                InstallSource::Filesystem,
                Confidence::Confirmed,
            ),
        ];
        let out = dedupe(v);
        assert_eq!(out.len(), 2, "有版本的强记录不应被前后缀合并");
    }

    #[test]
    fn base_prefers_clean_name_and_known_arch() {
        // 同目录同置信度同来源、两条都带版本：基底应选「名称无版本号 + arch 已知」的记录
        let mut weak = rec(
            "ZCode 4.2.1",
            r"C:\Programs\ZCode",
            Some(r"C:\Programs\ZCode\updater.exe"),
            Some("44.7.0"),
            InstallSource::Filesystem,
            Confidence::Confirmed,
        );
        weak.arch = Some(Arch::Unknown);
        let mut strong = rec(
            "ZCode",
            r"C:\Programs\ZCode",
            Some(r"C:\Programs\ZCode\ZCode.exe"),
            Some("44.7.0"),
            InstallSource::Filesystem,
            Confidence::Confirmed,
        );
        strong.arch = Some(Arch::X64);
        // 插入顺序故意让弱记录在前（排序必须能纠正）
        let out = dedupe(vec![weak, strong]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "ZCode");
        assert_eq!(out[0].arch, Some(Arch::X64));
    }
}
