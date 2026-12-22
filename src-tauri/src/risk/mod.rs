//! 离线风险评估：生命周期(40) + 漏洞(35) + 陈旧度(15)，全部可解释。
//! 数据来自内置风险库（`riskdb`，官方发布数据聚合），支持用户目录覆盖刷新。

pub mod riskdb;

use crate::model::{AppRecord, RiskAssessment, RiskLevel, RiskReason, VulnHit};
use riskdb::RiskDb;

/// 漏洞维度权重（PLAN §7.1）：按 severity 加权求和，上限 35。
fn severity_weight(sev: &str) -> u32 {
    match sev {
        "critical" => 12,
        "high" => 7,
        "medium" => 3,
        "low" => 1,
        _ => 0,
    }
}

fn major_of(v: &str) -> Option<u32> {
    v.split('.').next().and_then(|s| s.parse::<u32>().ok())
}

/// 评语文案语言：settings.language，"auto" 按 zh 处理（应用默认语言）。
fn is_en(lang: &str) -> bool {
    lang.eq_ignore_ascii_case("en")
}

pub fn assess_lang(app: &AppRecord, lang: &str) -> RiskAssessment {
    let db = riskdb::load();
    assess_with_db(app, db, lang)
}

pub fn assess_with_db(app: &AppRecord, db: &RiskDb, lang: &str) -> RiskAssessment {
    let en = is_en(lang);
    let latest = db.releases.latest_stable_major;
    let window = db.releases.supported_window.max(1);
    let mut reasons: Vec<RiskReason> = Vec::new();
    let mut score: u32 = 0;
    let mut eol = false;

    let ev = match &app.electron_version {
        Some(v) => v.clone(),
        None => {
            return RiskAssessment {
                score: 0,
                level: RiskLevel::Unknown,
                reasons: vec![RiskReason {
                    code: "unknown".into(),
                    title: if en {
                        "Cannot assess".into()
                    } else {
                        "无法评估".into()
                    },
                    detail: if en {
                        "Electron version not identified; no guessing.".into()
                    } else {
                        "未识别到 Electron 版本，不做臆测。".into()
                    },
                    points: 0,
                }],
                eol: false,
                majors_behind: None,
                latest_stable: Some(latest.to_string()),
                data_version: db.releases.data_version.clone(),
                vulns: Vec::new(),
            };
        }
    };

    let m = major_of(&ev).unwrap_or(0);
    let behind = latest.saturating_sub(m);
    let majors_behind = Some(behind);

    // 生命周期 (max 40)。官方政策：最新 3 个稳定主版本受支持，
    // 即 supported = {latest, latest-1, latest-2}，m + window <= latest 即 EOL。
    if m + window <= latest {
        eol = true;
        score += 40;
        let detail_suffix = db
            .releases
            .majors
            .get(&m.to_string())
            .map(|i| {
                if en {
                    format!(
                        "Its last update was {} ({}).",
                        i.latest_patch, i.latest_patch_date
                    )
                } else {
                    format!(
                        "该主版本最后一次更新是 {}（{}）。",
                        i.latest_patch, i.latest_patch_date
                    )
                }
            })
            .unwrap_or_else(|| {
                if en {
                    "This major is not in the official release data.".into()
                } else {
                    "该主版本不在官方发布数据中。".into()
                }
            });
        reasons.push(RiskReason {
            code: "eol".into(),
            title: if en {
                format!("Electron {m} is out of the support window")
            } else {
                format!("Electron {m} 已超出支持窗口")
            },
            detail: if en {
                format!(
                    "Only the latest {window} stable majors are maintained (baseline {latest}, data {}). {detail_suffix}",
                    db.releases.data_version
                )
            } else {
                format!(
                    "官方仅维护最近 {window} 个稳定主版本（当前基线主版本 {latest}，数据 {}）。{detail_suffix}",
                    db.releases.data_version
                )
            },
            points: 40,
        });
    } else if behind >= 1 {
        let pts = 20 - (behind.min(2) as u32) * 10;
        score += pts;
        reasons.push(RiskReason {
            code: "outdated".into(),
            title: if en {
                format!("{behind} major version(s) behind")
            } else {
                format!("落后 {behind} 个主版本")
            },
            detail: if en {
                format!("Electron {ev}, baseline major {latest}.")
            } else {
                format!("Electron {ev}，基线主版本 {latest}。")
            },
            points: pts as u8,
        });
    }

    // 漏洞维度 (max 35)：命中风险库条目按 severity 加权求和。
    // 内置库当前为 EOL 推断条目（无虚构 CVE）；接入经核实漏洞源后同一套评分生效。
    let hits = db.vulns_for(&ev);
    let mut vuln_score: u32 = 0;
    let vuln_hits: Vec<VulnHit> = hits
        .iter()
        .map(|v| {
            vuln_score += severity_weight(&v.severity);
            VulnHit {
                id: v.id.clone(),
                severity: v.severity.clone(),
                summary: if v.inferred && en {
                    format!(
                        "Electron {} is past the official support window; security updates have stopped, so published Chromium vulnerabilities remain unpatched.",
                        v.id.trim_start_matches("eol-major-")
                    )
                } else {
                    v.summary.clone()
                },
                fixed_in: v.fixed_in.clone(),
                inferred: v.inferred,
            }
        })
        .collect();
    if !vuln_hits.is_empty() {
        let capped = vuln_score.min(35);
        score += capped;
        reasons.push(RiskReason {
            code: "vulns".into(),
            title: if en {
                format!("Matches {} known risk entr{}", vuln_hits.len(), if vuln_hits.len() == 1 { "y" } else { "ies" })
            } else {
                format!("命中 {} 条已知风险条目", vuln_hits.len())
            },
            detail: {
                let inferred_note = if hits.iter().all(|v| v.inferred) {
                    if en {
                        " Current entries are inferred from end-of-support status; no specific CVE IDs are cited."
                    } else {
                        "当前条目由「停止安全更新」状态推断，未引用具体 CVE 编号。"
                    }
                } else {
                    ""
                };
                if en {
                    format!("Severity-weighted total {capped} (cap 35).{inferred_note}")
                } else {
                    format!("按严重度加权累计 {capped} 分（上限 35）。{inferred_note}")
                }
            },
            points: capped as u8,
        });
    }

    // 陈旧度 (max 15)：距应用上次修改时间
    if let Some(lm) = app.last_modified {
        let days = (chrono::Utc::now() - lm).num_days();
        let pts = if days > 730 {
            15
        } else if days > 365 {
            10
        } else if days > 180 {
            5
        } else {
            0
        };
        if pts > 0 {
            score += pts;
            reasons.push(RiskReason {
                code: "stale".into(),
                title: if en {
                    format!("Not updated for {days} days")
                } else {
                    format!("安装已 {days} 天未更新")
                },
                detail: if en {
                    "A long-unupdated app usually stays on an old Electron.".into()
                } else {
                    "长期未更新通常意味着同时停留在旧 Electron。".into()
                },
                points: pts as u8,
            });
        }
    }

    let level = if score >= 75 {
        RiskLevel::Critical
    } else if score >= 50 {
        RiskLevel::High
    } else if score >= 25 {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    };

    RiskAssessment {
        score: score.min(100) as u8,
        level,
        reasons,
        eol,
        majors_behind,
        latest_stable: Some(latest.to_string()),
        data_version: db.releases.data_version.clone(),
        vulns: vuln_hits,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppRecord;

    fn app_with_electron(v: &str) -> AppRecord {
        let mut a = empty_app();
        a.electron_version = Some(v.into());
        a
    }

    fn empty_app() -> AppRecord {
        AppRecord {
            id: String::new(),
            name: String::new(),
            publisher: None,
            platform: crate::model::Platform::Windows,
            source: crate::model::InstallSource::Registry,
            install_dir: std::path::PathBuf::new(),
            main_executable: None,
            app_version: None,
            electron_version: None,
            chromium_version: None,
            node_version: None,
            arch: None,
            size_bytes: None,
            install_date: None,
            last_modified: None,
            evidence: Vec::new(),
            confidence: crate::model::Confidence::Confirmed,
            is_electron: true,
            risk: None,
            runtime: None,
            est_memory_bytes: None,
            notes: Vec::new(),
        }
    }

    #[test]
    fn latest_is_low() {
        let db = riskdb::load();
        let latest_major = db.releases.latest_stable_major;
        let a = app_with_electron(&format!("{latest_major}.0.0"));
        let r = assess_with_db(&a, db, "zh");
        assert_eq!(r.score, 0);
        assert_eq!(r.level, RiskLevel::Low);
        assert!(!r.eol);
        assert!(r.vulns.is_empty());
    }

    #[test]
    fn eol_major_gets_lifecycle_and_vulns() {
        let db = riskdb::load();
        // 刚出支持窗口的主版本（latest-3）：生命周期 40 + 恰好 1 条 EOL 推断漏洞(7)
        let eol_major = db.releases.latest_stable_major - db.releases.supported_window;
        let a = app_with_electron(&format!("{eol_major}.0.0"));
        let r = assess_with_db(&a, db, "zh");
        assert!(r.eol);
        assert_eq!(r.score, 47);
        assert_eq!(r.level, RiskLevel::Medium);
        assert!(r.vulns.iter().any(|v| v.inferred));

        // 越旧命中越多条（每超出 1 个主版本 +7），封顶 35 → 40+35=75 Critical
        let old = app_with_electron("32.0.0");
        let r2 = assess_with_db(&old, db, "zh");
        assert_eq!(r2.score, 75);
        assert_eq!(r2.level, RiskLevel::Critical);
        assert!(r2.vulns.len() >= 5);
    }

    #[test]
    fn unknown_version_is_unknown_level() {
        let a = empty_app();
        let r = assess_lang(&a, "zh");
        assert_eq!(r.level, RiskLevel::Unknown);
        assert_eq!(r.score, 0);
    }

    #[test]
    fn chromium_mapping_is_real_data() {
        let db = riskdb::load();
        let (cr, nd) = db.chromium_node("43.8.13");
        let cr = cr.expect("major 43 应在官方数据中");
        assert!(
            cr.starts_with("150."),
            "major 43 → Chromium 150.x，实际 {cr}"
        );
        assert!(nd.is_some());
        let (cr2, _) = db.chromium_node("999.0.0");
        assert!(cr2.is_none(), "未收录主版本不得臆测");
    }
}
