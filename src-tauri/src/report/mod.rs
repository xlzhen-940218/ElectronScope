//! 报告导出：JSON / CSV / HTML（自包含单文件）。

use crate::model::AppRecord;
use chrono::Utc;

pub fn strip_paths(apps: &[AppRecord]) -> Vec<AppRecord> {
    apps.iter()
        .map(|a| {
            let mut c = a.clone();
            c.install_dir = std::path::PathBuf::from("[已隐藏]");
            c.main_executable = Some(std::path::PathBuf::from("[已隐藏]"));
            c
        })
        .collect()
}

pub fn render_json(apps: &[AppRecord]) -> String {
    let meta = serde_json::json!({
        "tool": "ElectronScope",
        "version": env!("CARGO_PKG_VERSION"),
        "generatedAt": Utc::now().to_rfc3339(),
        "platform": crate::model::Platform::default(),
        "count": apps.len(),
    });
    let doc = serde_json::json!({ "meta": meta, "apps": apps });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
}

fn csv_cell(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn render_csv(apps: &[AppRecord]) -> String {
    let mut out = String::new();
    out.push_str("name,publisher,appVersion,electronVersion,chromiumVersion,nodeVersion,arch,confidence,source,riskScore,riskLevel,sizeBytes,runtimeMemoryMB,runtimeProcesses,installDir\n");
    for a in apps {
        let risk = a.risk.as_ref();
        let (runtime_mem, runtime_procs) = match a.runtime.as_ref() {
            Some(r) => (
                (r.private_bytes / (1024 * 1024)).to_string(),
                r.process_count.to_string(),
            ),
            None => (String::new(), String::new()),
        };
        let row = [
            &a.name,
            a.publisher.as_deref().unwrap_or(""),
            a.app_version.as_deref().unwrap_or(""),
            a.electron_version.as_deref().unwrap_or(""),
            a.chromium_version.as_deref().unwrap_or(""),
            a.node_version.as_deref().unwrap_or(""),
            &format!("{:?}", a.arch.unwrap_or(crate::model::Arch::Unknown)).to_lowercase(),
            &format!("{:?}", a.confidence).to_lowercase(),
            &format!("{:?}", a.source).to_lowercase(),
            &risk.map(|r| r.score.to_string()).unwrap_or_default(),
            &risk
                .map(|r| format!("{:?}", r.level).to_lowercase())
                .unwrap_or_default(),
            &a.size_bytes.map(|s| s.to_string()).unwrap_or_default(),
            &runtime_mem,
            &runtime_procs,
            &a.install_dir.to_string_lossy(),
        ];
        out.push_str(
            &row.iter()
                .map(|c| csv_cell(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn render_html(apps: &[AppRecord]) -> String {
    let total = apps.len();
    let mut level_count = std::collections::HashMap::new();
    for a in apps {
        if let Some(r) = &a.risk {
            *level_count
                .entry(format!("{:?}", r.level).to_lowercase())
                .or_insert(0) += 1;
        }
    }
    let mut rows = String::new();
    let mut runtime_total: u64 = 0;
    let mut runtime_apps = 0usize;
    for a in apps {
        if let Some(rt) = a.runtime.as_ref() {
            runtime_total += rt.private_bytes;
            runtime_apps += 1;
        }
        let r = a.risk.as_ref();
        let lvl = r
            .map(|x| format!("{:?}", x.level).to_lowercase())
            .unwrap_or("unknown".into());
        let score = r.map(|x| x.score.to_string()).unwrap_or("-".into());
        let mem = a
            .runtime
            .as_ref()
            .map(|rt| human(rt.private_bytes))
            .unwrap_or_else(|| "-".into());
        rows.push_str(&format!(
            "<tr class=\"lvl-{lvl}\"><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{mem}</td><td class=\"badge b-{lvl}\">{lvl}</td><td class=\"num\">{score}</td></tr>",
            esc(&a.name),
            esc(a.publisher.as_deref().unwrap_or("")),
            esc(a.app_version.as_deref().unwrap_or("")),
            esc(a.electron_version.as_deref().unwrap_or("未识别")),
            esc(a.chromium_version.as_deref().unwrap_or("")),
            esc(&format!("{:?}", a.confidence).to_lowercase()),
            a.size_bytes.map(human).unwrap_or("-".into()),
        ));
    }
    let gen = Utc::now().format("%Y-%m-%d %H:%M");
    format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>ElectronScope 报告</title>\
<style>*{{box-sizing:border-box}}body{{font:14px/1.6 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;margin:0;color:#1a1a1a;background:#fafafa}}\
header{{background:#111;color:#fff;padding:24px 32px}}h1{{margin:0 0 4px;font-size:20px}}.sub{{opacity:.7;font-size:13px}}\
main{{padding:24px 32px;max-width:1200px;margin:0 auto}}.cards{{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:20px}}\
.card{{background:#fff;border:1px solid #e5e5e5;border-radius:10px;padding:16px 20px;min-width:120px}}.card .n{{font-size:24px;font-weight:700}}\
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e5e5e5;border-radius:10px;overflow:hidden}}\
th,td{{padding:10px 12px;text-align:left;border-bottom:1px solid #f0f0f0}}th{{background:#f5f5f5;font-size:12px;text-transform:uppercase;color:#666}}\
.num{{text-align:right}}.badge{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px}}\
.b-critical{{background:#fee2e2;color:#b91c1c}}.b-high{{background:#ffedd5;color:#c2410c}}.b-medium{{background:#fef9c3;color:#a16207}}.b-low{{background:#dcfce7;color:#15803d}}.b-unknown{{background:#e5e7eb;color:#374151}}\
.lvl-critical{{background:#fff7f7}}footer{{padding:24px 32px;color:#888;font-size:12px}}</style></head>\
<body><header><h1>ElectronScope 盘点报告</h1><div class=\"sub\">生成于 {gen} · 共 {total} 个 Electron 应用</div></header>\
<main><div class=\"cards\"><div class=\"card\"><div class=\"n\">{total}</div><div>应用总数</div></div>\
<div class=\"card\"><div class=\"n\">{}</div><div>Critical</div></div>\
<div class=\"card\"><div class=\"n\">{}</div><div>High</div></div>\
<div class=\"card\"><div class=\"n\">{}</div><div>Medium</div></div>\
<div class=\"card\"><div class=\"n\">{runtime_mem_total}</div><div>运行中内存（{runtime_apps} 个应用）</div></div></div>\
<table><thead><tr><th>名称</th><th>厂商</th><th>应用版本</th><th>Electron</th><th>Chromium</th><th>置信度</th><th>大小</th><th>内存</th><th>风险</th><th>分数</th></tr></thead>\
<tbody>{rows}</tbody></table></main>\
<footer>ElectronScope v{ver} · 风险库 {db} · 本文件自包含，可离线打开</footer></body></html>",
        level_count.get("critical").unwrap_or(&0),
        level_count.get("high").unwrap_or(&0),
        level_count.get("medium").unwrap_or(&0),
        runtime_mem_total = human(runtime_total),
        runtime_apps = runtime_apps,
        ver = env!("CARGO_PKG_VERSION"),
        db = crate::risk::riskdb::load().info().data_version,
    )
}

pub fn human(bytes: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut b = bytes as f64;
    let mut i = 0;
    while b >= 1024.0 && i < 4 {
        b /= 1024.0;
        i += 1;
    }
    format!("{b:.1}{}", U[i])
}
