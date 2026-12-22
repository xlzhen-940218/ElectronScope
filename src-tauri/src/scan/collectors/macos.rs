//! macOS 采集器：扫描 .app bundle，读取 Info.plist。

use super::Candidate;
use crate::model::InstallSource;
use chrono::DateTime;
use std::path::Path;

fn read_bundle(app: &Path) -> Option<Candidate> {
    let info = app.join("Contents/Info.plist");
    let val = plist::Value::from_file(&info).ok()?;
    let dict = val.as_dictionary()?;
    let get = |k: &str| -> Option<String> {
        dict.get(k)
            .and_then(|v| v.as_string().map(|s| s.to_string()))
    };
    let name = get("CFBundleDisplayName")
        .or_else(|| get("CFBundleName"))
        .or_else(|| app.file_name().map(|s| s.to_string_lossy().into_owned()))?;
    let exe = get("CFBundleExecutable");
    let main_executable = exe
        .as_ref()
        .map(|e| app.join("Contents/MacOS").join(e))
        .filter(|p| p.exists());
    let version = get("CFBundleShortVersionString");

    // 安装时间取 bundle 的创建/修改时间
    let modified = std::fs::metadata(app)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(DateTime::<chrono::Utc>::from);

    Some(Candidate {
        name,
        publisher: get("CFBundleIdentifier"),
        source: InstallSource::Appbundle,
        install_dir: app.to_path_buf(),
        main_executable,
        app_version: version,
        install_date: modified,
        notes: Vec::new(),
        pre_evidence: Vec::new(),
    })
}

fn walk(root: &Path, depth: usize, out: &mut Vec<Candidate>) {
    if depth > 3 {
        return;
    }
    let rd = match std::fs::read_dir(root) {
        Ok(r) => r,
        Err(_) => return,
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.extension().and_then(|s| s.to_str()) == Some("app") {
                if let Some(c) = read_bundle(&p) {
                    out.push(c);
                }
                continue; // 不再进入 .app 内部
            }
            // 允许 /Applications/Utilities 之类的嵌套
            walk(&p, depth + 1, out);
        }
    }
}

pub fn collect(extra_roots: &[std::path::PathBuf]) -> Vec<Candidate> {
    let mut out = Vec::new();
    for r in super::default_roots(crate::model::Platform::Macos)
        .into_iter()
        .chain(extra_roots.iter().cloned())
    {
        walk(&r, 0, &mut out);
    }
    out
}
