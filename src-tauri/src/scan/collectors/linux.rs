//! Linux 采集器：解析 .desktop，回溯可执行文件，扫描 /opt 等目录。

use super::Candidate;
use crate::model::InstallSource;
use std::path::{Path, PathBuf};

fn desktop_dirs() -> Vec<PathBuf> {
    let mut v = vec![
        PathBuf::from("/usr/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    ];
    if let Some(h) = dirs::home_dir() {
        v.push(h.join(".local/share/applications"));
    }
    v
}

/// 从 Exec 行提取可执行文件 token：去字段码(%f/%U/...)、处理 env 前缀与引号。
fn exe_from_exec(exec: &str) -> Option<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut quote: Option<char> = None;
    let mut cur = String::new();
    for ch in exec.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                c => cur.push(c),
            },
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    let mut i = 0;
    if tokens.first().map(|s| s.as_str()) == Some("env") {
        i = 1;
        while i < tokens.len() && tokens[i].contains('=') {
            i += 1; // 跳过 VAR=val
        }
    }
    tokens.get(i).cloned()
}

fn which(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return if p.exists() { Some(p) } else { None };
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn parse_desktop(file: &Path) -> Option<Candidate> {
    let text = std::fs::read_to_string(file).ok()?;
    let mut name = None;
    let mut exec = None;
    let mut comment = None;
    for line in text.lines() {
        let t = line.trim();
        // 只解析 [Desktop Entry] 主段；[Desktop Action xxx] 段的 Name/Exec 不是应用本体
        if t.starts_with('[') {
            if t != "[Desktop Entry]" {
                break;
            }
            continue;
        }
        if let Some(v) = t.strip_prefix("Name=") {
            if name.is_none() {
                name = Some(v.trim().to_string());
            }
        } else if let Some(v) = t.strip_prefix("Exec=") {
            if exec.is_none() {
                exec = Some(v.trim().to_string());
            }
        } else if let Some(v) = t.strip_prefix("Comment=") {
            if comment.is_none() {
                comment = Some(v.trim().to_string());
            }
        }
    }
    let name = name?;
    let exec = exec?;
    let exe_token = exe_from_exec(&exec)?;
    let exe = which(&exe_token)?;
    let install_dir = exe.parent()?.to_path_buf();
    Some(Candidate {
        name,
        publisher: comment,
        source: InstallSource::Desktop,
        install_dir,
        main_executable: Some(exe),
        app_version: None,
        install_date: None,
        notes: Vec::new(),
        pre_evidence: Vec::new(),
    })
}

/// 目录补扫：命中 Electron 特征目录（便携 /opt 布局与 deb/rpm 的 /usr/share 布局）。
/// 与 Windows 补扫同款性能模式：一次 read_dir 拿齐 file_type 与签名判断，
/// 命中前不做逐项 exists()。
fn sweep(extra_roots: &[PathBuf]) -> Vec<Candidate> {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = super::default_roots(crate::model::Platform::Linux)
        .into_iter()
        .chain(extra_roots.iter().cloned())
        .map(|p| (p, 0))
        .collect();
    // /usr/share 下的文档/图标/ locale 等巨树：不可能是 Electron 安装位
    let pruned = |name_lower: &str| -> bool {
        matches!(
            name_lower,
            "doc"
                | "documentation"
                | "man"
                | "icons"
                | "locale"
                | "locales"
                | "fonts"
                | "help"
                | "i18n"
                | "zoneinfo"
                | "perl"
                | "texlive"
                | "emacs"
                | "pkgconfig"
                | "cmake"
                | "aclocal"
                | "gir-1.0"
                | "gtk-doc"
                | "node_modules"
                | "applications"
        )
    };
    while let Some((dir, depth)) = stack.pop() {
        if depth > 4 {
            continue;
        }
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let mut has_resources = false;
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for e in rd.flatten() {
            // d_type 随枚举返回，无需额外 stat
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if !ft.is_dir() {
                continue;
            }
            let lower = e.file_name().to_string_lossy().to_lowercase();
            if pruned(&lower) {
                continue;
            }
            if lower == "resources" {
                has_resources = true;
            }
            subdirs.push(e.path());
        }

        let hit = has_resources
            && (dir.join("resources/app.asar").is_file()
                || dir.join("resources/app/package.json").is_file());
        if hit {
            let name = dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let main = std::fs::read_dir(&dir).ok().and_then(|rd| {
                rd.flatten().map(|e| e.path()).find(|p| {
                    p.is_file()
                        && p.file_stem().map(|s| s.to_string_lossy().to_lowercase())
                            == Some(name.to_lowercase())
                })
            });
            out.push(Candidate {
                name,
                publisher: None,
                source: InstallSource::Filesystem,
                install_dir: dir,
                main_executable: main,
                app_version: None,
                install_date: None,
                notes: vec!["文件系统发现".into()],
                pre_evidence: Vec::new(),
            });
            continue; // 命中即停，不再下钻
        }
        for p in subdirs {
            stack.push((p, depth + 1));
        }
    }
    out
}

pub fn collect(extra_roots: &[PathBuf]) -> Vec<Candidate> {
    let mut out = Vec::new();
    for dir in desktop_dirs() {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("desktop") {
                    if let Some(c) = parse_desktop(&p) {
                        out.push(c);
                    }
                }
            }
        }
    }
    out.extend(sweep(extra_roots));
    out
}
