//! Windows 采集器：注册表 Uninstall + Squirrel + 文件系统补扫 + MSIX。

use super::{default_roots, Candidate};
use crate::model::{Evidence, EvidenceKind, InstallSource, Platform};
use chrono::{NaiveDate, Utc};
use std::path::{Path, PathBuf};
use winreg::enums::*;
use winreg::RegKey;

/// 返回 (hive, 子键路径)
fn uninstall_keys() -> Vec<(RegKey, &'static str)> {
    vec![
        (
            RegKey::predef(HKEY_LOCAL_MACHINE),
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            RegKey::predef(HKEY_LOCAL_MACHINE),
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            RegKey::predef(HKEY_CURRENT_USER),
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ]
}

fn get_str(k: &RegKey, name: &str) -> Option<String> {
    k.get_value::<String, _>(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_install_date(raw: &str) -> Option<chrono::DateTime<Utc>> {
    // 形如 YYYYMMDD
    if raw.len() >= 8 && raw.chars().all(|c| c.is_ascii_digit()) {
        let y: i32 = raw[0..4].parse().ok()?;
        let m: u32 = raw[4..6].parse().ok()?;
        let d: u32 = raw[6..8].parse().ok()?;
        NaiveDate::from_ymd_opt(y, m, d)?
            .and_hms_opt(0, 0, 0)
            .map(|dt| dt.and_utc())
    } else {
        None
    }
}

/// 从带引号的命令串/图标路径中提取可执行文件路径。
/// DisplayIcon 常见形态："app.exe,0"（带图标索引）或直接是 .ico 图标——
/// 只接受 .exe 结尾的路径，否则会把图标当主程序（真机踩坑：ZCode）。
fn exe_from_command(cmd: &str) -> Option<PathBuf> {
    let cmd = cmd.trim();
    let token = if let Some(rest) = cmd.strip_prefix('"') {
        let end = rest.find('"')?;
        &rest[..end]
    } else {
        cmd.split_whitespace().next().unwrap_or(cmd)
    };
    // 剥离 DisplayIcon 的 ",<index>" 后缀
    let token = token.split(',').next()?.trim();
    if token.is_empty() {
        return None;
    }
    let p = PathBuf::from(token);
    if p.extension()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("exe"))
        .unwrap_or(false)
    {
        Some(p)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exe_from_command_rejects_icons_and_indexes() {
        assert_eq!(
            exe_from_command(r"C:\Apps\App\uninstallerIcon.ico"),
            None,
            ".ico 不是主程序"
        );
        assert_eq!(
            exe_from_command(r"C:\Apps\App\app.exe,0"),
            Some(PathBuf::from(r"C:\Apps\App\app.exe")),
            ",0 索引后缀应剥离"
        );
        assert_eq!(
            exe_from_command(r#""C:\Apps\App\app.exe""#),
            Some(PathBuf::from(r"C:\Apps\App\app.exe"))
        );
        assert_eq!(
            exe_from_command(r"C:\Apps\App\ZCode.exe"),
            Some(PathBuf::from(r"C:\Apps\App\ZCode.exe"))
        );
    }
}

/// 在目录中挑选主 exe：优先匹配应用名，其次取最大的 exe。
pub fn find_main_exe(dir: &Path, name: &str) -> Option<PathBuf> {
    let want = name
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect::<String>();
    let mut best: Option<(u64, PathBuf)> = None;
    let rd = std::fs::read_dir(dir).ok()?;
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) != Some("exe") {
            continue;
        }
        let stem = p
            .file_stem()
            .map(|s| {
                s.to_string_lossy()
                    .to_lowercase()
                    .chars()
                    .filter(|c| c.is_alphanumeric())
                    .collect::<String>()
            })
            .unwrap_or_default();
        let size = e.metadata().map(|m| m.len()).unwrap_or(0);
        if !want.is_empty() && stem == want {
            return Some(p); // 完全匹配优先
        }
        if best.as_ref().map(|(s, _)| size > *s).unwrap_or(true) {
            best = Some((size, p));
        }
    }
    best.map(|(_, p)| p)
}

fn from_registry() -> Vec<Candidate> {
    let mut out = Vec::new();
    for (hive, path) in uninstall_keys() {
        let key = match hive.open_subkey_with_flags(path, KEY_READ) {
            Ok(k) => k,
            Err(_) => continue,
        };
        for name in key.enum_keys().flatten() {
            let sub = match key.open_subkey_with_flags(&name, KEY_READ) {
                Ok(s) => s,
                Err(_) => continue,
            };
            // 跳过系统组件
            let parent = get_str(&sub, "ParentKeyName");
            let system = get_str(&sub, "SystemComponent");
            if parent.is_some() || system.as_deref() == Some("1") {
                continue;
            }
            let display = match get_str(&sub, "DisplayName") {
                Some(d) => d,
                None => continue,
            };
            if get_str(&sub, "UninstallString").is_none()
                && get_str(&sub, "QuietUninstallString").is_none()
            {
                // 无卸载串通常非独立应用
                continue;
            }
            let publisher = get_str(&sub, "Publisher");
            let version = get_str(&sub, "DisplayVersion");
            let install_loc = get_str(&sub, "InstallLocation").map(PathBuf::from);
            let icon = get_str(&sub, "DisplayIcon").and_then(|s| exe_from_command(&s));
            let uninstall = get_str(&sub, "UninstallString").and_then(|s| exe_from_command(&s));
            let date = get_str(&sub, "InstallDate").and_then(|s| parse_install_date(&s));

            // 推断 install_dir / main_exe
            let mut install_dir: Option<PathBuf> = None;
            if let Some(ref il) = install_loc {
                if il.exists() {
                    install_dir = Some(il.clone());
                }
            }
            if install_dir.is_none() {
                for exe in [icon.clone(), uninstall.clone()].into_iter().flatten() {
                    if let Some(par) = exe.parent() {
                        if par.exists() {
                            install_dir = Some(par.to_path_buf());
                            break;
                        }
                    }
                }
            }
            let install_dir = match install_dir {
                Some(d) => d,
                None => continue,
            };

            // Squirrel: InstallLocation 指向 app-<ver> 或含 Update.exe 的上层
            let main_exe = icon
                .filter(|p| p.exists())
                .or_else(|| find_main_exe(&install_dir, &display));

            out.push(Candidate {
                name: display,
                publisher,
                source: InstallSource::Registry,
                install_dir,
                main_executable: main_exe,
                app_version: version,
                install_date: date,
                notes: Vec::new(),
                pre_evidence: Vec::new(),
            });
        }
    }
    out
}

/// 文件系统补扫：查找含 Electron 特征目录的父级。
/// 性能关键（PLAN §6.6）：一次 read_dir 同时完成「子目录收集 + 签名判断」——
/// Windows 上 file_type() 随枚举免费返回，命中前不做逐项 exists() stat。
fn filesystem_sweep(max_depth: usize, extra_roots: &[PathBuf]) -> Vec<Candidate> {
    let mut out = Vec::new();

    let mut stack: Vec<(PathBuf, usize)> = default_roots(Platform::Windows)
        .into_iter()
        .chain(extra_roots.iter().cloned())
        .map(|p| (p, 0))
        .collect();

    // PLAN §6.2 剪枝 + 常见巨树（UWP 数据 / 缓存 / 临时目录，不可能是便携安装位）
    let pruned = |name_lower: &str| -> bool {
        matches!(
            name_lower,
            "windows"
                | "$recycle.bin"
                | "system volume information"
                | "node_modules"
                | "winsxs"
                | "packages"
                | "squirreltemp"
                | "temp"
                | "cache"
                | "code cache"
                | "gpucache"
                | ".git"
        )
    };

    while let Some((dir, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let mut has_resources = false;
        let mut has_electron_license = false;
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for e in rd.flatten() {
            // file_type 在 Windows 上随目录枚举免费返回，无需额外 stat
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let lower = e.file_name().to_string_lossy().to_lowercase();
            if ft.is_dir() {
                if pruned(&lower) {
                    continue;
                }
                if lower == "resources" {
                    has_resources = true;
                }
                subdirs.push(e.path());
            } else if lower == "license.electron.txt" {
                has_electron_license = true;
            }
        }

        // 命中特征？（仅含 resources 的目录才需要 2 次定向 stat）
        let mut hit = has_electron_license;
        if has_resources && !hit {
            hit = dir.join("resources/app.asar").is_file()
                || dir.join("resources/app/package.json").is_file();
        }
        if hit {
            let name = dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| dir.display().to_string());
            let main_exe = find_main_exe(&dir, &name);
            out.push(Candidate {
                name,
                publisher: None,
                source: InstallSource::Filesystem,
                install_dir: dir,
                main_executable: main_exe,
                app_version: None,
                install_date: None,
                notes: vec!["文件系统发现，可能为便携/绿色版".into()],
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

/// 采集：注册表（快）+ PowerShell MSIX 与文件系统补扫并行执行，取二者较慢者。
pub fn collect(extra_roots: &[PathBuf]) -> Vec<Candidate> {
    let mut v = from_registry();
    let msix_thread = std::thread::spawn(from_msix);
    v.extend(filesystem_sweep(5, extra_roots));
    v.extend(msix_thread.join().unwrap_or_default());
    v
}

// ---- MSIX / AppX（PLAN §6.2 第 3 步）----
//
// Store 安装的应用位于 C:\Program Files\WindowsApps，普通用户无枚举权限。
// 策略（按降级顺序）：
//   1) InstallLocation 可读 → 交给 detector 正常判定（有 asar 即 confirmed）；
//   2) 目录不可读 → 只能依赖包清单元数据：身份名/显示名命中内置 Electron 名单
//      时给一条 weight=2 的降级证据（MsixManifest），判定阶段提升为 likely + note。
// 枚举用 PowerShell Get-AppxPackage（PLAN 允许的兜底路径），子进程 10s 超时。

/// 已知 Electron 应用在 MSIX 包身份/显示名中的关键词（小写）。
const KNOWN_ELECTRON_MSIX: &[&str] = &[
    "visualstudiocode",
    "vscode",
    "discord",
    "slack",
    "notion",
    "obsidian",
    "postman",
    "figma",
];

/// 显式非 Electron 的 MSIX 包名（防止宽松包含匹配误伤系统组件）。
const NON_ELECTRON_MSIX: &[&str] = &["msedge", "microsoftedge"];

#[derive(Debug, serde::Deserialize)]
struct MsixPkg {
    #[serde(default)]
    name: String,
    #[serde(default)]
    #[serde(rename = "InstallLocation")]
    install_location: String,
    #[serde(default)]
    #[serde(rename = "Version")]
    version: String,
    #[serde(default)]
    #[serde(rename = "Publisher")]
    publisher: String,
}

/// 带超时的进程等待（std 无此能力，轮询 try_wait）。
fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout_ms: u64,
) -> Option<std::process::ExitStatus> {
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return Some(st),
            Ok(None) => {
                if start.elapsed().as_millis() as u64 > timeout_ms {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(_) => return None,
        }
    }
}

fn powershell_msix_packages() -> Vec<MsixPkg> {
    let script = "Get-AppxPackage | Select-Object Name,PackageFullName,InstallLocation,Version,Publisher | ConvertTo-Json -Compress -Depth 2";
    let mut child = match std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let mut stdout = String::new();
    if let Some(mut out) = child.stdout.take() {
        use std::io::Read;
        let _ = out.read_to_string(&mut stdout);
    }
    // 超时（10s）或失败：MSIX 属尽力而为，直接放弃
    match wait_with_timeout(&mut child, 10_000) {
        Some(_) => {}
        None => {
            let _ = child.kill();
            return Vec::new();
        }
    }
    let stdout = stdout.trim();
    if stdout.is_empty() {
        return Vec::new();
    }
    // 单个包时 PowerShell 输出对象而非数组，统一包装
    let json_val: serde_json::Value = match serde_json::from_str(stdout) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let arr = if json_val.is_array() {
        json_val
    } else {
        serde_json::json!([json_val])
    };
    serde_json::from_value::<Vec<MsixPkg>>(arr).unwrap_or_default()
}

fn from_msix() -> Vec<Candidate> {
    let mut out = Vec::new();
    for pkg in powershell_msix_packages() {
        if pkg.install_location.trim().is_empty() {
            continue;
        }
        let dir = PathBuf::from(&pkg.install_location);
        if !dir.exists() {
            continue;
        }
        let display = pkg.name.clone();
        let id_lower = pkg.name.to_lowercase();

        // 1) 目录可读：正常候选，detector 按文件证据判定
        if std::fs::read_dir(&dir).is_ok() {
            let main_exe = find_main_exe(&dir, &display);
            out.push(Candidate {
                name: display,
                publisher: if pkg.publisher.is_empty() {
                    None
                } else {
                    Some(pkg.publisher.clone())
                },
                source: InstallSource::Msix,
                install_dir: dir,
                main_executable: main_exe,
                app_version: if pkg.version.is_empty() {
                    None
                } else {
                    Some(pkg.version.clone())
                },
                install_date: None,
                notes: Vec::new(),
                pre_evidence: Vec::new(),
            });
            continue;
        }

        // 2) 权限受限：仅当身份名/显示名命中已知名单时给降级候选
        let is_false_positive = NON_ELECTRON_MSIX.iter().any(|n| id_lower.contains(n));
        let known = KNOWN_ELECTRON_MSIX
            .iter()
            .any(|n| id_lower.contains(n) || display.to_lowercase().contains(n));
        if known && !is_false_positive {
            out.push(Candidate {
                name: display,
                publisher: if pkg.publisher.is_empty() {
                    None
                } else {
                    Some(pkg.publisher.clone())
                },
                source: InstallSource::Msix,
                install_dir: dir,
                main_executable: None,
                app_version: if pkg.version.is_empty() {
                    None
                } else {
                    Some(pkg.version.clone())
                },
                install_date: None,
                notes: vec!["WindowsApps 权限受限，无法完整扫描（PLAN R2）".into()],
                pre_evidence: vec![Evidence {
                    kind: EvidenceKind::MsixManifest,
                    weight: 2,
                    detail: format!(
                        "MSIX 包 {} 命中内置 Electron 名单（权限受限，仅凭清单判定）",
                        pkg.name
                    ),
                }],
            });
        }
    }
    out
}
