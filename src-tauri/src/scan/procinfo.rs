//! 运行中进程的内存占用采样（只读，不注入、不终止任何进程）。
//! 一次全量快照，调用方按 install_dir / main_executable 匹配聚合。
//!
//! Windows: Toolhelp32 枚举 + QueryFullProcessImageName + GetProcessMemoryInfo
//! Linux:   /proc/<pid>/exe + /proc/<pid>/status (VmRSS；无私有内存概念，private=rss)
//! macOS:   暂未实现（返回空快照，运行时信息为 None）

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProcEntry {
    /// 小写化的进程映像完整路径
    pub exe_path: String,
    pub working_set: u64,
    pub private: u64,
}

pub fn snapshot() -> Vec<ProcEntry> {
    #[cfg(windows)]
    return windows_snapshot();
    #[cfg(target_os = "linux")]
    return linux_snapshot();
    #[cfg(target_os = "macos")]
    return Vec::new();
}

/// 按 install_dir（前缀匹配，捕获同目录下的子进程/GPU/renderer）与
/// main_executable（精确匹配）聚合运行时信息。
/// 分隔符统一归一化为 `/` 再比较（Windows 采集路径含 `\`，Linux 为 `/`）。
pub fn aggregate_for(
    entries: &[ProcEntry],
    install_dir: &std::path::Path,
    main_exe: Option<&std::path::Path>,
) -> (u32, u64, u64) {
    let norm = |s: String| -> String { s.to_lowercase().replace('\\', "/") };
    // 尾部补分隔符，避免前缀误伤同级目录（如 app-3.4 与 app-3.4.13）
    let dir_prefix = format!(
        "{}/",
        norm(install_dir.to_string_lossy().into_owned()).trim_end_matches('/')
    );
    let exe_match = main_exe.map(|p| norm(p.to_string_lossy().into_owned()));

    let mut count = 0u32;
    let mut ws = 0u64;
    let mut priv_bytes = 0u64;
    for e in entries {
        let path = norm(e.exe_path.clone());
        let matched = path.starts_with(&dir_prefix)
            || exe_match.as_deref().map(|m| path == m).unwrap_or(false);
        if matched {
            count += 1;
            ws += e.working_set;
            priv_bytes += e.private;
        }
    }
    (count, ws, priv_bytes)
}

/// 未运行应用的内存启发式估算（不启动被扫描程序——安全边界，PLAN §1.2）。
/// 模型：典型 Electron 应用（4-6 进程）的私有内存与安装体积粗线性相关，
/// est = clamp(120MB + 磁盘MB×0.4, 180MB, 1200MB)。
/// 校准锚点：GitHub Desktop（磁盘 689MB）实测 292MB → 估算 395MB，偏高约 35%
/// （符合「宁高勿低」）；轻量安装包触底 180MB。结果仅供展示，UI 必须带「估算」标注。
pub fn estimate_for_disk(disk_bytes: u64) -> u64 {
    let disk_mb = disk_bytes / (1024 * 1024);
    let est_mb = (120.0 + disk_mb as f64 * 0.4).clamp(180.0, 1200.0);
    (est_mb * 1024.0 * 1024.0) as u64
}

// ---------- Windows ----------

#[cfg(windows)]
fn windows_snapshot() -> Vec<ProcEntry> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
                TH32CS_SNAPPROCESS,
            },
            ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
            Threading::{
                OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
    };

    const MAX_PATH_USIZE: usize = 1024;
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return Vec::new();
    }

    let mut out: Vec<ProcEntry> = Vec::new();
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..unsafe { std::mem::zeroed() }
    };
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let pid = entry.th32ProcessID;
        // 名称仅作参考；真实匹配用完整路径
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                let mut buf = [0u16; MAX_PATH_USIZE];
                let mut len = MAX_PATH_USIZE as u32;
                if QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_WIN32,
                    buf.as_mut_ptr(),
                    &mut len,
                ) != 0
                {
                    let path = String::from_utf16_lossy(&buf[..len as usize]).to_lowercase();
                    let mut pmc = PROCESS_MEMORY_COUNTERS_EX {
                        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
                        ..std::mem::zeroed()
                    };
                    if GetProcessMemoryInfo(handle, &mut pmc as *mut _ as *mut _, pmc.cb) != 0 {
                        out.push(ProcEntry {
                            exe_path: path,
                            working_set: pmc.WorkingSetSize as u64,
                            private: pmc.PrivateUsage as u64,
                        });
                    }
                }
                CloseHandle(handle);
            }
        }
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe { CloseHandle(snap) };
    out
}

// ---------- Linux ----------

#[cfg(target_os = "linux")]
fn linux_snapshot() -> Vec<ProcEntry> {
    let mut out = Vec::new();
    let dir = match std::fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => return out,
    };
    for e in dir.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let exe = match std::fs::read_link(format!("/proc/{pid}/exe")) {
            Ok(p) => p.to_string_lossy().to_lowercase(),
            Err(_) => continue, // 无权限或已退出
        };
        let rss = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("VmRSS:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|n| n.parse::<u64>().ok())
            })
            .map(|kb| kb * 1024)
            .unwrap_or(0);
        if rss > 0 {
            out.push(ProcEntry {
                exe_path: exe,
                working_set: rss,
                private: rss,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_matches_dir_prefix_and_exe() {
        let entries = vec![
            ProcEntry {
                exe_path: "c:\\apps\\myapp\\myapp.exe".into(),
                working_set: 100,
                private: 80,
            },
            ProcEntry {
                exe_path: "c:\\apps\\myapp\\resources\\renderer.exe".into(),
                working_set: 200,
                private: 150,
            },
            // 同级目录不应误伤（app-3.4 vs app-3.4.13）
            ProcEntry {
                exe_path: "c:\\apps\\myapp2\\myapp2.exe".into(),
                working_set: 999,
                private: 999,
            },
        ];
        let (count, ws, pb) =
            aggregate_for(&entries, std::path::Path::new("C:\\Apps\\MyApp"), None);
        assert_eq!(count, 2);
        assert_eq!(ws, 300);
        assert_eq!(pb, 230);
        // 精确 exe 匹配（目录不同）
        let (c2, _, _) = aggregate_for(
            &entries,
            std::path::Path::new("C:\\Elsewhere"),
            Some(std::path::Path::new("c:\\apps\\myapp\\myapp.exe")),
        );
        assert_eq!(c2, 1);
    }

    #[test]
    fn estimate_clamps_and_scales() {
        let mb = |b: u64| b / (1024 * 1024);
        // 轻量包触底 180MB
        assert_eq!(mb(estimate_for_disk(80 * 1024 * 1024)), 180);
        // 中等包线性段
        let mid = mb(estimate_for_disk(500 * 1024 * 1024));
        assert_eq!(mid, 320); // 120 + 500*0.4
                              // 超大包封顶 1200MB
        assert_eq!(mb(estimate_for_disk(8 * 1024 * 1024 * 1024)), 1200);
    }
}
