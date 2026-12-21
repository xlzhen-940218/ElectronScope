//! Electron 判定：证据链采集 + 置信度打分。
//! 关键防误报：Chromium 系浏览器 / CEF 应用与 Electron 共享大量运行库文件，
//! 因此 `is_electron` 只有在存在“强证据”时才为真；浏览器/CEF 名单做显式排除。

use crate::model::{Arch, Confidence, Evidence, EvidenceKind};
use std::path::Path;

pub struct Detected {
    pub evidence: Vec<Evidence>,
    pub confidence: Confidence,
    pub is_electron: bool,
    pub arch: Option<Arch>,
    pub notes: Vec<String>,
}

/// 已知 Chromium 系浏览器主程序名（小写）。命中且无强证据时判定为非 Electron。
const BROWSER_EXES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "chromium.exe",
    "vivaldi.exe",
    "opera.exe",
    "yandex.exe",
    "thorium.exe",
    "slimjet.exe",
    "google-chrome",
    "microsoft-edge",
    "brave-browser",
];

/// 强 Electron 专有文件（相对 install_dir 的候选路径集合）。
const ASAR_CANDIDATES: &[&str] = &[
    "resources/app.asar",
    "Contents/Resources/app.asar",
    "resources/app/package.json", // VS Code 式解包布局
    "Contents/Resources/app/package.json",
];

/// Chromium/Electron 运行库特征（中证据计数用）。
const RUNTIME_LIBS: &[&str] = &[
    "ffmpeg.dll",
    "libEGL.dll",
    "libGLESv2.dll",
    "d3dcompiler_47.dll",
    "vk_swiftshader.dll",
    "icudtl.dat",
    "chrome_100_percent.pak",
    "chrome_200_percent.pak",
    "resources.pak",
    "libffmpeg.so",
    "libEGL.so",
    "libGLESv2.so",
    "locales",
];

fn ev(kind: EvidenceKind, weight: u8, detail: String) -> Evidence {
    Evidence {
        kind,
        weight,
        detail,
    }
}

fn is_browser(exe_name_lower: &str) -> bool {
    BROWSER_EXES
        .iter()
        .any(|b| exe_name_lower == *b || exe_name_lower.ends_with(&format!("{b}.exe")))
}

/// 主判定入口。`main_exe` 可为 None（如仅有目录形态）。
pub fn detect(install_dir: &Path, main_exe: Option<&Path>) -> Detected {
    let mut evidence: Vec<Evidence> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    let exe_name = main_exe
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    // ---- 负向：CEF 嵌入式（非 Electron）----
    let has_cef = ["libcef.dll", "libcef.so", "CefSharp.BrowserSubprocess.exe"]
        .iter()
        .any(|f| install_dir.join(f).exists());

    // ---- 强证据 ----
    let mut strong = 0usize;

    // asar / app 解包目录
    for cand in ASAR_CANDIDATES {
        let p = install_dir.join(cand);
        if p.exists() {
            strong += 1;
            let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            evidence.push(ev(
                if cand.ends_with("app.asar") {
                    EvidenceKind::AsarPresent
                } else {
                    EvidenceKind::AppDirLayout
                },
                3,
                format!("{cand} ({} bytes)", size),
            ));
            break; // 一个强布局证据即可，避免重复计数
        }
    }

    // macOS Electron Framework
    if install_dir
        .join("Contents/Frameworks/Electron Framework.framework")
        .exists()
    {
        strong += 1;
        evidence.push(ev(
            EvidenceKind::ElectronFramework,
            3,
            "Contents/Frameworks/Electron Framework.framework".into(),
        ));
    }

    // LICENSE.electron.txt
    let license = install_dir.join("LICENSE.electron.txt");
    if license.exists() {
        strong += 1;
        evidence.push(ev(
            EvidenceKind::ElectronLicense,
            3,
            "LICENSE.electron.txt".into(),
        ));
    }

    // ---- 中证据：运行库集合 ----
    let lib_hits = RUNTIME_LIBS
        .iter()
        .filter(|f| install_dir.join(f).exists())
        .count();
    if lib_hits >= 3 {
        evidence.push(ev(
            EvidenceKind::RuntimeLibs,
            2,
            format!("检测到 {lib_hits} 个 Chromium/Electron 运行库特征"),
        ));
    }

    // ---- 架构（仅读文件头，廉价）----
    let mut arch: Option<Arch> = None;
    if let Some(exe) = main_exe {
        arch = Some(super::binary::detect_arch(exe));
    }

    // ---- 弱证据：名称命中 ----
    if is_known_electron_name(&exe_name) {
        evidence.push(ev(
            EvidenceKind::NameHeuristic,
            1,
            "命中内置 Electron 应用名单".into(),
        ));
    }

    // ---- 判定 ----
    let medium = if lib_hits >= 3 { 1 } else { 0 };
    let is_electron = strong > 0;

    let confidence = if strong > 0 {
        Confidence::Confirmed
    } else if has_cef || is_browser(&exe_name) {
        Confidence::Unknown
    } else if medium >= 1 {
        // 无强证据但有运行库特征：最多给 likely，交由“未确认”筛选查看
        Confidence::Likely
    } else {
        Confidence::Unknown
    };

    if has_cef && !is_electron {
        notes.push("检测到 CEF(libcef)，非 Electron".into());
    }
    if is_browser(&exe_name) {
        notes.push("命中已知浏览器名单，已排除".into());
    }
    if strong == 0 && medium == 0 {
        notes.push("证据不足".into());
    }

    Detected {
        evidence,
        confidence,
        is_electron,
        arch,
        notes,
    }
}

/// 内置常见 Electron 应用名（用于弱证据与展示提示，不作为判定依据）。
fn is_known_electron_name(exe: &str) -> bool {
    const NAMES: &[&str] = &[
        "code",
        "code.exe",
        "discord",
        "discord.exe",
        "slack",
        "slack.exe",
        "teams",
        "teams.exe",
        "obsidian",
        "obsidian.exe",
        "postman",
        "notion",
        "notion.exe",
        "figma",
        "spotify",
        "signal",
        "webstorm",
        "idea",
        "goland",
        "pycharm",
        "webstorm64.exe",
        "datagrip",
        "dbeaver",
        "dBEaver.exe",
    ];
    NAMES.contains(&exe)
}
