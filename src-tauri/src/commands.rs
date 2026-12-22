use crate::model::{AppRecord, ScanOptions, ScanProgress};
use crate::report;
use crate::risk;
use crate::scan::{self, Reporter};
use crate::settings::{self, Settings};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tauri::{AppHandle, Emitter, Manager, State};

pub struct AppState {
    pub apps: RwLock<Vec<AppRecord>>,
    pub scanning: AtomicBool,
    pub cancel: Arc<AtomicBool>,
    pub settings: Mutex<Settings>,
}

/// 后端生成文案（风险理由等）的语言。auto 视为 zh（应用默认语言）。
fn ui_lang(s: &Settings) -> String {
    if s.language.eq_ignore_ascii_case("en") {
        "en".into()
    } else {
        "zh".into()
    }
}

impl AppState {
    pub fn new() -> Self {
        // 启动即载入上次扫描缓存（秒开）；risk 按当前风险库即时重算（纯函数，廉价）
        let settings = settings::load();
        let lang = ui_lang(&settings);
        let mut apps = scan::cache::load_records();
        for a in apps.iter_mut() {
            a.risk = Some(risk::assess_lang(a, &lang));
        }
        apps.sort_by(|x, y| {
            let sx = x.risk.as_ref().map(|r| r.score).unwrap_or(0);
            let sy = y.risk.as_ref().map(|r| r.score).unwrap_or(0);
            sy.cmp(&sx)
                .then_with(|| y.size_bytes.unwrap_or(0).cmp(&x.size_bytes.unwrap_or(0)))
        });
        AppState {
            apps: RwLock::new(apps),
            scanning: AtomicBool::new(false),
            cancel: Arc::new(AtomicBool::new(false)),
            settings: Mutex::new(settings),
        }
    }
}

struct TauriReporter {
    app: AppHandle,
    cancel: Arc<AtomicBool>,
}

impl Reporter for TauriReporter {
    fn progress(&self, p: ScanProgress) {
        let _ = self.app.emit("scan://progress", &p);
    }
    fn found(&self, r: &AppRecord) {
        let _ = self.app.emit("scan://app-found", r);
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

#[tauri::command]
pub fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    options: Option<ScanOptions>,
) -> Result<String, String> {
    if state.scanning.swap(true, Ordering::SeqCst) {
        return Err("扫描正在进行中".into());
    }
    state.cancel.store(false, Ordering::SeqCst);
    let opts = options.unwrap_or_default();
    let cancel = state.cancel.clone();
    let lang = {
        let s = state.settings.lock().map(|s| s.clone()).unwrap_or_default();
        ui_lang(&s)
    };
    let scan_id = format!(
        "scan-{}",
        std::time::UNIX_EPOCH
            .elapsed()
            .map(|d| d.as_millis())
            .unwrap_or(0)
    );
    let sid = scan_id.clone();

    std::thread::spawn(move || {
        let reporter = TauriReporter {
            app: app.clone(),
            cancel: cancel.clone(),
        };
        let mut apps = scan::run(&opts, &reporter);
        // 风险评估（按当前风险库与界面语言）
        for a in apps.iter_mut() {
            a.risk = Some(risk::assess_lang(a, &lang));
        }
        // 排序：风险降序，其次大小
        apps.sort_by(|x, y| {
            let sx = x.risk.as_ref().map(|r| r.score).unwrap_or(0);
            let sy = y.risk.as_ref().map(|r| r.score).unwrap_or(0);
            sy.cmp(&sx)
                .then_with(|| y.size_bytes.unwrap_or(0).cmp(&x.size_bytes.unwrap_or(0)))
        });

        {
            let st = app.state::<AppState>();
            *st.apps.write().unwrap() = apps.clone();
            st.scanning.store(false, Ordering::SeqCst);
        }
        // 增量缓存落盘（risk 剥离，评估按当前风险库即时重算）
        let _ = scan::cache::save(&apps);
        let summary = serde_json::json!({
            "scanId": sid,
            "count": apps.len(),
            "cancelled": cancel.load(Ordering::Relaxed),
        });
        let _ = app.emit("scan://finished", &summary);
    });

    Ok(scan_id)
}

#[tauri::command]
pub fn cancel_scan(state: State<'_, AppState>) -> Result<(), String> {
    state.cancel.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub fn get_apps(state: State<'_, AppState>) -> Vec<AppRecord> {
    state.apps.read().map(|v| v.clone()).unwrap_or_default()
}

#[tauri::command]
pub fn scan_status(state: State<'_, AppState>) -> serde_json::Value {
    serde_json::json!({ "scanning": state.scanning.load(Ordering::SeqCst) })
}

/// 导出报告（异步：大 HTML 写盘可能耗时，不占用命令通道）。
#[tauri::command]
pub async fn export_report(
    state: State<'_, AppState>,
    format: String,
    path: String,
    include_paths: Option<bool>,
) -> Result<(), String> {
    // 先把数据 clone 出锁，不在锁守护下跨 await
    let apps_snapshot = state.apps.read().map_err(|e| e.to_string())?.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let owned;
        let apps: &[AppRecord] = if include_paths.unwrap_or(true) {
            &apps_snapshot
        } else {
            owned = report::strip_paths(&apps_snapshot);
            &owned
        };
        let content = match format.as_str() {
            "json" => report::render_json(apps),
            "csv" => report::render_csv(apps),
            "html" => report::render_html(apps),
            _ => return Err("未知导出格式".into()),
        };
        std::fs::write(&path, content).map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .map_err(|e| format!("导出任务失败: {e}"))?
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Settings {
    state.settings.lock().map(|s| s.clone()).unwrap_or_default()
}

#[tauri::command]
pub fn save_settings(state: State<'_, AppState>, patch: Settings) -> Result<Settings, String> {
    // AI Key 不在此持久化（存系统凭据库，见 ai::set_key）
    settings::save(&patch).map_err(|e| e.to_string())?;
    {
        let mut cur = state.settings.lock().map_err(|e| e.to_string())?;
        *cur = patch.clone();
    }
    Ok(patch)
}

// ---- 风险库 ----

/// 当前风险库信息（版本 / 基线主版本 / 来源）。
#[tauri::command]
pub fn get_risk_db_info() -> crate::risk::riskdb::RiskDbInfo {
    crate::risk::riskdb::load().info()
}

/// 在线更新风险库（用户显式触发）：下载官方发布数据并原子替换，失败保留旧库。
/// 异步执行（下载 + 聚合可能数十秒），不阻塞其他命令。
#[tauri::command]
pub async fn update_risk_db() -> Result<crate::risk::riskdb::RiskDbInfo, String> {
    tauri::async_runtime::spawn_blocking(move || {
        crate::risk::riskdb::update_from_official().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("更新任务失败: {e}"))?
}

/// 丢弃用户目录覆盖，回到随应用发布的内置库。
#[tauri::command]
pub fn reset_risk_db() -> Result<crate::risk::riskdb::RiskDbInfo, String> {
    crate::risk::riskdb::reset_to_builtin().map_err(|e| e.to_string())?;
    Ok(crate::risk::riskdb::load().info())
}

// ---- AI 替代品（PLAN §8）----

#[tauri::command]
pub fn get_ai_config(state: State<'_, AppState>) -> crate::ai::AiConfigView {
    let s = state.settings.lock().map(|s| s.clone()).unwrap_or_default();
    crate::ai::view_from(&s.ai_base_url, &s.ai_model, s.ai_timeout_secs)
}

#[tauri::command]
pub fn set_ai_key(key: String) -> Result<crate::ai::AiConfigView, String> {
    crate::ai::set_key(&key).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn clear_ai_key() -> Result<(), String> {
    crate::ai::clear_key().map_err(|e| e.to_string())
}

/// 测试 AI 连接（异步）。`base_url`/`model` 传入时优先使用——
/// 设置页允许"先填当前输入、未保存即可测试"。
#[tauri::command]
pub async fn test_ai_connection(
    state: State<'_, AppState>,
    base_url: Option<String>,
    model: Option<String>,
) -> Result<String, String> {
    let s = state.settings.lock().map(|s| s.clone()).unwrap_or_default();
    let base = base_url
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty())
        .unwrap_or(s.ai_base_url);
    let model = model
        .map(|m| m.trim().to_string())
        .filter(|m| !m.is_empty())
        .unwrap_or(s.ai_model);
    let timeout = s.ai_timeout_secs;
    tauri::async_runtime::spawn_blocking(move || {
        crate::ai::test_connection(&base, &model, timeout).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("测试任务失败: {e}"))?
}

/// 给指定应用找替代品。仅发送 应用名/版本/平台/Electron 版本（PLAN §8.3）。
/// 异步执行（模型响应可达数十秒），不阻塞其他命令。
#[tauri::command]
pub async fn ai_suggest_alternatives(
    state: State<'_, AppState>,
    app_id: String,
    lang: Option<String>,
    force_refresh: Option<bool>,
) -> Result<Vec<crate::ai::Suggestion>, String> {
    let app = {
        let apps = state.apps.read().map_err(|e| e.to_string())?;
        apps.iter()
            .find(|a| a.id == app_id)
            .cloned()
            .ok_or_else(|| "未找到该应用，请重新扫描".to_string())?
    };
    let s = state
        .settings
        .lock()
        .map(|st| st.clone())
        .unwrap_or_default();
    let brief = crate::ai::AppBrief {
        name: app.name.clone(),
        version: app.app_version.clone().unwrap_or_else(|| "未知".into()),
        platform: format!("{:?}", app.platform).to_lowercase(),
        electron_version: app
            .electron_version
            .clone()
            .unwrap_or_else(|| "未识别".into()),
        disk_usage_mb: app.size_bytes.map(|b| b / (1024 * 1024)),
        memory_usage_mb: app
            .runtime
            .as_ref()
            .map(|r| r.private_bytes / (1024 * 1024)),
        process_count: app.runtime.as_ref().map(|r| r.process_count),
    };
    let lang = lang.unwrap_or_else(|| {
        let l = s.language.as_str();
        if l == "en" { "en" } else { "zh" }.to_string()
    });
    tauri::async_runtime::spawn_blocking(move || {
        crate::ai::suggest(
            &app_id,
            brief,
            s.ai_base_url.clone(),
            s.ai_model.clone(),
            s.ai_timeout_secs,
            &lang,
            force_refresh.unwrap_or(false),
        )
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("AI 任务失败: {e}"))?
}

/// 在系统文件管理器中显示目录（只读，不修改）。
#[tauri::command]
pub fn reveal_in_folder(path: String) -> Result<(), String> {
    #[cfg(windows)]
    {
        std::process::Command::new("explorer")
            .arg(path)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(path)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "macos", unix)))]
    Err("不支持的平台".into())
}
