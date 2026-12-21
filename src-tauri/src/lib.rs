mod ai;
mod commands;
mod error;
mod model;
mod report;
mod risk;
mod scan;
mod settings;

use commands::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::new())
        .invoke_handler(tauri::generate_handler![
            commands::start_scan,
            commands::cancel_scan,
            commands::get_apps,
            commands::scan_status,
            commands::export_report,
            commands::get_settings,
            commands::save_settings,
            commands::reveal_in_folder,
            commands::get_risk_db_info,
            commands::update_risk_db,
            commands::reset_risk_db,
            commands::get_ai_config,
            commands::set_ai_key,
            commands::clear_ai_key,
            commands::test_ai_connection,
            commands::ai_suggest_alternatives
        ])
        .run(tauri::generate_context!())
        .expect("ElectronScope 启动失败");
}
