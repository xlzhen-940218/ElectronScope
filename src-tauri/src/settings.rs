//! 设置持久化：写入应用配置目录 settings.json。
//! 注意：AI Key 绝不落此文件（存系统凭据库，见 `ai` 模块）。

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub deep_filesystem: bool,
    pub include_browsers: bool,
    pub language: String,
    pub extra_roots: Vec<PathBuf>,
    pub ai_base_url: String,
    pub ai_model: String,
    /// AI 请求超时（秒），0 = 默认 30。
    pub ai_timeout_secs: u64,
    /// 界面主题：auto（跟随系统）| light | dark。
    #[serde(default)]
    pub theme: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            deep_filesystem: true,
            include_browsers: false,
            language: "auto".into(),
            extra_roots: Vec::new(),
            ai_base_url: String::new(),
            ai_model: String::new(),
            ai_timeout_secs: 30,
            theme: "auto".into(),
        }
    }
}

fn config_path() -> Result<PathBuf> {
    let dir = dirs::config_dir()
        .ok_or_else(|| Error::Settings("无法定位配置目录".into()))?
        .join("ElectronScope");
    std::fs::create_dir_all(&dir).map_err(|e| Error::Settings(e.to_string()))?;
    Ok(dir.join("settings.json"))
}

pub fn load() -> Settings {
    match config_path() {
        Ok(p) => std::fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
        Err(_) => Settings::default(),
    }
}

pub fn save(s: &Settings) -> Result<()> {
    let p = config_path()?;
    let txt = serde_json::to_string_pretty(s)?;
    std::fs::write(p, txt)?;
    Ok(())
}
