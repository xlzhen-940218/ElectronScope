//! AI 替代品搜索（PLAN §8）。
//!
//! 硬性安全边界：
//! - API Key 只进系统凭据库（keyring），绝不写入配置文件/日志/导出报告；
//! - 前端永远拿不到 Key 明文，只有 `hasKey` 与掩码；
//! - HTTP 请求全部由 Rust 侧 reqwest(rustls) 发出；
//! - 提示词仅包含应用名/版本/平台/Electron 版本，绝不发送路径、用户名、主机名。

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

const SERVICE: &str = "ElectronScope";
const USER: &str = "ai-api-key";
const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// 结果按 appId+appVersion 缓存 7 天（PLAN §8.4）。
const CACHE_TTL_SECS: i64 = 7 * 24 * 3600;
const MAX_SUGGESTIONS: usize = 8;

// ---- 前端契约 ----

/// Key 掩码：sk-****abcd（明文永不回传）。
fn mask(key: &str) -> String {
    let n = key.chars().count();
    if n == 0 {
        return String::new();
    }
    if n <= 4 {
        return "****".into();
    }
    let tail: String = key.chars().skip(n - 4).collect();
    format!("****{tail}")
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiConfigView {
    pub has_key: bool,
    pub key_mask: String,
    pub base_url: String,
    pub model: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Suggestion {
    pub name: String,
    #[serde(default)]
    pub vendor: String,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub is_electron: bool,
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub migration_effort: String, // low | medium | high
    #[serde(default)]
    pub caveats: String,
    /// GitHub 仓库地址（模型确知时给出；经 URL 规范化校验）
    #[serde(default)]
    pub github_url: Option<String>,
    /// 官方网站地址（同上）
    #[serde(default)]
    pub website_url: Option<String>,
}

/// 规范化/校验模型给出的 URL：补 https 前缀；不像 URL 的一律丢弃（防幻觉地址）。
fn normalize_url(raw: Option<String>) -> Option<String> {
    let mut u = raw?.trim().to_string();
    if u.is_empty() || u.len() > 500 || u.contains(' ') {
        return None;
    }
    if !u.starts_with("http://") && !u.starts_with("https://") {
        // 仅接受看起来像域名的形式（github.com/xxx、www.example.com）
        let domainish = u.starts_with("github.com")
            || u.starts_with("www.")
            || (u.len() > 4 && u[4..].contains('.'));
        if !domainish {
            return None;
        }
        u = format!("https://{u}");
    }
    if !u.contains('.') {
        return None;
    }
    Some(u)
}

fn field(item: &serde_json::Value, names: &[&str]) -> Option<String> {
    for n in names {
        if let Some(v) = item.get(*n) {
            if let Some(s) = v.as_str() {
                let s = s.trim();
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

// ---- Keyring ----

fn entry() -> Result<keyring::Entry> {
    keyring::Entry::new(SERVICE, USER).map_err(|e| Error::Settings(format!("凭据库不可用: {e}")))
}

pub fn has_key() -> bool {
    match entry() {
        Ok(e) => e.get_password().is_ok(),
        Err(_) => false,
    }
}

pub fn set_key(key: &str) -> Result<AiConfigView> {
    let key = key.trim();
    if key.is_empty() {
        return Err(Error::Settings("API Key 不能为空".into()));
    }
    entry()?
        .set_password(key)
        .map_err(|e| Error::Settings(format!("写入凭据库失败: {e}")))?;
    Ok(view_from("", "", DEFAULT_TIMEOUT_SECS))
}

pub fn clear_key() -> Result<()> {
    match entry()?.get_password() {
        Ok(_) => entry()?
            .delete_credential()
            .map_err(|e| Error::Settings(format!("删除凭据失败: {e}"))),
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(Error::Settings(format!("读取凭据失败: {e}"))),
    }
}

fn load_key() -> Result<String> {
    match entry()?.get_password() {
        Ok(k) => Ok(k),
        Err(keyring::Error::NoEntry) => Err(Error::Settings("尚未配置 API Key".into())),
        Err(e) => Err(Error::Settings(format!("读取凭据失败: {e}"))),
    }
}

pub fn view_from(base_url: &str, model: &str, timeout_secs: u64) -> AiConfigView {
    let has = has_key();
    let key_mask = if has {
        load_key()
            .map(|k| mask(&k))
            .unwrap_or_else(|_| "****".into())
    } else {
        String::new()
    };
    AiConfigView {
        has_key: has,
        key_mask,
        base_url: base_url.into(),
        model: model.into(),
        timeout_secs: if timeout_secs == 0 {
            DEFAULT_TIMEOUT_SECS
        } else {
            timeout_secs
        },
    }
}

// ---- 缓存 ----

#[derive(Serialize, Deserialize)]
struct CacheFile {
    entries: HashMap<String, CacheEntry>,
}

#[derive(Serialize, Deserialize)]
struct CacheEntry {
    saved_at: i64,
    suggestions: Vec<Suggestion>,
}

fn cache_path() -> Result<PathBuf> {
    let dir = dirs::config_dir()
        .ok_or_else(|| Error::Settings("无法定位配置目录".into()))?
        .join("ElectronScope");
    std::fs::create_dir_all(&dir).map_err(|e| Error::Settings(e.to_string()))?;
    Ok(dir.join("ai-cache.json"))
}

fn cache_load() -> CacheFile {
    let empty = CacheFile {
        entries: HashMap::new(),
    };
    match cache_path() {
        Ok(p) => std::fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(empty),
        Err(_) => empty,
    }
}

fn cache_store(key: &str, suggestions: &[Suggestion]) {
    let mut f = cache_load();
    let now = now_secs();
    f.entries.retain(|_, e| now - e.saved_at < CACHE_TTL_SECS);
    f.entries.insert(
        key.to_string(),
        CacheEntry {
            saved_at: now,
            suggestions: suggestions.to_vec(),
        },
    );
    if let Ok(p) = cache_path() {
        if let Ok(txt) = serde_json::to_string(&f) {
            let _ = std::fs::write(p, txt);
        }
    }
}

fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

/// 查缓存（7 天有效）。
pub fn cache_get(cache_key: &str) -> Option<Vec<Suggestion>> {
    let f = cache_load();
    let now = now_secs();
    let hit = f
        .entries
        .get(cache_key)
        .filter(|e| now - e.saved_at < CACHE_TTL_SECS)?;
    Some(hit.suggestions.clone())
}

// ---- 请求与解析 ----

/// 发送给模型的少量应用信息：名称/版本/平台/Electron 版本 + 资源占用。
/// 占用数据不含路径/用户名等隐私字段（PLAN §8.3 的隐私边界保持不变）。
#[derive(Debug, Clone, Serialize)]
pub struct AppBrief {
    pub name: String,
    pub version: String,
    pub platform: String,
    pub electron_version: String,
    /// 磁盘占用 MB
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_usage_mb: Option<u64>,
    /// 运行中内存占用 MB（应用未运行 = None）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_usage_mb: Option<u64>,
    /// 运行中进程数
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_count: Option<u32>,
}

fn system_prompt(lang: &str) -> String {
    let lang_line = if lang.eq_ignore_ascii_case("en") {
        "Answer in English."
    } else {
        "用中文回答。"
    };
    format!(
        "你是桌面软件顾问。用户在用 Electron 应用（此类应用普遍磁盘与内存占用偏大），\
你的核心任务是推荐【功能等价、资源占用明显更轻】的替代软件——原生实现或更轻框架均可，优先非 Electron。\
必须只输出一个 JSON 数组，不要任何解释文字或 Markdown 代码块。数组元素字段：\
name(软件名)、vendor(厂商)、platforms(字符串数组)、isElectron(布尔，替代品是否也基于 Electron，优先推荐 false)、\
why(推荐理由，必须说明相对原应用的资源占用优势预期；不确定具体占用时用\"通常更轻\"等定性表述，禁止编造具体数字)、\
migrationEffort(\"low\"|\"medium\"|\"high\")、caveats(注意事项；若原应用的 Electron 版本已停止安全更新，在此用一句带过提醒)、\
githubUrl(该软件的 GitHub 仓库地址，**仅在确知确切地址时填写**，否则填空串，禁止编造或猜测)、\
websiteUrl(官方网站地址，同上，确知才填)。\
最多 8 条，按匹配度排序。不得编造下载直链；不得建议明显不维护的软件。{lang_line}"
    )
}

fn user_prompt(app: &AppBrief) -> String {
    let mut s = format!(
        "应用：{}\n应用版本：{}\n平台：{}\nElectron 版本：{}",
        app.name, app.version, app.platform, app.electron_version
    );
    if let Some(d) = app.disk_usage_mb {
        s.push_str(&format!("\n磁盘占用：{d} MB"));
    }
    match (app.memory_usage_mb, app.process_count) {
        (Some(m), Some(c)) => s.push_str(&format!("\n运行时内存：{m} MB（{c} 个进程）")),
        _ => s.push_str("\n运行时内存：当前未运行"),
    }
    s
}

fn build_body(model: &str, app: &AppBrief, lang: &str, json_mode: bool) -> serde_json::Value {
    let mut body = serde_json::json!({
        "model": model,
        "temperature": 0.2,
        "messages": [
            { "role": "system", "content": system_prompt(lang) },
            { "role": "user", "content": user_prompt(app) }
        ],
    });
    if json_mode {
        body["response_format"] = serde_json::json!({ "type": "json_object" });
    }
    body
}

/// 从模型返回文本中提取 JSON 数组并规范化为 Suggestion。
fn parse_suggestions(text: &str) -> Result<Vec<Suggestion>> {
    let t = text.trim();
    // 剥掉可能的 ``` 围栏
    let stripped = t
        .strip_prefix("```")
        .and_then(|s| s.strip_prefix("json").or(Some(s)))
        .unwrap_or(t)
        .trim();
    // 容忍首尾杂质：取第一个 [ 到最后一个 ]
    let arr_txt = match (stripped.find('['), stripped.rfind(']')) {
        (Some(a), Some(b)) if b > a => &stripped[a..=b],
        _ => stripped,
    };
    let v: serde_json::Value = serde_json::from_str(arr_txt)
        .map_err(|e| Error::Report(format!("AI 返回不是合法 JSON: {e}")))?;
    let arr: Vec<serde_json::Value> = match &v {
        serde_json::Value::Array(a) => a.clone(),
        // response_format=json_object 时端点可能包一层对象
        serde_json::Value::Object(o) => o
            .values()
            .find_map(|x| x.as_array().cloned())
            .ok_or_else(|| Error::Report("AI 返回中未找到 JSON 数组".into()))?,
        _ => return Err(Error::Report("AI 返回中未找到 JSON 数组".into())),
    };

    let mut out = Vec::new();
    for item in arr {
        let norm = |f: &str| -> String {
            item.get(f)
                .and_then(|x| {
                    if x.is_string() {
                        x.as_str().map(|s| s.to_string())
                    } else {
                        Some(x.to_string())
                    }
                })
                .unwrap_or_default()
        };
        let name = norm("name");
        if name.trim().is_empty() {
            continue;
        }
        let effort = norm("migrationEffort");
        let platforms = item
            .get("platforms")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .map(|p| p.as_str().unwrap_or_default().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        out.push(Suggestion {
            name: name.trim().to_string(),
            vendor: norm("vendor").trim().to_string(),
            platforms,
            is_electron: item
                .get("isElectron")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            why: norm("why").trim().to_string(),
            migration_effort: if matches!(effort.as_str(), "low" | "medium" | "high") {
                effort
            } else {
                "medium".into()
            },
            caveats: norm("caveats").trim().to_string(),
            github_url: normalize_url(field(&item, &["githubUrl", "github_url"])),
            website_url: normalize_url(field(&item, &["websiteUrl", "website_url", "officialUrl"])),
        });
        if out.len() >= MAX_SUGGESTIONS {
            break;
        }
    }
    if out.is_empty() {
        return Err(Error::Report("AI 返回的数组为空或没有有效条目".into()));
    }
    Ok(out)
}

fn extract_content(resp: &serde_json::Value) -> Option<String> {
    resp.get("choices")?
        .get(0)?
        .get("message")?
        .get("content")?
        .as_str()
        .map(|s| s.to_string())
}

/// 端点是否支持 response_format=json_object：不支持时（400）降级重试一次纯文本。
fn post_chat(
    base_url: &str,
    key: &str,
    model: &str,
    app: &AppBrief,
    lang: &str,
    timeout: Duration,
) -> Result<Vec<Suggestion>> {
    let url = format!("{}/chat/completions", base_url.trim_end_matches('/'));
    let client = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|e| Error::Report(format!("HTTP 客户端初始化失败: {e}")))?;

    let send = |json_mode: bool| -> std::result::Result<serde_json::Value, Error> {
        let resp = client
            .post(&url)
            .bearer_auth(key) // Key 只出现在 Authorization 头
            .json(&build_body(model, app, lang, json_mode))
            .send()
            .map_err(|e| {
                if e.is_timeout() {
                    Error::Report(format!(
                        "请求超时（{}s）：可到设置里调大超时",
                        timeout.as_secs()
                    ))
                } else if e.is_connect() {
                    Error::Report(format!("无法连接 {url}：请检查网络与 Base URL"))
                } else {
                    Error::Report(format!("请求失败: {e}"))
                }
            })?;
        let status = resp.status();
        let body: serde_json::Value = resp.json().unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            let msg = body
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
                .unwrap_or("");
            return Err(Error::Report(match status.as_u16() {
                401 | 403 => format!("认证失败({}): 请检查 API Key。{}", status.as_u16(), msg),
                404 => format!("端点不存在(404): 请检查 Base URL 是否以 /v1 结尾。{msg}"),
                429 => format!("限流(429): 稍后再试。{msg}"),
                _ => format!("端点返回 {status}: {msg}"),
            }));
        }
        Ok(body)
    };

    let mut body = match send(true) {
        Ok(b) => b,
        Err(e) => {
            // response_format 不被支持时端点通常报 400 —— 降级纯文本再试一次
            if e.to_string().contains("400") {
                send(false)?
            } else {
                return Err(e);
            }
        }
    };
    let mut content = extract_content(&body)
        .ok_or_else(|| Error::Report("AI 响应缺少 choices[0].message.content".into()))?;
    match parse_suggestions(&content) {
        Ok(v) => Ok(v),
        Err(e1) => {
            // 解析失败重试 1 次，附“只输出 JSON”修正提示（PLAN §8.3）
            let retry_body = serde_json::json!({
                "model": model,
                "temperature": 0.0,
                "messages": [
                    { "role": "system", "content": system_prompt(lang) },
                    { "role": "user", "content": user_prompt(app) },
                    { "role": "assistant", "content": content },
                    { "role": "user", "content": "你上次输出无法解析。只输出 JSON 数组，不要任何其他文字。" }
                ],
            });
            let resp = client
                .post(&url)
                .bearer_auth(key)
                .json(&retry_body)
                .send()
                .map_err(|e| Error::Report(format!("重试失败: {e}")))?;
            let status = resp.status();
            body = resp.json().unwrap_or(serde_json::Value::Null);
            if !status.is_success() {
                return Err(e1);
            }
            content = extract_content(&body)
                .ok_or_else(|| Error::Report("AI 响应缺少 choices[0].message.content".into()))?;
            parse_suggestions(&content)
        }
    }
}

/// 入口：给指定应用找替代品。`base_url/model/timeout` 来自当前 Settings。
pub fn suggest(
    app_id: &str,
    app: AppBrief,
    base_url: String,
    model: String,
    timeout_secs: u64,
    lang: &str,
    force_refresh: bool,
) -> Result<Vec<Suggestion>> {
    let base_url = base_url.trim().trim_end_matches('/').to_string();
    if base_url.is_empty() {
        return Err(Error::Settings("请先在设置中配置 AI Base URL".into()));
    }
    let model = if model.trim().is_empty() {
        return Err(Error::Settings("请先在设置中配置 AI Model".into()));
    } else {
        model.trim().to_string()
    };
    let key = load_key()?;
    let timeout = Duration::from_secs(if timeout_secs == 0 {
        DEFAULT_TIMEOUT_SECS
    } else {
        timeout_secs
    });
    let cache_key = format!("{app_id}|{}", app.version);

    if !force_refresh {
        if let Some(hit) = cache_get(&cache_key) {
            return Ok(hit);
        }
    }
    let out = post_chat(&base_url, &key, &model, &app, lang, timeout)?;
    cache_store(&cache_key, &out);
    Ok(out)
}

/// 连接自检：发一条 1 token 的最小请求。
pub fn test_connection(base_url: &str, model: &str, timeout_secs: u64) -> Result<String> {
    let base_url = base_url.trim().trim_end_matches('/').to_string();
    if base_url.is_empty() {
        return Err(Error::Settings("请先配置 Base URL".into()));
    }
    let model = if model.trim().is_empty() {
        return Err(Error::Settings("请先配置 Model".into()));
    } else {
        model.trim().to_string()
    };
    let key = load_key()?;
    let url = format!("{base_url}/chat/completions");
    let timeout = Duration::from_secs(if timeout_secs == 0 {
        DEFAULT_TIMEOUT_SECS
    } else {
        timeout_secs
    });
    let client = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|e| Error::Report(e.to_string()))?;
    let resp = client
        .post(&url)
        .bearer_auth(key)
        .json(&serde_json::json!({
            "model": model,
            "max_tokens": 1,
            "messages": [{ "role": "user", "content": "ping" }],
        }))
        .send()
        .map_err(|e| {
            if e.is_timeout() {
                Error::Report(format!("连接超时（{}s）", timeout.as_secs()))
            } else {
                Error::Report(format!("无法连接: {e}"))
            }
        })?;
    let status = resp.status();
    if status.is_success() {
        Ok(format!("连接成功（{model}）"))
    } else {
        let body: serde_json::Value = resp.json().unwrap_or(serde_json::Value::Null);
        let msg = body
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("");
        Err(Error::Report(match status.as_u16() {
            401 | 403 => format!("认证失败({status}): 请检查 API Key。{msg}"),
            404 => format!("端点不存在(404): 请检查 Base URL。{msg}"),
            _ => format!("端点返回 {status}: {msg}"),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 真实凭据库回归（keyring v3 平台后端是 opt-in，漏配会落到内存 mock，
    /// Key 同会话即失效——此测试必须分两个独立进程跑才能证明持久化）：
    ///   1) 写入：ES_TEST_KEY=... cargo test keyring_real_set -- --ignored
    ///   2) 读取（新进程）：cargo test keyring_real_get -- --ignored
    #[test]
    #[ignore]
    fn keyring_real_set() {
        let key = std::env::var("ES_TEST_KEY").expect("设置环境变量 ES_TEST_KEY");
        set_key(&key).expect("set_key 失败");
        assert!(has_key(), "写入后 has_key 应为 true");
    }

    #[test]
    #[ignore]
    fn keyring_real_get() {
        let key = std::env::var("ES_TEST_KEY").expect("设置环境变量 ES_TEST_KEY");
        assert_eq!(load_key().expect("load_key 失败（重启后凭据丢失？）"), key);
    }

    #[test]
    fn parses_bare_array() {
        let out = parse_suggestions(
            r#"[{"name":"Typora","vendor":"Typora","platforms":["windows","mac","linux"],"isElectron":false,"why":"轻量","migrationEffort":"low","caveats":""}]"#,
        )
        .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "Typora");
        assert!(!out[0].is_electron);
        assert_eq!(out[0].migration_effort, "low");
    }

    #[test]
    fn parses_fenced_and_wrapped() {
        let out = parse_suggestions("```json\n{\"items\":[{\"name\":\"Foo\"}]}\n```").unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "Foo");
        assert_eq!(out[0].migration_effort, "medium"); // 非法值归一化
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_suggestions("抱歉，我不能……").is_err());
        assert!(parse_suggestions("[]").is_err());
    }

    #[test]
    fn prompt_has_no_paths_and_includes_usage() {
        let app = AppBrief {
            name: "SomeApp".into(),
            version: "1.2.3".into(),
            platform: "windows".into(),
            electron_version: "28.0.0".into(),
            disk_usage_mb: Some(700),
            memory_usage_mb: Some(350),
            process_count: Some(6),
        };
        let u = user_prompt(&app);
        assert!(!u.contains('\\'), "用户提示词不得包含路径");
        assert!(!u.contains("C:"));
        assert!(!u.contains("xiong"), "不得包含用户名");
        assert!(u.contains("SomeApp"));
        assert!(u.contains("700 MB"), "占用数据应进入提示词");
        assert!(u.contains("350 MB"));
        // 未运行时不编造内存数据
        let idle = AppBrief {
            disk_usage_mb: Some(700),
            memory_usage_mb: None,
            process_count: None,
            ..app
        };
        let u2 = user_prompt(&idle);
        assert!(u2.contains("未运行"));
        assert!(!u2.contains("MB（"));
    }

    #[test]
    fn mask_never_full_key() {
        assert_eq!(mask("sk-1234567890abcdef"), "****cdef");
        assert_eq!(mask("abc"), "****");
    }

    #[test]
    fn parses_urls_and_rejects_garbage() {
        let out = parse_suggestions(
            r#"[{"name":"Zed","githubUrl":"github.com/zed-industries/zed","websiteUrl":"https://zed.dev","why":"x"}]"#,
        )
        .unwrap();
        assert_eq!(
            out[0].github_url.as_deref(),
            Some("https://github.com/zed-industries/zed")
        );
        assert_eq!(out[0].website_url.as_deref(), Some("https://zed.dev"));
        // 空串/非 URL 丢弃
        let bad =
            parse_suggestions(r#"[{"name":"X","githubUrl":"","websiteUrl":"not a url"}]"#).unwrap();
        assert!(bad[0].github_url.is_none());
        assert!(bad[0].website_url.is_none());
        // 兼容 snake_case 与 officialUrl
        let alt = parse_suggestions(
            r#"[{"name":"Y","github_url":"github.com/a/b","officialUrl":"https://y.example.com"}]"#,
        )
        .unwrap();
        assert_eq!(alt[0].github_url.as_deref(), Some("https://github.com/a/b"));
        assert_eq!(alt[0].website_url.as_deref(), Some("https://y.example.com"));
    }
}
