use serde::Serialize;

#[derive(Debug, thiserror::Error)]
#[allow(dead_code)]
pub enum Error {
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("序列化错误: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("设置错误: {0}")]
    Settings(String),
    #[error("扫描错误: {0}")]
    Scan(String),
    #[error("导出错误: {0}")]
    Report(String),
    #[error("未找到: {0}")]
    NotFound(String),
}

// Tauri 命令返回类型必须实现 Serialize
impl Serialize for Error {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
