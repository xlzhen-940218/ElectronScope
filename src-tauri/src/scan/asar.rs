//! Electron asar 归档的最小只读解析器。
//!
//! 磁盘布局（Chromium Pickle）：
//! ```text
//! offset 0  : u32 = 4                    (size pickle 的 payload 长度)
//! offset 4  : u32 = H                    (header pickle 字节数)
//! offset 8  : u32 = P                    (header pickle payload 长度)
//! offset 12 : u32 = L                    (header JSON 字符串字节长度)
//! offset 16 : [L 字节 JSON header]
//! 数据区起点 : 8 + align4(H)
//! ```
//! 每个文件节点含 `offset`(相对数据区起点) 与 `size`。
//!
//! 注意：本解析器只做“定位 + 读小文件”，绝不解压整包；
//! header 大小受限，超限视为非法，避免畸形文件导致 OOM。

use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MAX_HEADER_BYTES: u64 = 64 * 1024 * 1024; // 64MB 上限

pub struct Asar {
    data_base: u64,
    header: Value,
}

#[derive(Debug, thiserror::Error)]
pub enum AsarError {
    #[error("IO: {0}")]
    Io(#[from] std::io::Error),
    #[error("不是合法的 asar 头部")]
    BadHeader,
    #[error("头部过大")]
    TooLarge,
    #[error("JSON 解析失败: {0}")]
    Json(#[from] serde_json::Error),
}

fn align4(x: u64) -> u64 {
    (x + 3) & !3
}

fn rd_u32(buf: &[u8], off: usize) -> Option<u32> {
    if off + 4 > buf.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

impl Asar {
    /// 仅读取头部。失败即返回 Err，调用方据此降级。
    pub fn open_header_only(path: &Path) -> Result<Asar, AsarError> {
        let mut f = File::open(path)?;
        let mut head = [0u8; 16];
        f.read_exact(&mut head).map_err(|_| AsarError::BadHeader)?;

        // offset0 通常为 4；个别打包工具略有差异，这里不强校验，靠后续长度约束保证安全
        let h = rd_u32(&head, 4).ok_or(AsarError::BadHeader)? as u64;
        let l = rd_u32(&head, 12).ok_or(AsarError::BadHeader)? as u64;

        if h == 0 || h > MAX_HEADER_BYTES {
            return Err(AsarError::TooLarge);
        }
        // JSON 字符串必须落在 header pickle 范围内
        if 16 + l > 8 + h {
            return Err(AsarError::BadHeader);
        }

        // 读取剩余 header（从 offset 16 起，长度 = min(l, 余量)）
        let mut json = vec![0u8; l as usize];
        f.seek(SeekFrom::Start(16))?;
        if l > 0 {
            f.read_exact(&mut json).map_err(|_| AsarError::BadHeader)?;
        }
        let value: Value = serde_json::from_slice(&json)?;
        Ok(Asar {
            data_base: 8 + align4(h),
            header: value,
        })
    }

    /// 在 header 树中按 "/" 分隔路径定位节点。
    pub fn node(&self, rel: &str) -> Option<&Value> {
        let mut cur = &self.header;
        for part in rel.split('/').filter(|p| !p.is_empty()) {
            cur = cur.get("files")?.get(part)?;
        }
        Some(cur)
    }

    /// 读取 header 内某个小文本文件（限制 max_bytes），用于 package.json。
    pub fn read_text(&self, path: &Path, rel: &str, max_bytes: u64) -> Option<String> {
        let node = self.node(rel)?;
        let size = node.get("size")?.as_u64()?;
        if size > max_bytes {
            return None;
        }
        let offset = node
            .get("offset")
            .and_then(|v| {
                v.as_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .or_else(|| v.as_u64())
            })
            .unwrap_or(0);
        let mut f = File::open(path).ok()?;
        f.seek(SeekFrom::Start(self.data_base + offset)).ok()?;
        let mut buf = vec![0u8; size as usize];
        f.read_exact(&mut buf).ok()?;
        String::from_utf8_lossy(&buf).into_owned().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_asar(json: &str, body: &str) -> Vec<u8> {
        // 手工构造一个合法 asar：size pickle(8) + header pickle
        let jb = json.as_bytes();
        let l = jb.len() as u32;
        // header pickle payload = uint32(L) + bytes(L)，再 4 对齐
        let payload_len = 4 + align4(l as u64) as u32;
        let h = 4 + payload_len; // header pickle 总字节 = uint32(payload_len) + payload
        let mut out = Vec::new();
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&h.to_le_bytes());
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&l.to_le_bytes());
        out.extend_from_slice(jb);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        // 数据区起点应为 8 + align4(h)
        assert_eq!(out.len() as u64, 8 + align4(h as u64));
        out.extend_from_slice(body.as_bytes());
        out
    }

    #[test]
    fn parses_header_and_reads_file() {
        let body = "{\"name\":\"demo\",\"version\":\"1.2.3\"}";
        let json = format!(
            "{{\"files\":{{\"package.json\":{{\"size\":{},\"offset\":\"0\"}}}}}}",
            body.len()
        );
        let bytes = build_asar(&json, body);
        let dir = std::env::temp_dir().join(format!("asar_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("app.asar");
        std::fs::write(&p, &bytes).unwrap();

        let a = Asar::open_header_only(&p).unwrap();
        assert!(a.node("package.json").is_some());
        let txt = a.read_text(&p, "package.json", 1 << 20).unwrap();
        assert!(txt.contains("\"1.2.3\""));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
