//! 主可执行文件分析：Electron/Chromium 版本字符串 + CPU 架构。
//! 采用分块 + 字节级正则，避免整文件读入内存；块间保留重叠防止跨块漏检。

use crate::model::Arch;
use regex::bytes::Regex;
use std::fs::File;
use std::io::{Read, Seek};
use std::path::Path;

const CHUNK: usize = 1 << 20; // 1MB
const OVERLAP: usize = 64;
const MAX_SCAN_BYTES: u64 = 512 * 1024 * 1024; // 512MB 上限

/// 在文件中查找形如 `Electron/28.1.0` / `Chrome/120.0.6099.199` 的字符串。
pub fn extract_versions(path: &Path) -> (Option<String>, Option<String>) {
    let re_e = Regex::new(r"Electron/(\d+\.\d+\.\d+)").unwrap();
    let re_c = Regex::new(r"Chrome/(\d+\.\d+\.\d+\.\d+)").unwrap();

    let mut electron: Option<String> = None;
    let mut chromium: Option<String> = None;

    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return (None, None),
    };
    let mut buf = vec![0u8; CHUNK];
    let mut carry = Vec::new();
    let mut read_total: u64 = 0;

    loop {
        if read_total >= MAX_SCAN_BYTES {
            break;
        }
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        read_total += n as u64;

        // 拼接上一块尾部重叠
        let mut window = std::mem::take(&mut carry);
        window.extend_from_slice(&buf[..n]);

        if electron.is_none() {
            if let Some(cap) = re_e.captures_iter(&window).next() {
                electron = Some(String::from_utf8_lossy(&cap[1]).into_owned());
            }
        }
        if chromium.is_none() {
            if let Some(cap) = re_c.captures_iter(&window).next() {
                chromium = Some(String::from_utf8_lossy(&cap[1]).into_owned());
            }
        }
        if electron.is_some() && chromium.is_some() {
            break;
        }

        // 保留尾部用于下一块重叠
        carry = if window.len() > OVERLAP {
            window[window.len() - OVERLAP..].to_vec()
        } else {
            window
        };
    }

    (electron, chromium)
}

/// 依据文件头 magic 判定架构（PE / Mach-O / ELF），无需完整解析。
pub fn detect_arch(path: &Path) -> Arch {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Arch::Unknown,
    };
    let mut h = [0u8; 8];
    if f.read_exact(&mut h).is_err() {
        return Arch::Unknown;
    }

    // ELF
    if h.starts_with(b"\x7FELF") {
        // e_machine at offset 18 (u16 LE)
        let mut em = [0u8; 2];
        let _ = f.seek(std::io::SeekFrom::Start(18));
        if f.read_exact(&mut em).is_ok() {
            return match u16::from_le_bytes(em) {
                0x3e => Arch::X64,
                0xb7 => Arch::Arm64,
                0x03 => Arch::Ia32,
                _ => Arch::Unknown,
            };
        }
        return Arch::Unknown;
    }

    // Mach-O (含 fat)
    match &h[0..4] {
        b"\xCF\xFA\xED\xFE" | b"\xCE\xFA\xED\xFE" => {
            // 单 arch: CPU_TYPE at offset 4 (LE if FEEDFACE big? Mach-O magic 0xFEEDFACF little)
            return if h[0] == 0xCF { Arch::X64 } else { Arch::Ia32 };
        }
        b"\xFE\xED\xFA\xCF" | b"\xFE\xED\xFA\xCE" => {
            return if h[3] == 0xCF { Arch::X64 } else { Arch::Arm64 };
        }
        b"\xCA\xFE\xBA\xBE" => {
            // fat magic: 通用二进制（多 arch）
            return Arch::Universal;
        }
        _ => {}
    }

    // PE: "MZ" + e_lfanew(0x3C) -> "PE\0\0" + Machine(2)
    if h.starts_with(b"MZ") {
        let mut le_lfanew = [0u8; 4];
        if f.seek(std::io::SeekFrom::Start(0x3C)).is_ok() && f.read_exact(&mut le_lfanew).is_ok() {
            let lfanew = u32::from_le_bytes(le_lfanew) as u64;
            let mut pe = [0u8; 6];
            if f.seek(std::io::SeekFrom::Start(lfanew)).is_ok()
                && f.read_exact(&mut pe).is_ok()
                && &pe[0..4] == b"PE\0\0"
            {
                return match u16::from_le_bytes([pe[4], pe[5]]) {
                    0x8664 => Arch::X64,
                    0xAA64 => Arch::Arm64,
                    0x14c => Arch::Ia32,
                    _ => Arch::Unknown,
                };
            }
        }
    }

    Arch::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_electron_version_string() {
        let dir = std::env::temp_dir().join(format!("binver_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("app.exe");
        let mut data = vec![0u8; 2048];
        let needle = b"Electron/28.1.0 Chrome/120.0.6099.199";
        data[1000..1000 + needle.len()].copy_from_slice(needle);
        std::fs::write(&p, &data).unwrap();
        let (e, c) = extract_versions(&p);
        assert_eq!(e.as_deref(), Some("28.1.0"));
        assert_eq!(c.as_deref(), Some("120.0.6099.199"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
