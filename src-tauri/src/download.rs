//! 按钉扎清单下载内核。执行前必须通过 SHA-256 校验。

use crate::error::{AppError, AppResult};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
pub struct Manifest {
    #[serde(rename = "sing-box")]
    pub sing_box: CoreEntry,
    pub mihomo: CoreEntry,
}

#[derive(Debug, Deserialize)]
pub struct CoreEntry {
    pub version: String,
    #[serde(rename = "windows-amd64")]
    pub windows_amd64: Artifact,
}

#[derive(Debug, Deserialize)]
pub struct Artifact {
    pub url: String,
    pub sha256: String,
    pub archive_member: String,
}

pub fn load_manifest(path: &Path) -> AppResult<Manifest> {
    let text = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn verify_sha256(data: &[u8], expected: &str) -> AppResult<()> {
    let actual = sha256_bytes(data);
    if actual != expected.trim().to_ascii_lowercase() {
        return Err(AppError::Core(format!(
            "SHA-256 不匹配: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

pub fn download_and_verify(url: &str, expected_sha256: &str) -> AppResult<Vec<u8>> {
    if !url.starts_with("https://github.com/") {
        return Err(AppError::Core("仅允许从官方 GitHub Releases 下载内核".into()));
    }
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| AppError::Network(e.to_string()))?;
    let bytes = client
        .get(url)
        .send()
        .and_then(|r| r.error_for_status())
        .and_then(|r| r.bytes())
        .map_err(|e| AppError::Network(e.to_string()))?
        .to_vec();
    verify_sha256(&bytes, expected_sha256)?;
    Ok(bytes)
}

pub fn extract_zip_member(zip_bytes: &[u8], member_hint: &str, dest: &Path) -> AppResult<PathBuf> {
    let reader = Cursor::new(zip_bytes);
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| AppError::Core(e.to_string()))?;
    let mut chosen = None;
    for i in 0..archive.len() {
        let file = archive.by_index(i).map_err(|e| AppError::Core(e.to_string()))?;
        let name = file.name().replace('\\', "/");
        if name.ends_with(".exe")
            && (name.ends_with(member_hint) || name.contains("sing-box") || name.contains("mihomo") || member_hint.is_empty())
        {
            chosen = Some(i);
            break;
        }
    }
    let idx = chosen.ok_or_else(|| AppError::Core("压缩包内未找到内核可执行文件".into()))?;
    let mut file = archive.by_index(idx).map_err(|e| AppError::Core(e.to_string()))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(dest, buf)?;
    Ok(dest.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_mismatch_rejected() {
        assert!(verify_sha256(b"abc", &"00".repeat(32)).is_err());
        let ok = sha256_bytes(b"abc");
        verify_sha256(b"abc", &ok).unwrap();
    }

    #[test]
    fn rejects_non_github_url() {
        let err = download_and_verify("https://evil.example/core.zip", &"00".repeat(32)).unwrap_err();
        assert!(err.to_string().contains("GitHub"));
    }
}
