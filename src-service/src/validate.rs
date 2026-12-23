//! 路径与命令校验：提权服务绝不能信任客户端传来的任意路径。

use crate::protocol::{is_allowed_command, IpcRequest};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidateError {
    #[error("命令不在白名单内")]
    CommandDenied,
    #[error("缺少必要参数: {0}")]
    Missing(&'static str),
    #[error("路径非法")]
    BadPath,
    #[error("路径越出允许目录")]
    PathEscape,
    #[error("配置扩展名不受支持")]
    BadExtension,
    #[error("内核校验和不匹配")]
    HashMismatch,
    #[error("无法读取文件")]
    Io,
}

/// 规范化并拒绝 `..`、相对路径与空字节，防止目录穿越。
pub fn sanitize_abs_path(raw: &str) -> Result<PathBuf, ValidateError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(ValidateError::BadPath);
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(ValidateError::BadPath);
    }
    for c in path.components() {
        match c {
            Component::ParentDir | Component::CurDir => return Err(ValidateError::PathEscape),
            Component::Normal(s) => {
                let t = s.to_string_lossy();
                if t.contains('\0') {
                    return Err(ValidateError::BadPath);
                }
            }
            _ => {}
        }
    }
    Ok(path)
}

/// 确认 `candidate` 位于 `root` 之下（含 root 自身文件）。
/// 若路径已存在，优先 canonicalize 以阻止符号链接/junction 逃逸。
pub fn is_within(root: &Path, candidate: &Path) -> bool {
    let root_norm = fs::canonicalize(root).unwrap_or_else(|_| normalize_for_compare(root));
    let cand_norm = fs::canonicalize(candidate).unwrap_or_else(|_| normalize_for_compare(candidate));
    #[cfg(windows)]
    {
        let r = root_norm.to_string_lossy().to_ascii_lowercase();
        let c = cand_norm.to_string_lossy().to_ascii_lowercase();
        let r_trim = r.trim_end_matches(['\\', '/']);
        if c == r_trim {
            return true;
        }
        c.starts_with(&format!("{r_trim}\\")) || c.starts_with(&format!("{r_trim}/"))
    }
    #[cfg(not(windows))]
    {
        cand_norm.starts_with(&root_norm)
    }
}

fn normalize_for_compare(p: &Path) -> PathBuf {
    // 测试环境可能尚未创建目录，因此不用 canonicalize 失败即拒绝的策略；
    // 生产路径在启动前仍会再次检查文件存在。
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn allowed_config_ext(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase()),
        Some(ext) if ext == "json" || ext == "yaml" || ext == "yml"
    )
}

pub fn sha256_file(path: &Path) -> Result<String, ValidateError> {
    let bytes = fs::read(path).map_err(|_| ValidateError::Io)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

pub fn verify_sha256(path: &Path, expected_hex: &str) -> Result<(), ValidateError> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidateError::HashMismatch);
    }
    let actual = sha256_file(path)?;
    if actual != expected {
        return Err(ValidateError::HashMismatch);
    }
    Ok(())
}

/// 校验一次 IPC 请求。`data_root` 为应用数据目录，`cores_root` 为已校验内核目录。
pub fn validate_request(
    req: &IpcRequest,
    data_root: &Path,
    cores_root: &Path,
) -> Result<(), ValidateError> {
    validate_request_with_pins(req, data_root, cores_root, None)
}

/// 带服务侧钉扎哈希表的校验：生产服务传入 `Some(&pins)`，拒绝客户端自报的任意二进制哈希。
pub fn validate_request_with_pins(
    req: &IpcRequest,
    data_root: &Path,
    cores_root: &Path,
    pinned_hashes: Option<&[String]>,
) -> Result<(), ValidateError> {
    if !is_allowed_command(&req.cmd) {
        return Err(ValidateError::CommandDenied);
    }
    match req.cmd.as_str() {
        "ping" | "status" | "stop_tun" => Ok(()),
        "start_tun" => {
            let config = req
                .config_path
                .as_deref()
                .ok_or(ValidateError::Missing("config_path"))?;
            let core = req
                .core_path
                .as_deref()
                .ok_or(ValidateError::Missing("core_path"))?;
            let hash = req
                .core_sha256
                .as_deref()
                .ok_or(ValidateError::Missing("core_sha256"))?;
            if req.core.is_none() {
                return Err(ValidateError::Missing("core"));
            }
            let config_path = sanitize_abs_path(config)?;
            let core_path = sanitize_abs_path(core)?;
            if !is_within(data_root, &config_path) {
                return Err(ValidateError::PathEscape);
            }
            if !is_within(cores_root, &core_path) {
                return Err(ValidateError::PathEscape);
            }
            if !allowed_config_ext(&config_path) {
                return Err(ValidateError::BadExtension);
            }
            let normalized_hash = hash.trim().to_ascii_lowercase();
            if normalized_hash.len() != 64 || !normalized_hash.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Err(ValidateError::HashMismatch);
            }
            if let Some(pins) = pinned_hashes {
                if !pins.iter().any(|p| p.eq_ignore_ascii_case(&normalized_hash)) {
                    return Err(ValidateError::HashMismatch);
                }
            }
            if core_path.exists() {
                verify_sha256(&core_path, &normalized_hash)?;
            }
            Ok(())
        }
        _ => Err(ValidateError::CommandDenied),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{CoreKind, IpcRequest};
    use std::io::Write;

    fn roots() -> (PathBuf, PathBuf) {
        (PathBuf::from("/var/lib/hangxian"), PathBuf::from("/opt/hangxian/cores"))
    }

    #[test]
    fn rejects_unknown_command() {
        let (d, c) = roots();
        let req = IpcRequest {
            cmd: "exec".into(),
            core: None,
            config_path: None,
            core_path: None,
            core_sha256: None,
        };
        assert_eq!(
            validate_request(&req, &d, &c).unwrap_err(),
            ValidateError::CommandDenied
        );
    }

    #[test]
    fn rejects_parent_dir_escape() {
        assert_eq!(
            sanitize_abs_path("/var/lib/hangxian/../secret.json").unwrap_err(),
            ValidateError::PathEscape
        );
    }

    #[test]
    fn rejects_relative_path() {
        assert_eq!(
            sanitize_abs_path("runtime/config.json").unwrap_err(),
            ValidateError::BadPath
        );
    }

    #[test]
    fn start_tun_requires_paths_inside_roots() {
        let (d, c) = roots();
        let req = IpcRequest {
            cmd: "start_tun".into(),
            core: Some(CoreKind::SingBox),
            config_path: Some("/tmp/evil.json".into()),
            core_path: Some("/opt/hangxian/cores/sing-box".into()),
            core_sha256: Some("a".repeat(64)),
        };
        assert_eq!(
            validate_request(&req, &d, &c).unwrap_err(),
            ValidateError::PathEscape
        );
    }

    #[test]
    fn start_tun_accepts_valid_layout() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let cores = dir.path().join("cores");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&cores).unwrap();
        let cfg = data.join("sing-box.json");
        fs::write(&cfg, b"{}").unwrap();
        let core = cores.join("sing-box");
        let mut f = fs::File::create(&core).unwrap();
        f.write_all(b"fake-core").unwrap();
        let hash = sha256_file(&core).unwrap();
        let req = IpcRequest {
            cmd: "start_tun".into(),
            core: Some(CoreKind::SingBox),
            config_path: Some(cfg.to_string_lossy().into()),
            core_path: Some(core.to_string_lossy().into()),
            core_sha256: Some(hash),
        };
        validate_request(&req, &data, &cores).unwrap();
    }

    #[test]
    fn hash_mismatch_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("core.bin");
        fs::write(&p, b"abc").unwrap();
        assert_eq!(
            verify_sha256(&p, &"0".repeat(64)).unwrap_err(),
            ValidateError::HashMismatch
        );
    }

    #[test]
    fn unpinned_hash_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let cores = dir.path().join("cores");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&cores).unwrap();
        let cfg = data.join("sing-box.json");
        fs::write(&cfg, b"{}").unwrap();
        let core = cores.join("sing-box");
        fs::write(&core, b"fake-core").unwrap();
        let hash = sha256_file(&core).unwrap();
        let req = IpcRequest {
            cmd: "start_tun".into(),
            core: Some(CoreKind::SingBox),
            config_path: Some(cfg.to_string_lossy().into()),
            core_path: Some(core.to_string_lossy().into()),
            core_sha256: Some(hash),
        };
        assert_eq!(
            validate_request_with_pins(&req, &data, &cores, Some(&["f".repeat(64)])).unwrap_err(),
            ValidateError::HashMismatch
        );
    }
}
