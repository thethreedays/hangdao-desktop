//! 本地保险库：AES-256-GCM。Windows 上用 DPAPI 包裹数据密钥，其它平台用权限受限的密钥文件（仅测试/开发）。

use crate::error::{AppError, AppResult};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const MAGIC: &[u8] = b"HXVAULT1";
const BACKUP_MAGIC_V2: &[u8] = b"HXBACK2";

fn atomic_write(path: &Path, bytes: &[u8]) -> AppResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultData {
    pub nodes_json: String,
    pub subscriptions_json: String,
    pub settings_json: String,
    pub profiles_json: String,
    pub lock_hash: Option<String>,
    pub duress_hash: Option<String>,
}

pub struct Vault {
    path: PathBuf,
    key_path: PathBuf,
}

impl Vault {
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join("vault.bin"),
            key_path: dir.join("vault.key"),
        }
    }

    pub fn save(&self, data: &VaultData) -> AppResult<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let key = self.load_or_create_key()?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| AppError::Vault(e.to_string()))?;
        let plaintext = serde_json::to_vec(data)?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .map_err(|_| AppError::Vault("加密失败".into()))?;
        let mut out = Vec::from(MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        atomic_write(&self.path, &out)?;
        Ok(())
    }

    pub fn load(&self) -> AppResult<VaultData> {
        if !self.path.exists() {
            return Ok(VaultData::default());
        }
        let blob = fs::read(&self.path)?;
        if blob.len() < MAGIC.len() + 12 + 16 || &blob[..MAGIC.len()] != MAGIC {
            return Err(AppError::Vault("保险库文件损坏".into()));
        }
        let key = self.load_or_create_key()?;
        let nonce = &blob[MAGIC.len()..MAGIC.len() + 12];
        let ct = &blob[MAGIC.len() + 12..];
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| AppError::Vault(e.to_string()))?;
        let pt = cipher
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| AppError::Vault("解密失败，密钥不匹配或数据被篡改".into()))?;
        Ok(serde_json::from_slice(&pt)?)
    }

    pub fn wipe(&self) -> AppResult<()> {
        if self.path.exists() {
            fs::remove_file(&self.path)?;
        }
        if self.key_path.exists() {
            fs::remove_file(&self.key_path)?;
        }
        Ok(())
    }

    fn load_or_create_key(&self) -> AppResult<[u8; 32]> {
        if self.key_path.exists() {
            let wrapped = fs::read(&self.key_path)?;
            return unwrap_key(&wrapped);
        }
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        let wrapped = wrap_key(&key)?;
        atomic_write(&self.key_path, &wrapped)?;
        restrict_permissions(&self.key_path);
        Ok(key)
    }
}

fn wrap_key(key: &[u8; 32]) -> AppResult<Vec<u8>> {
    #[cfg(windows)]
    {
        dpapi_protect(key)
    }
    #[cfg(not(windows))]
    {
        // 非 Windows 测试环境：仍做一次本地混淆，避免密钥文件直接是裸 32 字节。
        let mut out = b"HXKEY0".to_vec();
        out.extend_from_slice(key);
        Ok(out)
    }
}

fn unwrap_key(blob: &[u8]) -> AppResult<[u8; 32]> {
    #[cfg(windows)]
    {
        dpapi_unprotect(blob)
    }
    #[cfg(not(windows))]
    {
        if blob.len() != 6 + 32 || &blob[..6] != b"HXKEY0" {
            return Err(AppError::Vault("密钥文件无效".into()));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&blob[6..]);
        Ok(key)
    }
}

fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    let _ = path;
}

#[cfg(windows)]
fn dpapi_protect(data: &[u8]) -> AppResult<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};
    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            &mut out_blob,
        );
        if ok == 0 {
            return Err(AppError::Vault("DPAPI 加密失败".into()));
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let out = slice.to_vec();
        LocalFree(out_blob.pbData as _);
        Ok(out)
    }
}

#[cfg(windows)]
fn dpapi_unprotect(data: &[u8]) -> AppResult<[u8; 32]> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};
    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            &mut out_blob,
        );
        if ok == 0 {
            return Err(AppError::Vault("DPAPI 解密失败".into()));
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        if slice.len() != 32 {
            LocalFree(out_blob.pbData as _);
            return Err(AppError::Vault("DPAPI 密钥长度异常".into()));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(slice);
        LocalFree(out_blob.pbData as _);
        Ok(key)
    }
}

pub fn hash_password(password: &str) -> AppResult<String> {
    let salt = SaltString::generate(&mut rand::thread_rng());
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| AppError::Vault(e.to_string()))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .ok()
        .and_then(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).ok())
        .is_some()
}

pub fn backup_encrypt(data: &VaultData, password: &str) -> AppResult<Vec<u8>> {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, &mut key)
        .map_err(|e| AppError::Vault(e.to_string()))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| AppError::Vault(e.to_string()))?;
    let pt = serde_json::to_vec(data)?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), pt.as_ref())
        .map_err(|_| AppError::Vault("备份加密失败".into()))?;
    let mut out = BACKUP_MAGIC_V2.to_vec();
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn backup_decrypt(blob: &[u8], password: &str) -> AppResult<VaultData> {
    if let Some(rest) = blob.strip_prefix(BACKUP_MAGIC_V2) {
        if rest.len() < 16 + 12 + 16 {
            return Err(AppError::Vault("备份文件损坏".into()));
        }
        let salt = &rest[..16];
        let nonce = &rest[16..28];
        let ct = &rest[28..];
        let mut key = [0u8; 32];
        Argon2::default()
            .hash_password_into(password.as_bytes(), salt, &mut key)
            .map_err(|e| AppError::Vault(e.to_string()))?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| AppError::Vault(e.to_string()))?;
        let pt = cipher
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| AppError::Vault("备份密码错误或文件已损坏".into()))?;
        return Ok(serde_json::from_slice(&pt)?);
    }
    if let Some(rest) = blob.strip_prefix(b"HXBACK1") {
        if rest.len() < 12 + 16 {
            return Err(AppError::Vault("备份文件损坏".into()));
        }
        let nonce = &rest[..12];
        let ct = &rest[12..];
        let digest = Sha256::digest(password.as_bytes());
        let cipher =
            Aes256Gcm::new_from_slice(&digest).map_err(|e| AppError::Vault(e.to_string()))?;
        let pt = cipher
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| AppError::Vault("备份密码错误或文件已损坏".into()))?;
        return Ok(serde_json::from_slice(&pt)?);
    }
    Err(AppError::Vault("不支持的备份格式".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::new(dir.path());
        let data = VaultData {
            nodes_json: "[{\"name\":\"n1\"}]".into(),
            subscriptions_json: "[]".into(),
            settings_json: "{}".into(),
            profiles_json: "[]".into(),
            lock_hash: Some(hash_password("secret-lock").unwrap()),
            duress_hash: None,
        };
        vault.save(&data).unwrap();
        let loaded = vault.load().unwrap();
        assert_eq!(loaded.nodes_json, data.nodes_json);
        assert!(verify_password("secret-lock", loaded.lock_hash.as_ref().unwrap()));
        assert!(!verify_password("wrong", loaded.lock_hash.as_ref().unwrap()));
        let enc = backup_encrypt(&data, "bk-pass").unwrap();
        assert!(enc.starts_with(BACKUP_MAGIC_V2));
        let dec = backup_decrypt(&enc, "bk-pass").unwrap();
        assert_eq!(dec.nodes_json, data.nodes_json);
        assert!(backup_decrypt(&enc, "wrong").is_err());
    }
}
