//! Windows 系统代理：写入 HKCU Internet Settings，并用 InternetSetOption 立即刷新。
//! 退出或崩溃恢复时必须还原，避免把用户留在失效代理上。

use crate::error::AppResult;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxySnapshot {
    pub enable: u32,
    pub server: String,
    pub override_list: String,
}

pub struct SystemProxy {
    backup_path: PathBuf,
}

impl SystemProxy {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            backup_path: data_dir.join("system-proxy-backup.json"),
        }
    }

    pub fn has_backup(&self) -> bool {
        self.backup_path.exists()
    }

    pub fn enable(&self, host: &str, port: u16, extra_bypass: &[String]) -> AppResult<()> {
        let current = read_current()?;
        if !self.backup_path.exists() {
            let tmp = self.backup_path.with_extension("tmp");
            fs::write(&tmp, serde_json::to_vec_pretty(&current)?)?;
            fs::rename(&tmp, &self.backup_path)?;
        }
        let mut overrides = [
            "localhost",
            "127.*",
            "10.*",
            "172.16.*",
            "172.17.*",
            "172.18.*",
            "172.19.*",
            "172.20.*",
            "172.21.*",
            "172.22.*",
            "172.23.*",
            "172.24.*",
            "172.25.*",
            "172.26.*",
            "172.27.*",
            "172.28.*",
            "172.29.*",
            "172.30.*",
            "172.31.*",
            "192.168.*",
        ]
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>();
        for d in extra_bypass {
            let trimmed = d.trim();
            if !trimmed.is_empty() {
                overrides.push(trimmed.to_string());
            }
        }
        overrides.push("<local>".into());
        apply(true, &format!("{host}:{port}"), &overrides.join(";"))?;
        Ok(())
    }

    pub fn disable_restore(&self) -> AppResult<()> {
        if self.backup_path.exists() {
            let snap: ProxySnapshot = serde_json::from_slice(&fs::read(&self.backup_path)?)?;
            apply(snap.enable != 0, &snap.server, &snap.override_list)?;
            let _ = fs::remove_file(&self.backup_path);
        } else {
            apply(false, "", "")?;
        }
        Ok(())
    }
}

fn read_current() -> AppResult<ProxySnapshot> {
    #[cfg(windows)]
    {
        windows_impl::read()
    }
    #[cfg(not(windows))]
    {
        Ok(ProxySnapshot::default())
    }
}

fn apply(enable: bool, server: &str, override_list: &str) -> AppResult<()> {
    #[cfg(windows)]
    {
        windows_impl::apply(enable, server, override_list)
    }
    #[cfg(not(windows))]
    {
        let _ = (enable, server, override_list);
        Ok(())
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use crate::error::AppError;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY_CURRENT_USER, KEY_READ,
        KEY_WRITE, REG_DWORD, REG_SZ,
    };

    const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    struct RegKeyGuard(*mut core::ffi::c_void);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    pub fn read() -> AppResult<ProxySnapshot> {
        unsafe {
            let mut hkey = std::ptr::null_mut();
            let st = RegOpenKeyExW(HKEY_CURRENT_USER, wide(SUBKEY).as_ptr(), 0, KEY_READ, &mut hkey);
            if st != 0 {
                return Err(AppError::Message("无法打开 Internet Settings".into()));
            }
            let _guard = RegKeyGuard(hkey);
            let enable = read_dword(hkey, "ProxyEnable").unwrap_or(0);
            let server = read_sz(hkey, "ProxyServer").unwrap_or_default();
            let override_list = read_sz(hkey, "ProxyOverride").unwrap_or_default();
            Ok(ProxySnapshot {
                enable,
                server,
                override_list,
            })
        }
    }

    pub fn apply(enable: bool, server: &str, override_list: &str) -> AppResult<()> {
        unsafe {
            let mut hkey = std::ptr::null_mut();
            let st = RegOpenKeyExW(HKEY_CURRENT_USER, wide(SUBKEY).as_ptr(), 0, KEY_WRITE, &mut hkey);
            if st != 0 {
                return Err(AppError::Message("无法写入系统代理".into()));
            }
            let _guard = RegKeyGuard(hkey);
            write_dword(hkey, "ProxyEnable", if enable { 1 } else { 0 })?;
            write_sz(hkey, "ProxyServer", server)?;
            write_sz(hkey, "ProxyOverride", override_list)?;
            InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
            InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
        }
        Ok(())
    }

    unsafe fn read_dword(hkey: *mut core::ffi::c_void, name: &str) -> Option<u32> {
        let mut ty = 0u32;
        let mut data = 0u32;
        let mut size = 4u32;
        let st = RegQueryValueExW(
            hkey,
            wide(name).as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            &mut data as *mut u32 as *mut u8,
            &mut size,
        );
        if st == 0 && ty == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }

    unsafe fn read_sz(hkey: *mut core::ffi::c_void, name: &str) -> Option<String> {
        let mut ty = 0u32;
        let mut size = 0u32;
        let st = RegQueryValueExW(
            hkey,
            wide(name).as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            std::ptr::null_mut(),
            &mut size,
        );
        if st != 0 || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let st = RegQueryValueExW(
            hkey,
            wide(name).as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            buf.as_mut_ptr(),
            &mut size,
        );
        if st != 0 || ty != REG_SZ {
            return None;
        }
        let u16s: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|c| *c != 0)
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    }

    unsafe fn write_dword(hkey: *mut core::ffi::c_void, name: &str, value: u32) -> AppResult<()> {
        let st = RegSetValueExW(
            hkey,
            wide(name).as_ptr(),
            0,
            REG_DWORD,
            &value as *const u32 as *const u8,
            4,
        );
        if st == 0 {
            Ok(())
        } else {
            Err(AppError::Message("写入 ProxyEnable 失败".into()))
        }
    }

    unsafe fn write_sz(hkey: *mut core::ffi::c_void, name: &str, value: &str) -> AppResult<()> {
        let w = wide(value);
        let bytes = std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 2);
        let st = RegSetValueExW(hkey, wide(name).as_ptr(), 0, REG_SZ, bytes.as_ptr(), bytes.len() as u32);
        if st == 0 {
            Ok(())
        } else {
            Err(AppError::Message(format!("写入 {name} 失败")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_stub_enable_disable_does_not_crash() {
        let dir = tempfile::tempdir().unwrap();
        let p = SystemProxy::new(dir.path());
        p.enable("127.0.0.1", 7890, &["corp.local".into()]).unwrap();
        p.disable_restore().unwrap();
    }
}
