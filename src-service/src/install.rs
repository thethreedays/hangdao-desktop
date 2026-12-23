//! 服务安装/卸载/状态。未安装时由桌面端引导一次性提权，而不是每次开 TUN 都弹 UAC。

#[cfg(windows)]
use std::process::Command;

pub const SERVICE_NAME: &str = "HangxianElevation";
pub const SERVICE_DISPLAY: &str = "航道 TUN 提权服务";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    NotInstalled,
    Stopped,
    Running,
    Unknown,
}

pub fn query_status() -> ServiceState {
    #[cfg(windows)]
    {
        query_windows()
    }
    #[cfg(not(windows))]
    {
        ServiceState::NotInstalled
    }
}

pub fn install(exe_path: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        install_windows(exe_path)
    }
    #[cfg(not(windows))]
    {
        let _ = exe_path;
        Err("Windows 服务仅可在 Windows 上安装".into())
    }
}

pub fn uninstall() -> Result<(), String> {
    #[cfg(windows)]
    {
        uninstall_windows()
    }
    #[cfg(not(windows))]
    {
        Err("Windows 服务仅可在 Windows 上卸载".into())
    }
}

#[cfg(windows)]
fn query_windows() -> ServiceState {
    let output = Command::new("sc").args(["query", SERVICE_NAME]).output();
    match output {
        Ok(o) => {
            let text = String::from_utf8_lossy(&o.stdout);
            if text.contains("RUNNING") {
                ServiceState::Running
            } else if text.contains("STOPPED") {
                ServiceState::Stopped
            } else if text.contains("1060") || !o.status.success() {
                ServiceState::NotInstalled
            } else {
                ServiceState::Unknown
            }
        }
        Err(_) => ServiceState::Unknown,
    }
}

#[cfg(windows)]
fn install_windows(exe_path: &str) -> Result<(), String> {
    let bin = format!("\"{exe_path}\" --service");
    let status = Command::new("sc")
        .args([
            "create",
            SERVICE_NAME,
            "binPath=",
            &bin,
            "start=",
            "auto",
            "DisplayName=",
            SERVICE_DISPLAY,
        ])
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err("sc create 失败".into());
    }
    let _ = Command::new("sc").args(["start", SERVICE_NAME]).status();
    Ok(())
}

#[cfg(windows)]
fn uninstall_windows() -> Result<(), String> {
    let _ = Command::new("sc").args(["stop", SERVICE_NAME]).status();
    let status = Command::new("sc")
        .args(["delete", SERVICE_NAME])
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err("sc delete 失败".into())
    }
}
