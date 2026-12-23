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
fn sc_cmd() -> Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = Command::new("sc");
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(windows)]
fn query_windows() -> ServiceState {
    let output = sc_cmd().args(["query", SERVICE_NAME]).output();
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
    let program_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let stable_dir = std::path::PathBuf::from(program_data).join("Hangxian");
    std::fs::create_dir_all(&stable_dir).map_err(|e| format!("创建服务目录失败: {e}"))?;
    let stable_exe = stable_dir.join("hangxian-service.exe");

    // Stop and remove any previous installation so upgrades and relocations succeed cleanly.
    let _ = sc_cmd().args(["stop", SERVICE_NAME]).status();
    std::thread::sleep(std::time::Duration::from_millis(400));
    let _ = sc_cmd().args(["delete", SERVICE_NAME]).status();

    let src = std::path::Path::new(exe_path);
    if src != stable_exe.as_path() {
        std::fs::copy(src, &stable_exe).map_err(|e| format!("复制服务程序失败: {e}"))?;
    }

    let bin = format!("\"{}\" --service", stable_exe.to_string_lossy());
    let status = sc_cmd()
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
    let _ = sc_cmd().args(["start", SERVICE_NAME]).status();
    Ok(())
}

#[cfg(windows)]
fn uninstall_windows() -> Result<(), String> {
    let _ = sc_cmd().args(["stop", SERVICE_NAME]).status();
    let status = sc_cmd()
        .args(["delete", SERVICE_NAME])
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err("sc delete 失败".into())
    }
}
