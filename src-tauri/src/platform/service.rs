//! 与 hangxian-service 通信。服务未安装时返回明确状态，由 UI 引导一次性安装，而不是反复 UAC。

use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

#[cfg_attr(not(windows), allow(dead_code))]
const PIPE_NAME: &str = r"\\.\pipe\hangxian-service";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub installed: bool,
    pub running: bool,
    pub message: String,
}

#[derive(Serialize)]
struct Req<'a> {
    cmd: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    core: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    core_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    core_sha256: Option<&'a str>,
}

#[derive(Deserialize)]
struct Resp {
    ok: bool,
    message: String,
    running: Option<bool>,
}

pub fn find_service_exe() -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        "hangxian-service.exe"
    } else {
        "hangxian-service"
    };
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
    {
        candidates.push(dir.join(exe_name));
        candidates.push(dir.join("resources").join("service").join(exe_name));
    }
    candidates.push(crate::state::service_data_dir().join(exe_name));
    candidates.into_iter().find(|p| p.is_file())
}

pub fn install_elevated() -> AppResult<ServiceStatus> {
    #[cfg(windows)]
    {
        let exe = find_service_exe().ok_or_else(|| {
            AppError::Message("未找到 hangxian-service.exe，请确保安装包或便携包文件完整".into())
        })?;
        run_elevated_arg(&exe, "--install")?;
        for _ in 0..10 {
            let st = query();
            if st.installed {
                return Ok(st);
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        Err(AppError::Message(
            "提权服务未完成启动，可能已取消 UAC 授权或被安全软件拦截".into(),
        ))
    }
    #[cfg(not(windows))]
    {
        Err(AppError::Message("提权服务安装仅支持 Windows".into()))
    }
}

pub fn uninstall_elevated() -> AppResult<ServiceStatus> {
    #[cfg(windows)]
    {
        let exe = find_service_exe().ok_or_else(|| {
            AppError::Message("未找到 hangxian-service.exe".into())
        })?;
        run_elevated_arg(&exe, "--uninstall")?;
        for _ in 0..10 {
            let st = query();
            if !st.installed {
                return Ok(st);
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        Ok(query())
    }
    #[cfg(not(windows))]
    {
        Err(AppError::Message("提权服务卸载仅支持 Windows".into()))
    }
}

#[cfg(windows)]
fn run_elevated_arg(exe: &Path, arg: &str) -> AppResult<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let escaped = exe.to_string_lossy().replace('\'', "''");
    let script = format!(
        "Start-Process -FilePath '{escaped}' -ArgumentList '{arg}' -Verb RunAs -Wait"
    );
    let status = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| AppError::Message(format!("发起 UAC 提权失败: {e}")))?;
    if !status.success() {
        return Err(AppError::Message("UAC 提权被取消或执行失败".into()));
    }
    Ok(())
}

pub fn query() -> ServiceStatus {
    match roundtrip(&Req {
        cmd: "status",
        core: None,
        config_path: None,
        core_path: None,
        core_sha256: None,
    }) {
        Ok(r) => ServiceStatus {
            installed: true,
            running: r.running.unwrap_or(false),
            message: r.message,
        },
        Err(_) => ServiceStatus {
            installed: false,
            running: false,
            message: "提权服务未安装或未运行".into(),
        },
    }
}

pub fn start_tun(core: &str, config_path: &str, core_path: &str, sha256: &str) -> AppResult<()> {
    let r = roundtrip(&Req {
        cmd: "start_tun",
        core: Some(core),
        config_path: Some(config_path),
        core_path: Some(core_path),
        core_sha256: Some(sha256),
    })?;
    if r.ok {
        Ok(())
    } else {
        Err(AppError::Core(r.message))
    }
}

pub fn stop_tun() -> AppResult<()> {
    let _ = roundtrip(&Req {
        cmd: "stop_tun",
        core: None,
        config_path: None,
        core_path: None,
        core_sha256: None,
    });
    Ok(())
}

fn roundtrip(req: &Req<'_>) -> AppResult<Resp> {
    let payload = serde_json::to_string(req)?;
    let line = send(&payload)?;
    Ok(serde_json::from_str(line.trim())?)
}

fn send(payload: &str) -> AppResult<String> {
    #[cfg(windows)]
    {
        use std::fs::OpenOptions;
        let mut last_err = None;
        for attempt in 0..5 {
            match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
                Ok(mut f) => {
                    f.write_all(payload.as_bytes())?;
                    f.write_all(b"\n")?;
                    let mut reader = BufReader::new(f);
                    let mut line = String::new();
                    reader.read_line(&mut line)?;
                    return Ok(line);
                }
                Err(e) if e.raw_os_error() == Some(231) && attempt < 4 => {
                    last_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(60 * (attempt + 1)));
                }
                Err(e) => {
                    last_err = Some(e);
                    break;
                }
            }
        }
        Err(AppError::Message(format!(
            "无法连接提权服务: {}",
            last_err.map(|e| e.to_string()).unwrap_or_default()
        )))
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::net::UnixStream;
        let mut stream = UnixStream::connect("/tmp/hangxian-service.sock")
            .map_err(|_| AppError::Message("无法连接提权服务".into()))?;
        stream.write_all(payload.as_bytes())?;
        stream.write_all(b"\n")?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        Ok(line)
    }
}
