//! 与 hangxian-service 通信。服务未安装时返回明确状态，由 UI 引导一次性安装，而不是反复 UAC。

use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};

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
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(PIPE_NAME)
            .map_err(|_| AppError::Message("无法连接提权服务".into()))?;
        f.write_all(payload.as_bytes())?;
        f.write_all(b"\n")?;
        let mut reader = BufReader::new(f);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        Ok(line)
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
