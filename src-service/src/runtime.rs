//! TUN 内核进程托管。服务以 SYSTEM/管理员身份运行，因此启动参数必须完全由校验后的路径组成。

use crate::protocol::{CoreKind, IpcRequest, IpcResponse};
use crate::validate::{validate_request_with_pins, ValidateError};
use parking_lot::Mutex;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub struct ServiceRuntime {
    data_root: PathBuf,
    cores_root: PathBuf,
    pinned_hashes: Option<Vec<String>>,
    child: Mutex<Option<Child>>,
}

impl ServiceRuntime {
    pub fn new(data_root: PathBuf, cores_root: PathBuf) -> Self {
        let pinned_hashes = load_pinned_hashes(&data_root);
        Self {
            data_root,
            cores_root,
            pinned_hashes,
            child: Mutex::new(None),
        }
    }

    pub fn handle(&self, req: IpcRequest) -> IpcResponse {
        if let Err(e) = validate_request_with_pins(
            &req,
            &self.data_root,
            &self.cores_root,
            self.pinned_hashes.as_deref(),
        ) {
            return IpcResponse::err(e.to_string());
        }
        match req.cmd.as_str() {
            "ping" => IpcResponse::ok("pong"),
            "status" => self.status(),
            "stop_tun" => self.stop(),
            "start_tun" => self.start(req),
            _ => IpcResponse::err("命令不在白名单内"),
        }
    }

    pub fn stop_child(&self) {
        let _ = self.stop();
    }

    fn status(&self) -> IpcResponse {
        let mut guard = self.child.lock();
        if let Some(child) = guard.as_mut() {
            match child.try_wait() {
                Ok(Some(_)) => {
                    *guard = None;
                    IpcResponse {
                        ok: true,
                        message: "stopped".into(),
                        running: Some(false),
                        pid: None,
                    }
                }
                Ok(None) => IpcResponse {
                    ok: true,
                    message: "running".into(),
                    running: Some(true),
                    pid: Some(child.id()),
                },
                Err(_) => IpcResponse::err("无法查询内核状态"),
            }
        } else {
            IpcResponse {
                ok: true,
                message: "stopped".into(),
                running: Some(false),
                pid: None,
            }
        }
    }

    fn stop(&self) -> IpcResponse {
        let mut guard = self.child.lock();
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        IpcResponse::ok("stopped")
    }

    fn start(&self, req: IpcRequest) -> IpcResponse {
        let core_path = match req.core_path {
            Some(p) => PathBuf::from(p),
            None => return IpcResponse::err("缺少必要参数: core_path"),
        };
        let config_path = match req.config_path {
            Some(p) => PathBuf::from(p),
            None => return IpcResponse::err("缺少必要参数: config_path"),
        };
        let kind = req.core.unwrap_or(CoreKind::SingBox);
        self.stop();
        match spawn_core(&kind, &core_path, &config_path) {
            Ok(child) => {
                let pid = child.id();
                *self.child.lock() = Some(child);
                IpcResponse {
                    ok: true,
                    message: "started".into(),
                    running: Some(true),
                    pid: Some(pid),
                }
            }
            Err(e) => IpcResponse::err(e),
        }
    }
}

fn load_pinned_hashes(data_root: &Path) -> Option<Vec<String>> {
    let path = data_root.join("cores-pins.json");
    let text = fs::read_to_string(path).ok()?;
    let hashes: Vec<String> = serde_json::from_str(&text).ok()?;
    let valid: Vec<String> = hashes
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
        .collect();
    if valid.is_empty() {
        None
    } else {
        Some(valid)
    }
}

fn spawn_core(kind: &CoreKind, core: &Path, config: &Path) -> Result<Child, String> {
    let mut cmd = Command::new(core);
    match kind {
        CoreKind::SingBox => {
            cmd.args(["run", "-c", &config.to_string_lossy()]);
        }
        CoreKind::Mihomo => {
            cmd.args(["-f", &config.to_string_lossy()]);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("启动内核失败: {e}"))
}

pub fn default_roots() -> (PathBuf, PathBuf) {
    #[cfg(windows)]
    {
        let program_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        let data = PathBuf::from(&program_data).join("Hangxian");
        let cores = data.join("cores");
        (data, cores)
    }
    #[cfg(not(windows))]
    {
        let data = PathBuf::from("/tmp/hangxian-service-data");
        (data.clone(), data.join("cores"))
    }
}

#[allow(dead_code)]
pub fn map_validate(err: ValidateError) -> String {
    err.to_string()
}
