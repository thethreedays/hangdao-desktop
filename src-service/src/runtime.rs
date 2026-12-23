//! TUN 内核进程托管。服务以 SYSTEM/管理员身份运行，因此启动参数必须完全由校验后的路径组成。

use crate::protocol::{CoreKind, IpcRequest, IpcResponse};
use crate::validate::{validate_request, ValidateError};
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub struct ServiceRuntime {
    data_root: PathBuf,
    cores_root: PathBuf,
    child: Mutex<Option<Child>>,
}

impl ServiceRuntime {
    pub fn new(data_root: PathBuf, cores_root: PathBuf) -> Self {
        Self {
            data_root,
            cores_root,
            child: Mutex::new(None),
        }
    }

    pub fn handle(&self, req: IpcRequest) -> IpcResponse {
        if let Err(e) = validate_request(&req, &self.data_root, &self.cores_root) {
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
        self.stop();
        let core_path = PathBuf::from(req.core_path.unwrap());
        let config_path = PathBuf::from(req.config_path.unwrap());
        let kind = req.core.unwrap_or(CoreKind::SingBox);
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
