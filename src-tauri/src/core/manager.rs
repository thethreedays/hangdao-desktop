//! 单活内核管理：切换时先停旧核，再按目标引擎重建等价安全配置后启动。

use crate::config::{build_config, BuildInput};
use crate::download::sha256_bytes;
use crate::error::{AppError, AppResult};
use crate::models::CoreKind;
use crate::platform::service;
use crate::redact::redact;
use parking_lot::Mutex;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub struct CoreManager {
    data_dir: PathBuf,
    cores_dir: PathBuf,
    child: Mutex<Option<Child>>,
    active: Mutex<Option<CoreKind>>,
}

impl CoreManager {
    pub fn new(data_dir: PathBuf) -> Self {
        let cores_dir = data_dir.join("cores");
        let _ = fs::create_dir_all(&cores_dir);
        Self {
            data_dir,
            cores_dir,
            child: Mutex::new(None),
            active: Mutex::new(None),
        }
    }

    pub fn cores_dir(&self) -> &Path {
        &self.cores_dir
    }

    pub fn core_path(&self, kind: CoreKind) -> PathBuf {
        match kind {
            CoreKind::SingBox => self.cores_dir.join(exe_name("sing-box")),
            CoreKind::Mihomo => self.cores_dir.join(exe_name("mihomo")),
        }
    }

    pub fn write_config(&self, kind: CoreKind, input: &BuildInput<'_>) -> AppResult<PathBuf> {
        let text = build_config(kind, input)?;
        let path = match kind {
            CoreKind::SingBox => self.data_dir.join("runtime-sing-box.json"),
            CoreKind::Mihomo => self.data_dir.join("runtime-mihomo.yaml"),
        };
        fs::write(&path, text)?;
        Ok(path)
    }

    pub fn start(&self, kind: CoreKind, input: &BuildInput<'_>) -> AppResult<()> {
        self.stop()?;
        let config = self.write_config(kind, input)?;
        let bin = self.core_path(kind);
        let tun = input.tun;
        if tun {
            // TUN 需要管理员能力：优先走已安装的提权服务，避免每次弹 UAC。
            if bin.exists() {
                let hash = sha256_bytes(&fs::read(&bin)?);
                let core_name = match kind {
                    CoreKind::SingBox => "sing_box",
                    CoreKind::Mihomo => "mihomo",
                };
                match service::start_tun(
                    core_name,
                    &config.to_string_lossy(),
                    &bin.to_string_lossy(),
                    &hash,
                ) {
                    Ok(()) => {
                        *self.active.lock() = Some(kind);
                        return Ok(());
                    }
                    Err(e) => {
                        log::warn!("{}", redact(&format!("service tun failed: {e}")));
                        return Err(AppError::Core(
                            "TUN 需要 hangxian-service。请先在设置中安装提权服务，或改用系统代理。".into(),
                        ));
                    }
                }
            } else {
                return Err(AppError::Core("内核二进制尚未就绪，请先完成校验下载".into()));
            }
        }
        if !bin.exists() {
            // 开发/Linux 验证环境允许只生成配置而不拉起真实内核。
            *self.active.lock() = Some(kind);
            return Ok(());
        }
        let mut cmd = Command::new(&bin);
        match kind {
            CoreKind::SingBox => {
                cmd.args(["run", "-c", &config.to_string_lossy()]);
            }
            CoreKind::Mihomo => {
                cmd.args(["-f", &config.to_string_lossy()]);
            }
        }
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| AppError::Core(format!("启动内核失败: {e}")))?;
        *self.child.lock() = Some(child);
        *self.active.lock() = Some(kind);
        Ok(())
    }

    pub fn stop(&self) -> AppResult<()> {
        let _ = service::stop_tun();
        if let Some(mut child) = self.child.lock().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        *self.active.lock() = None;
        Ok(())
    }

    pub fn active(&self) -> Option<CoreKind> {
        *self.active.lock()
    }
}

fn exe_name(base: &str) -> String {
    #[cfg(windows)]
    {
        format!("{base}.exe")
    }
    #[cfg(not(windows))]
    {
        base.to_string()
    }
}
