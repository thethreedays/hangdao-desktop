//! 单活内核管理：切换前先校验新配置与二进制，再停旧核；崩溃自动回收子进程。

use crate::config::{build_config, BuildInput};
use crate::download::sha256_bytes;
use crate::error::{AppError, AppResult};
use crate::models::CoreKind;
use crate::platform::service;
use crate::redact::redact;
use crate::state::service_data_dir;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const MAX_STDERR_LINES: usize = 64;

pub struct CoreManager {
    data_dir: PathBuf,
    cores_dir: PathBuf,
    child: Mutex<Option<Child>>,
    active: Mutex<Option<CoreKind>>,
    stderr_tail: Arc<Mutex<VecDeque<String>>>,
    #[cfg(windows)]
    job: Mutex<Option<win_job::JobHandle>>,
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
            stderr_tail: Arc::new(Mutex::new(VecDeque::new())),
            #[cfg(windows)]
            job: Mutex::new(None),
        }
    }

    pub fn cores_dir(&self) -> &Path {
        &self.cores_dir
    }

    pub fn core_path(&self, kind: CoreKind) -> PathBuf {
        let name = match kind {
            CoreKind::SingBox => exe_name("sing-box"),
            CoreKind::Mihomo => exe_name("mihomo"),
        };
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        resolve_core_in_dirs(&self.cores_dir, exe_dir.as_deref(), &name)
    }

    pub fn config_path_in(dir: &Path, kind: CoreKind) -> PathBuf {
        match kind {
            CoreKind::SingBox => dir.join("runtime-sing-box.json"),
            CoreKind::Mihomo => dir.join("runtime-mihomo.yaml"),
        }
    }

    pub fn write_config(&self, kind: CoreKind, input: &BuildInput<'_>) -> AppResult<PathBuf> {
        let text = build_config(kind, input)?;
        let path = Self::config_path_in(&self.data_dir, kind);
        fs::write(&path, text)?;
        Ok(path)
    }

    fn stage_for_service(&self, kind: CoreKind, config_text: &str, local_bin: &Path) -> AppResult<(PathBuf, PathBuf)> {
        let svc_root = service_data_dir();
        let svc_cores = svc_root.join("cores");
        fs::create_dir_all(&svc_cores)?;
        let svc_cfg = Self::config_path_in(&svc_root, kind);
        fs::write(&svc_cfg, config_text)?;
        let file_name = local_bin
            .file_name()
            .ok_or_else(|| AppError::Core("内核文件名无效".into()))?;
        let svc_bin = svc_cores.join(file_name);
        if local_bin != svc_bin {
            let need_copy = if svc_bin.exists() {
                sha256_bytes(&fs::read(local_bin)?) != sha256_bytes(&fs::read(&svc_bin)?)
            } else {
                true
            };
            if need_copy {
                fs::copy(local_bin, &svc_bin)?;
            }
        }
        Ok((svc_cfg, svc_bin))
    }

    pub fn start(&self, kind: CoreKind, input: &BuildInput<'_>) -> AppResult<()> {
        // Validate config and binary BEFORE stopping the working core.
        let config_text = build_config(kind, input)?;
        let bin = self.core_path(kind);
        let tun = input.tun;
        if tun {
            if !bin.exists() {
                return Err(AppError::Core("内核二进制尚未就绪，请先完成校验下载".into()));
            }
            let (svc_cfg, svc_bin) = self.stage_for_service(kind, &config_text, &bin)?;
            let hash = sha256_bytes(&fs::read(&svc_bin)?);
            let core_name = match kind {
                CoreKind::SingBox => "sing_box",
                CoreKind::Mihomo => "mihomo",
            };
            self.stop()?;
            match service::start_tun(
                core_name,
                &svc_cfg.to_string_lossy(),
                &svc_bin.to_string_lossy(),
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
        }

        if !bin.exists() {
            return Err(AppError::Core(
                "内核二进制尚未就绪，请先在设置页下载并校验核心".into(),
            ));
        }

        self.stop()?;
        let config = Self::config_path_in(&self.data_dir, kind);
        fs::write(&config, config_text)?;
        self.stderr_tail.lock().clear();

        let mut cmd = Command::new(&bin);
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
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AppError::Core(format!("启动内核失败: {e}")))?;

        if let Some(stderr) = child.stderr.take() {
            let tail = Arc::clone(&self.stderr_tail);
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    let clean = redact(&line);
                    let mut buf = tail.lock();
                    if buf.len() >= MAX_STDERR_LINES {
                        buf.pop_front();
                    }
                    buf.push_back(clean);
                }
            });
        }

        #[cfg(windows)]
        {
            if let Some(job) = win_job::create_kill_on_close_job() {
                job.assign(&child);
                *self.job.lock() = Some(job);
            }
        }

        // Brief liveness check so immediate config/port errors surface cleanly.
        std::thread::sleep(Duration::from_millis(150));
        if let Ok(Some(status)) = child.try_wait() {
            let err_lines: Vec<String> = self.stderr_tail.lock().iter().cloned().collect();
            let detail = if err_lines.is_empty() {
                format!("内核立即退出 ({status})")
            } else {
                format!("内核立即退出 ({status}): {}", err_lines.join(" | "))
            };
            return Err(AppError::Core(detail));
        }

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
        #[cfg(windows)]
        {
            *self.job.lock() = None;
        }
        *self.active.lock() = None;
        self.remove_runtime_configs();
        Ok(())
    }

    pub fn remove_runtime_configs(&self) {
        for kind in [CoreKind::SingBox, CoreKind::Mihomo] {
            let p1 = Self::config_path_in(&self.data_dir, kind);
            let _ = fs::remove_file(p1);
            let p2 = Self::config_path_in(&service_data_dir(), kind);
            let _ = fs::remove_file(p2);
        }
    }

    pub fn is_alive(&self) -> bool {
        let mut child_guard = self.child.lock();
        if let Some(child) = child_guard.as_mut() {
            match child.try_wait() {
                Ok(None) => return true,
                _ => {
                    *child_guard = None;
                    *self.active.lock() = None;
                    return false;
                }
            }
        }
        if self.active.lock().is_some() {
            // Possibly running under elevated hangxian-service.
            return service::query().running;
        }
        false
    }

    pub fn active(&self) -> Option<CoreKind> {
        *self.active.lock()
    }
}

fn resolve_core_in_dirs(cores_dir: &Path, exe_dir: Option<&Path>, name: &str) -> PathBuf {
    let primary = cores_dir.join(name);
    if primary.is_file() {
        return primary;
    }
    if let Some(dir) = exe_dir {
        for candidate in [
            dir.join("cores").join(name),
            dir.join("resources").join("cores").join(name),
            dir.join(name),
        ] {
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    primary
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

#[cfg(test)]
mod tests {
    use super::resolve_core_in_dirs;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn resolves_bundled_core_fallbacks() {
        let data_cores = tempdir().unwrap();
        let exe_root = tempdir().unwrap();
        let portable_cores = exe_root.path().join("cores");
        let nsis_cores = exe_root.path().join("resources").join("cores");
        fs::create_dir_all(&portable_cores).unwrap();
        fs::create_dir_all(&nsis_cores).unwrap();

        let nsis_bin = nsis_cores.join("sing-box.exe");
        fs::write(&nsis_bin, b"nsis").unwrap();
        assert_eq!(
            resolve_core_in_dirs(data_cores.path(), Some(exe_root.path()), "sing-box.exe"),
            nsis_bin
        );

        let portable_bin = portable_cores.join("sing-box.exe");
        fs::write(&portable_bin, b"portable").unwrap();
        assert_eq!(
            resolve_core_in_dirs(data_cores.path(), Some(exe_root.path()), "sing-box.exe"),
            portable_bin
        );

        let primary_bin = data_cores.path().join("sing-box.exe");
        fs::write(&primary_bin, b"primary").unwrap();
        assert_eq!(
            resolve_core_in_dirs(data_cores.path(), Some(exe_root.path()), "sing-box.exe"),
            primary_bin
        );
    }
}

#[cfg(windows)]
mod win_job {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    pub struct JobHandle(HANDLE);
    unsafe impl Send for JobHandle {}

    impl Drop for JobHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    impl JobHandle {
        pub fn assign(&self, child: &Child) {
            unsafe {
                let _ = AssignProcessToJobObject(self.0, child.as_raw_handle());
            }
        }
    }

    pub fn create_kill_on_close_job() -> Option<JobHandle> {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(job);
                return None;
            }
            Some(JobHandle(job))
        }
    }
}
