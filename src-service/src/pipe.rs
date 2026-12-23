//! 本机 IPC。Windows 使用 Named Pipe + 严格 ACL；其他平台用 Unix socket 便于单元测试。

use crate::protocol::{IpcRequest, IpcResponse};
#[cfg(windows)]
use crate::protocol::PIPE_NAME;
use crate::runtime::ServiceRuntime;
use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub fn serve_loop(runtime: &ServiceRuntime) -> std::io::Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    serve_loop_until(runtime, stop)
}

pub fn serve_loop_until(runtime: &ServiceRuntime, stop: Arc<AtomicBool>) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        windows_pipe::serve(runtime, stop)
    }
    #[cfg(not(windows))]
    {
        unix_sock::serve(runtime, stop)
    }
}

fn handle_line(runtime: &ServiceRuntime, line: &str) -> String {
    match serde_json::from_str::<IpcRequest>(line) {
        Ok(req) => {
            let resp = runtime.handle(req);
            serde_json::to_string(&resp).unwrap_or_else(|_| {
                r#"{"ok":false,"message":"serialize"}"#.to_string()
            })
        }
        Err(_) => serde_json::to_string(&IpcResponse::err("请求 JSON 无效")).unwrap(),
    }
}

#[cfg(not(windows))]
mod unix_sock {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};

    pub const SOCK_PATH: &str = "/tmp/hangxian-service.sock";

    pub fn serve(runtime: &ServiceRuntime, stop: Arc<AtomicBool>) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::remove_file(SOCK_PATH);
        let listener = UnixListener::bind(SOCK_PATH)?;
        let _ = std::fs::set_permissions(SOCK_PATH, std::fs::Permissions::from_mode(0o600));
        listener.set_nonblocking(true)?;
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = handle_stream(runtime, s);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(_) => continue,
            }
        }
        let _ = std::fs::remove_file(SOCK_PATH);
        Ok(())
    }

    fn handle_stream(runtime: &ServiceRuntime, stream: UnixStream) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut writer = stream;
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let resp = handle_line(runtime, line.trim());
        writer.write_all(resp.as_bytes())?;
        writer.write_all(b"\n")?;
        Ok(())
    }
}

#[cfg(windows)]
mod windows_pipe {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_MORE_DATA,
        ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);
    impl Drop for OwnedSecurityDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    /// 仅 SYSTEM、Administrators 与交互用户可读写该管道，拒绝 Everyone。
    /// 若 SDDL 解析失败则返回 Err，绝不退回空 DACL。
    fn security_attrs() -> std::io::Result<(SECURITY_ATTRIBUTES, OwnedSecurityDescriptor)> {
        let sddl = wide("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        Ok((
            SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            },
            OwnedSecurityDescriptor(sd),
        ))
    }

    pub fn serve(runtime: &ServiceRuntime, stop: Arc<AtomicBool>) -> std::io::Result<()> {
        let name = wide(PIPE_NAME);
        while !stop.load(Ordering::Relaxed) {
            let (sa, _sd_guard) = security_attrs()?;
            let handle = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    &sa,
                )
            };
            drop(_sd_guard);
            if handle == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error());
            }
            let connected = unsafe { ConnectNamedPipe(handle, ptr::null_mut()) };
            if connected == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_PIPE_CONNECTED {
                    unsafe { CloseHandle(handle) };
                    continue;
                }
            }
            if !stop.load(Ordering::Relaxed) {
                let _ = talk(runtime, handle);
            }
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
        }
        Ok(())
    }

    fn talk(runtime: &ServiceRuntime, handle: HANDLE) -> std::io::Result<()> {
        const MAX_REQ_BYTES: usize = 128 * 1024;
        let mut collected = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let mut read = 0u32;
            let ok = unsafe {
                ReadFile(
                    handle,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut read,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_MORE_DATA {
                    collected.extend_from_slice(&chunk[..read as usize]);
                    if collected.len() >= MAX_REQ_BYTES {
                        break;
                    }
                    continue;
                }
                if err == ERROR_BROKEN_PIPE && !collected.is_empty() {
                    break;
                }
                return Err(std::io::Error::from_raw_os_error(err as i32));
            }
            if read == 0 {
                break;
            }
            collected.extend_from_slice(&chunk[..read as usize]);
            if collected.contains(&b'\n') || collected.len() >= MAX_REQ_BYTES {
                break;
            }
        }
        let line = String::from_utf8_lossy(&collected);
        let resp = handle_line(runtime, line.trim());
        let bytes = format!("{resp}\n");
        let mut written = 0u32;
        unsafe {
            WriteFile(
                handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                ptr::null_mut(),
            );
        }
        Ok(())
    }
}

pub fn client_roundtrip(payload: &str) -> std::io::Result<String> {
    #[cfg(windows)]
    {
        windows_client(payload)
    }
    #[cfg(not(windows))]
    {
        unix_client(payload)
    }
}

#[cfg(not(windows))]
fn unix_client(payload: &str) -> std::io::Result<String> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(unix_sock::SOCK_PATH)?;
    stream.write_all(payload.as_bytes())?;
    stream.write_all(b"\n")?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line)
}

#[cfg(windows)]
fn windows_client(payload: &str) -> std::io::Result<String> {
    use std::fs::OpenOptions;
    let mut f = OpenOptions::new().read(true).write(true).open(PIPE_NAME)?;
    f.write_all(payload.as_bytes())?;
    f.write_all(b"\n")?;
    let mut reader = BufReader::new(f);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line)
}
