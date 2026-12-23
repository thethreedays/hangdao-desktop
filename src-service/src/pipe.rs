//! 本机 IPC。Windows 使用 Named Pipe + 严格 ACL；其他平台用 Unix socket 便于单元测试。

use crate::protocol::{IpcRequest, IpcResponse};
#[cfg(windows)]
use crate::protocol::PIPE_NAME;
use crate::runtime::ServiceRuntime;
use std::io::{BufRead, BufReader, Write};

pub fn serve_loop(runtime: &ServiceRuntime) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        windows_pipe::serve(runtime)
    }
    #[cfg(not(windows))]
    {
        unix_sock::serve(runtime)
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

    pub fn serve(runtime: &ServiceRuntime) -> std::io::Result<()> {
        let _ = std::fs::remove_file(SOCK_PATH);
        let listener = UnixListener::bind(SOCK_PATH)?;
        for stream in listener.incoming() {
            match stream {
                Ok(s) => {
                    let _ = handle_stream(runtime, s);
                }
                Err(_) => continue,
            }
        }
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
        CloseHandle, GetLastError, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// 仅 SYSTEM、Administrators 与交互用户可读写该管道，拒绝 Everyone。
    fn security_attrs() -> SECURITY_ATTRIBUTES {
        let sddl = wide("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            );
        }
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        }
    }

    pub fn serve(runtime: &ServiceRuntime) -> std::io::Result<()> {
        let name = wide(PIPE_NAME);
        loop {
            let sa = security_attrs();
            let handle = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    1,
                    64 * 1024,
                    64 * 1024,
                    0,
                    &sa,
                )
            };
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
            let _ = talk(runtime, handle);
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
        }
    }

    fn talk(runtime: &ServiceRuntime, handle: HANDLE) -> std::io::Result<()> {
        let mut buf = vec![0u8; 64 * 1024];
        let mut read = 0u32;
        let ok = unsafe {
            ReadFile(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let line = String::from_utf8_lossy(&buf[..read as usize]);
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
