//! 服务 IPC 协议：仅允许白名单命令，避免把提权通道变成任意执行入口。

use serde::{Deserialize, Serialize};

/// Named Pipe 名称。仅本机、仅当前用户可连接（Windows ACL 在 pipe 模块落地）。
pub const PIPE_NAME: &str = r"\\.\pipe\hangxian-service";

/// 允许的命令白名单。未知命令一律拒绝。
pub const ALLOWED_COMMANDS: &[&str] = &["ping", "status", "start_tun", "stop_tun"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoreKind {
    SingBox,
    Mihomo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequest {
    pub cmd: String,
    #[serde(default)]
    pub core: Option<CoreKind>,
    /// 配置文件绝对路径。服务端会校验必须落在允许的数据目录内。
    #[serde(default)]
    pub config_path: Option<String>,
    /// 内核可执行文件绝对路径，同样必须通过路径校验。
    #[serde(default)]
    pub core_path: Option<String>,
    /// 期望的内核 SHA-256（小写 hex）。启动前强制比对，防止被替换。
    #[serde(default)]
    pub core_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

impl IpcResponse {
    pub fn ok(message: impl Into<String>) -> Self {
        Self {
            ok: true,
            message: message.into(),
            running: None,
            pid: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            running: None,
            pid: None,
        }
    }
}

pub fn is_allowed_command(cmd: &str) -> bool {
    ALLOWED_COMMANDS.contains(&cmd)
}
