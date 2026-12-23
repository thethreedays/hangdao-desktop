//! 连接诊断与泄漏检查。出口 IP 查询必须由用户手动触发，避免后台泄露行踪。

use crate::dns::is_encrypted_dns;
use crate::error::AppResult;
use crate::models::SecuritySettings;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckItem {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub items: Vec<CheckItem>,
}

pub fn run_local_checks(settings: &SecuritySettings, mixed_listening: bool, clash_ok: bool) -> DiagnosticsReport {
    let dns_ok = settings.dns_servers.iter().all(|s| is_encrypted_dns(s));
    DiagnosticsReport {
        items: vec![
            CheckItem {
                name: "加密 DNS".into(),
                ok: dns_ok,
                detail: if dns_ok {
                    "全部上游为 DoH/DoT".into()
                } else {
                    "存在明文 DNS 上游".into()
                },
            },
            CheckItem {
                name: "FakeIP 默认关闭".into(),
                ok: !settings.fake_ip,
                detail: format!("fake_ip={}", settings.fake_ip),
            },
            CheckItem {
                name: "局域网共享默认关闭".into(),
                ok: !settings.lan_share,
                detail: format!("lan_share={}", settings.lan_share),
            },
            CheckItem {
                name: "混合入站".into(),
                ok: mixed_listening,
                detail: format!("port {}", settings.mixed_port),
            },
            CheckItem {
                name: "Clash API 回环".into(),
                ok: clash_ok,
                detail: format!("127.0.0.1:{}", settings.clash_port),
            },
        ],
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitInfo {
    pub ip: String,
    pub region: String,
}

/// 用户手动触发的出口查询。若本地核心已运行则显式走本地代理，避免泄漏真实 IP。
pub fn lookup_exit_ip(local_proxy_url: Option<&str>) -> AppResult<ExitInfo> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(8));
    if let Some(proxy_url) = local_proxy_url {
        let proxy = reqwest::Proxy::all(proxy_url)
            .map_err(|e| crate::error::AppError::Network(e.to_string()))?;
        builder = builder.proxy(proxy);
    }
    let client = builder
        .build()
        .map_err(|e| crate::error::AppError::Network(e.to_string()))?;
    let text = client
        .get("https://1.1.1.1/cdn-cgi/trace")
        .send()
        .and_then(|r| r.error_for_status())
        .and_then(|r| r.text())
        .map_err(|e| crate::error::AppError::Network(crate::redact::redact(&e.to_string())))?;
    let mut ip = String::new();
    let mut loc = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = v.to_string();
        }
        if let Some(v) = line.strip_prefix("loc=") {
            loc = v.to_string();
        }
    }
    Ok(ExitInfo {
        ip,
        region: loc,
    })
}

pub fn probe_tcp_local(port: u16) -> bool {
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap_or_else(|_| {
        SocketAddr::from(([127, 0, 0, 1], port))
    });
    TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

pub fn dns_leak_hint(settings: &SecuritySettings) -> CheckItem {
    let ok = settings.dns_servers.iter().all(|s| is_encrypted_dns(s)) && !settings.lan_share;
    CheckItem {
        name: "DNS 泄漏防护".into(),
        ok,
        detail: if ok {
            "加密 DNS + 回环监听，降低泄漏面".into()
        } else {
            "请关闭局域网共享并改用 DoH/DoT".into()
        },
    }
}
