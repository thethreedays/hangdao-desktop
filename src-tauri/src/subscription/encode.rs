use crate::error::{AppError, AppResult};
use crate::models::{Node, Protocol};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::json;

/// 将节点编码为分享链接。WireGuard 含私钥，调用方必须先做安全确认。
pub fn encode_share_link(node: &Node) -> AppResult<String> {
    match node.protocol {
        Protocol::Vless => Ok(encode_vless(node)),
        Protocol::Vmess => Ok(encode_vmess(node)),
        Protocol::Trojan => Ok(encode_trojan(node)),
        Protocol::Shadowsocks => Ok(encode_ss(node)),
        Protocol::Hysteria2 => Ok(encode_hy2(node)),
        Protocol::Tuic => Ok(encode_tuic(node)),
        Protocol::Wireguard => Ok(encode_wg(node)),
    }
}

fn frag(name: &str) -> String {
    urlencoding::encode(name).into_owned()
}

fn fmt_host(server: &str) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]")
    } else {
        server.to_string()
    }
}

fn path_with_ed(n: &Node) -> Option<String> {
    let base = n.path.clone().or_else(|| n.max_early_data.map(|_| "/".into()))?;
    if let Some(ed) = n.max_early_data {
        if ed > 0 && !base.contains("ed=") {
            let sep = if base.contains('?') { '&' } else { '?' };
            return Some(format!("{base}{sep}ed={ed}"));
        }
    }
    Some(base)
}

fn encode_vless(n: &Node) -> String {
    let uuid = n.uuid.clone().unwrap_or_default();
    let security = if n.public_key.is_some() {
        "reality"
    } else if n.tls {
        "tls"
    } else {
        "none"
    };
    let mut q = vec![
        format!(
            "encryption={}",
            urlencoding::encode(&n.method.clone().unwrap_or_else(|| "none".into()))
        ),
        format!("security={security}"),
    ];
    if let Some(sni) = &n.sni {
        q.push(format!("sni={}", urlencoding::encode(sni)));
    }
    if let Some(net) = &n.network {
        q.push(format!("type={}", urlencoding::encode(net)));
    }
    if let Some(path) = path_with_ed(n) {
        q.push(format!("path={}", urlencoding::encode(&path)));
    }
    if let Some(host) = &n.host {
        q.push(format!("host={}", urlencoding::encode(host)));
    }
    if let Some(flow) = &n.flow {
        q.push(format!("flow={}", urlencoding::encode(flow)));
    }
    if let Some(alpn) = &n.alpn {
        q.push(format!("alpn={}", urlencoding::encode(alpn)));
    }
    if let Some(fp) = &n.fingerprint {
        q.push(format!("fp={}", urlencoding::encode(fp)));
    }
    if let Some(pbk) = &n.public_key {
        q.push(format!("pbk={}", urlencoding::encode(pbk)));
    }
    if let Some(sid) = &n.short_id {
        q.push(format!("sid={}", urlencoding::encode(sid)));
    }
    if let Some(ech) = &n.ech {
        q.push(format!("ech={}", urlencoding::encode(ech)));
    }
    if n.fragment {
        q.push("fragment=1".to_string());
    }
    if n.skip_cert_verify {
        q.push("allowInsecure=1".to_string());
    }
    format!(
        "vless://{uuid}@{}:{}?{}#{}",
        fmt_host(&n.server),
        n.port,
        q.join("&"),
        frag(&n.name)
    )
}

fn encode_vmess(n: &Node) -> String {
    let mut obj = json!({
        "v": "2",
        "ps": n.name,
        "add": n.server,
        "port": n.port.to_string(),
        "id": n.uuid.clone().unwrap_or_default(),
        "aid": "0",
        "scy": n.method.clone().unwrap_or_else(|| "auto".into()),
        "net": n.network.clone().unwrap_or_else(|| "tcp".into()),
        "type": "none",
        "host": n.host.clone().unwrap_or_default(),
        "path": path_with_ed(n).unwrap_or_default(),
        "tls": if n.tls { "tls" } else { "" },
        "sni": n.sni.clone().unwrap_or_default(),
    });
    if let Some(map) = obj.as_object_mut() {
        if let Some(alpn) = &n.alpn {
            map.insert("alpn".into(), json!(alpn));
        }
        if let Some(fp) = &n.fingerprint {
            map.insert("fp".into(), json!(fp));
        }
    }
    format!("vmess://{}", STANDARD.encode(obj.to_string().as_bytes()))
}

fn encode_trojan(n: &Node) -> String {
    let pass = urlencoding::encode(n.password.as_deref().unwrap_or(""));
    let mut q = Vec::new();
    if let Some(sni) = &n.sni {
        q.push(format!("sni={}", urlencoding::encode(sni)));
    }
    if let Some(net) = &n.network {
        q.push(format!("type={}", urlencoding::encode(net)));
    }
    if let Some(path) = path_with_ed(n) {
        q.push(format!("path={}", urlencoding::encode(&path)));
    }
    if let Some(host) = &n.host {
        q.push(format!("host={}", urlencoding::encode(host)));
    }
    if let Some(alpn) = &n.alpn {
        q.push(format!("alpn={}", urlencoding::encode(alpn)));
    }
    if let Some(fp) = &n.fingerprint {
        q.push(format!("fp={}", urlencoding::encode(fp)));
    }
    if let Some(ech) = &n.ech {
        q.push(format!("ech={}", urlencoding::encode(ech)));
    }
    if n.skip_cert_verify {
        q.push("allowInsecure=1".to_string());
    }
    let qs = if q.is_empty() {
        String::new()
    } else {
        format!("?{}", q.join("&"))
    };
    format!(
        "trojan://{pass}@{}:{}{qs}#{}",
        fmt_host(&n.server),
        n.port,
        frag(&n.name)
    )
}

fn encode_ss(n: &Node) -> String {
    let method = n.method.clone().unwrap_or_else(|| "aes-128-gcm".into());
    let pass = n.password.clone().unwrap_or_default();
    let user = STANDARD.encode(format!("{method}:{pass}").as_bytes());
    format!(
        "ss://{user}@{}:{}#{}",
        fmt_host(&n.server),
        n.port,
        frag(&n.name)
    )
}

fn encode_hy2(n: &Node) -> String {
    let pass = urlencoding::encode(n.password.as_deref().unwrap_or(""));
    let mut q = Vec::new();
    if let Some(sni) = &n.sni {
        q.push(format!("sni={}", urlencoding::encode(sni)));
    }
    if let Some(alpn) = &n.alpn {
        q.push(format!("alpn={}", urlencoding::encode(alpn)));
    }
    if n.skip_cert_verify {
        q.push("insecure=1".to_string());
    }
    let qs = if q.is_empty() {
        String::new()
    } else {
        format!("?{}", q.join("&"))
    };
    format!(
        "hysteria2://{pass}@{}:{}{qs}#{}",
        fmt_host(&n.server),
        n.port,
        frag(&n.name)
    )
}

fn encode_tuic(n: &Node) -> String {
    let uuid = n.uuid.clone().unwrap_or_default();
    let pass = urlencoding::encode(n.password.as_deref().unwrap_or(""));
    let mut q = Vec::new();
    if let Some(sni) = &n.sni {
        q.push(format!("sni={}", urlencoding::encode(sni)));
    }
    if let Some(cc) = &n.congestion {
        q.push(format!("congestion_control={}", urlencoding::encode(cc)));
    }
    if let Some(alpn) = &n.alpn {
        q.push(format!("alpn={}", urlencoding::encode(alpn)));
    }
    if n.skip_cert_verify {
        q.push("allow_insecure=1".to_string());
    }
    let qs = if q.is_empty() {
        String::new()
    } else {
        format!("?{}", q.join("&"))
    };
    format!(
        "tuic://{uuid}:{pass}@{}:{}{qs}#{}",
        fmt_host(&n.server),
        n.port,
        frag(&n.name)
    )
}

fn encode_wg(n: &Node) -> String {
    let pk = urlencoding::encode(n.private_key.as_deref().unwrap_or(""));
    let mut q = Vec::new();
    if let Some(pubk) = &n.public_key {
        q.push(format!("publickey={}", urlencoding::encode(pubk)));
    }
    if let Some(addr) = &n.host {
        q.push(format!("address={}", urlencoding::encode(addr)));
    }
    if let Some(psk) = &n.short_id {
        q.push(format!("presharedkey={}", urlencoding::encode(psk)));
    }
    let qs = if q.is_empty() {
        String::new()
    } else {
        format!("?{}", q.join("&"))
    };
    format!(
        "wireguard://{pk}@{}:{}{qs}#{}",
        fmt_host(&n.server),
        n.port,
        frag(&n.name)
    )
}

/// 二维码/分享前的安全闸门：私钥、链式代理、原始 JSON 不得直接渲染。
pub fn assert_share_allowed(node: &Node, raw_json: bool, chained: bool) -> AppResult<()> {
    if raw_json {
        return Err(AppError::Message("禁止导出原始 JSON 配置".into()));
    }
    if chained {
        return Err(AppError::Message("链式代理节点不可生成分享链接".into()));
    }
    if node.protocol == Protocol::Wireguard
        && node
            .private_key
            .as_ref()
            .map(|s| !s.is_empty())
            .unwrap_or(false)
    {
        return Err(AppError::Message(
            "WireGuard 私钥禁止出现在二维码或分享链接中".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Protocol;

    fn wg() -> Node {
        Node {
            id: "1".into(),
            name: "wg".into(),
            protocol: Protocol::Wireguard,
            server: "wg.example".into(),
            port: 51820,
            uuid: None,
            password: None,
            method: None,
            tls: false,
            sni: None,
            network: None,
            path: None,
            host: None,
            flow: None,
            alpn: None,
            skip_cert_verify: false,
            public_key: Some("pub".into()),
            private_key: Some("priv".into()),
            short_id: None,
            fingerprint: None,
            congestion: None,
            udp: true,
            subscription_id: None,
            pinned: false,
            favorite: false,
            latency_ms: None,
            region: None,
            ech: None,
            fragment: false,
            max_early_data: None,
            early_data_header_name: None,
            service_name: None,
            packet_encoding: None,
        }
    }

    #[test]
    fn blocks_wireguard_private_key_share() {
        assert!(assert_share_allowed(&wg(), false, false).is_err());
        assert!(assert_share_allowed(&wg(), true, false).is_err());
    }
}
