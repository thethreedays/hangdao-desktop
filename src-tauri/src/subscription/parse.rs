use crate::error::{AppError, AppResult};
use crate::models::{Node, Protocol};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;
use url::Url;
use uuid::Uuid;

pub fn parse_any(input: &str) -> AppResult<Vec<Node>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(vec![]);
    }
    if trimmed.starts_with('{') {
        return parse_singbox_json(trimmed);
    }
    if looks_like_clash_yaml(trimmed) {
        return parse_clash_yaml(trimmed);
    }
    let decoded = super::decode::decode_subscription_body(trimmed);
    let mut nodes = Vec::new();
    for line in decoded.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(n) = parse_share_link(line) {
            nodes.push(n);
        }
    }
    if nodes.is_empty() {
        return Err(AppError::Parse("未识别到可用节点".into()));
    }
    Ok(nodes)
}

fn looks_like_clash_yaml(s: &str) -> bool {
    s.contains("proxies:") || s.contains("proxy-groups:")
}

pub fn parse_share_link(link: &str) -> AppResult<Node> {
    let link = link.trim();
    if let Some(rest) = link.strip_prefix("vless://") {
        return parse_vless(rest);
    }
    if let Some(rest) = link.strip_prefix("vmess://") {
        return parse_vmess(rest);
    }
    if let Some(rest) = link.strip_prefix("trojan://") {
        return parse_trojan(rest);
    }
    if let Some(rest) = link.strip_prefix("ss://") {
        return parse_ss(rest);
    }
    if let Some(rest) = link.strip_prefix("hysteria2://").or_else(|| link.strip_prefix("hy2://")) {
        return parse_hy2(rest);
    }
    if let Some(rest) = link.strip_prefix("tuic://") {
        return parse_tuic(rest);
    }
    if let Some(rest) = link.strip_prefix("wireguard://").or_else(|| link.strip_prefix("wg://")) {
        return parse_wg(rest);
    }
    Err(AppError::Parse(format!("不支持的分享链接: {}", scheme_of(link))))
}

fn scheme_of(link: &str) -> &str {
    link.split("://").next().unwrap_or("unknown")
}

fn b64_decode(s: &str) -> AppResult<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .map_err(|_| AppError::Parse("Base64 解码失败".into()))
}

fn split_name(rest: &str) -> (&str, String) {
    if let Some((a, b)) = rest.split_once('#') {
        (a, urlencoding::decode(b).unwrap_or_else(|_| b.into()).into_owned())
    } else {
        (rest, String::new())
    }
}

fn query_map(url: &Url) -> std::collections::HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn new_id() -> String {
    Uuid::new_v4().to_string()
}

fn parse_vless(rest: &str) -> AppResult<Node> {
    let (body, name) = split_name(rest);
    let url = Url::parse(&format!("vless://{body}")).map_err(|e| AppError::Parse(e.to_string()))?;
    let uuid = url.username().to_string();
    let host = url.host_str().ok_or_else(|| AppError::Parse("vless 缺少主机".into()))?;
    let port = url.port().unwrap_or(443);
    let q = query_map(&url);
    let security = q.get("security").cloned().unwrap_or_default();
    Ok(Node {
        id: new_id(),
        name: if name.is_empty() { host.to_string() } else { name },
        protocol: Protocol::Vless,
        server: host.to_string(),
        port,
        uuid: Some(uuid),
        password: None,
        method: q.get("encryption").cloned(),
        tls: security == "tls" || security == "reality",
        sni: q.get("sni").cloned().or_else(|| q.get("peer").cloned()),
        network: q.get("type").cloned(),
        path: q.get("path").cloned(),
        host: q.get("host").cloned(),
        flow: q.get("flow").cloned(),
        alpn: q.get("alpn").cloned(),
        skip_cert_verify: q.get("allowInsecure").map(|v| v == "1" || v == "true").unwrap_or(false),
        public_key: q.get("pbk").cloned(),
        private_key: None,
        short_id: q.get("sid").cloned(),
        fingerprint: q.get("fp").cloned(),
        congestion: None,
        udp: true,
        subscription_id: None,
        pinned: false,
        favorite: false,
        latency_ms: None,
        region: None,
    })
}

fn parse_vmess(rest: &str) -> AppResult<Node> {
    let json_bytes = b64_decode(rest.split('#').next().unwrap_or(rest))?;
    let v: Value = serde_json::from_slice(&json_bytes)?;
    let host = v.get("add").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let port = v
        .get("port")
        .and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(443) as u16;
    let name = v.get("ps").and_then(|x| x.as_str()).unwrap_or(&host).to_string();
    let tls = matches!(v.get("tls").and_then(|x| x.as_str()), Some("tls") | Some("reality"));
    Ok(Node {
        id: new_id(),
        name,
        protocol: Protocol::Vmess,
        server: host,
        port,
        uuid: v.get("id").and_then(|x| x.as_str()).map(|s| s.to_string()),
        password: None,
        method: v.get("scy").and_then(|x| x.as_str()).map(|s| s.to_string()).or(Some("auto".into())),
        tls,
        sni: v.get("sni").and_then(|x| x.as_str()).map(|s| s.to_string()),
        network: v.get("net").and_then(|x| x.as_str()).map(|s| s.to_string()),
        path: v.get("path").and_then(|x| x.as_str()).map(|s| s.to_string()),
        host: v.get("host").and_then(|x| x.as_str()).map(|s| s.to_string()),
        flow: None,
        alpn: v.get("alpn").and_then(|x| x.as_str()).map(|s| s.to_string()),
        skip_cert_verify: false,
        public_key: None,
        private_key: None,
        short_id: None,
        fingerprint: None,
        congestion: None,
        udp: true,
        subscription_id: None,
        pinned: false,
        favorite: false,
        latency_ms: None,
        region: None,
    })
}

fn parse_trojan(rest: &str) -> AppResult<Node> {
    let (body, name) = split_name(rest);
    let url = Url::parse(&format!("trojan://{body}")).map_err(|e| AppError::Parse(e.to_string()))?;
    let password = urlencoding::decode(url.username())
        .unwrap_or_else(|_| url.username().into())
        .into_owned();
    let host = url.host_str().ok_or_else(|| AppError::Parse("trojan 缺少主机".into()))?;
    let q = query_map(&url);
    Ok(Node {
        id: new_id(),
        name: if name.is_empty() { host.to_string() } else { name },
        protocol: Protocol::Trojan,
        server: host.to_string(),
        port: url.port().unwrap_or(443),
        uuid: None,
        password: Some(password),
        method: None,
        tls: true,
        sni: q.get("sni").cloned().or_else(|| q.get("peer").cloned()),
        network: q.get("type").cloned(),
        path: q.get("path").cloned(),
        host: q.get("host").cloned(),
        flow: None,
        alpn: q.get("alpn").cloned(),
        skip_cert_verify: q.get("allowInsecure").map(|v| v == "1").unwrap_or(false),
        public_key: None,
        private_key: None,
        short_id: None,
        fingerprint: None,
        congestion: None,
        udp: true,
        subscription_id: None,
        pinned: false,
        favorite: false,
        latency_ms: None,
        region: None,
    })
}

fn parse_ss(rest: &str) -> AppResult<Node> {
    let (body, name) = split_name(rest);
    // SIP002: base64(method:password)@host:port  或 legacy 整段 base64
    if let Some((userinfo, hostport)) = body.split_once('@') {
        let decoded = if userinfo.contains(':') {
            userinfo.to_string()
        } else {
            String::from_utf8(b64_decode(userinfo)?).map_err(|_| AppError::Parse("ss 用户信息无效".into()))?
        };
        let (method, password) = decoded
            .split_once(':')
            .ok_or_else(|| AppError::Parse("ss 缺少 method:password".into()))?;
        let (host, port) = split_host_port(hostport)?;
        return Ok(ss_node(name, host, port, method, password));
    }
    let decoded = String::from_utf8(b64_decode(body)?).map_err(|_| AppError::Parse("ss 解码失败".into()))?;
    // method:password@host:port
    let (left, hostport) = decoded
        .rsplit_once('@')
        .ok_or_else(|| AppError::Parse("ss legacy 格式无效".into()))?;
    let (method, password) = left
        .split_once(':')
        .ok_or_else(|| AppError::Parse("ss 缺少 method".into()))?;
    let (host, port) = split_host_port(hostport)?;
    Ok(ss_node(name, host, port, method, password))
}

fn ss_node(name: String, host: String, port: u16, method: &str, password: &str) -> Node {
    Node {
        id: new_id(),
        name: if name.is_empty() { host.clone() } else { name },
        protocol: Protocol::Shadowsocks,
        server: host,
        port,
        uuid: None,
        password: Some(password.to_string()),
        method: Some(method.to_string()),
        tls: false,
        sni: None,
        network: None,
        path: None,
        host: None,
        flow: None,
        alpn: None,
        skip_cert_verify: false,
        public_key: None,
        private_key: None,
        short_id: None,
        fingerprint: None,
        congestion: None,
        udp: true,
        subscription_id: None,
        pinned: false,
        favorite: false,
        latency_ms: None,
        region: None,
    }
}

fn split_host_port(s: &str) -> AppResult<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .ok_or_else(|| AppError::Parse("IPv6 主机格式无效".into()))?;
        return Ok((host.to_string(), port.parse().map_err(|_| AppError::Parse("端口无效".into()))?));
    }
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| AppError::Parse("缺少端口".into()))?;
    Ok((
        host.to_string(),
        port.parse().map_err(|_| AppError::Parse("端口无效".into()))?,
    ))
}

fn parse_hy2(rest: &str) -> AppResult<Node> {
    let (body, name) = split_name(rest);
    let url = Url::parse(&format!("hysteria2://{body}")).map_err(|e| AppError::Parse(e.to_string()))?;
    let password = urlencoding::decode(url.username())
        .unwrap_or_else(|_| url.username().into())
        .into_owned();
    let host = url.host_str().ok_or_else(|| AppError::Parse("hy2 缺少主机".into()))?;
    let q = query_map(&url);
    Ok(Node {
        id: new_id(),
        name: if name.is_empty() { host.to_string() } else { name },
        protocol: Protocol::Hysteria2,
        server: host.to_string(),
        port: url.port().unwrap_or(443),
        uuid: None,
        password: Some(password),
        method: None,
        tls: true,
        sni: q.get("sni").cloned(),
        network: None,
        path: None,
        host: None,
        flow: None,
        alpn: q.get("alpn").cloned(),
        skip_cert_verify: q.get("insecure").map(|v| v == "1").unwrap_or(false),
        public_key: None,
        private_key: None,
        short_id: None,
        fingerprint: None,
        congestion: None,
        udp: true,
        subscription_id: None,
        pinned: false,
        favorite: false,
        latency_ms: None,
        region: None,
    })
}

fn parse_tuic(rest: &str) -> AppResult<Node> {
    let (body, name) = split_name(rest);
    let url = Url::parse(&format!("tuic://{body}")).map_err(|e| AppError::Parse(e.to_string()))?;
    let uuid = url.username().to_string();
    let password = url.password().map(|p| {
        urlencoding::decode(p)
            .unwrap_or_else(|_| p.into())
            .into_owned()
    });
    let host = url.host_str().ok_or_else(|| AppError::Parse("tuic 缺少主机".into()))?;
    let q = query_map(&url);
    Ok(Node {
        id: new_id(),
        name: if name.is_empty() { host.to_string() } else { name },
        protocol: Protocol::Tuic,
        server: host.to_string(),
        port: url.port().unwrap_or(443),
        uuid: Some(uuid),
        password,
        method: None,
        tls: true,
        sni: q.get("sni").cloned(),
        network: None,
        path: None,
        host: None,
        flow: None,
        alpn: q.get("alpn").cloned(),
        skip_cert_verify: false,
        public_key: None,
        private_key: None,
        short_id: None,
        fingerprint: None,
        congestion: q.get("congestion_control").cloned(),
        udp: true,
        subscription_id: None,
        pinned: false,
        favorite: false,
        latency_ms: None,
        region: None,
    })
}

fn parse_wg(rest: &str) -> AppResult<Node> {
    let (body, name) = split_name(rest);
    let url = Url::parse(&format!("wireguard://{body}")).map_err(|e| AppError::Parse(e.to_string()))?;
    let private_key = urlencoding::decode(url.username())
        .unwrap_or_else(|_| url.username().into())
        .into_owned();
    let host = url.host_str().ok_or_else(|| AppError::Parse("wireguard 缺少主机".into()))?;
    let q = query_map(&url);
    Ok(Node {
        id: new_id(),
        name: if name.is_empty() { host.to_string() } else { name },
        protocol: Protocol::Wireguard,
        server: host.to_string(),
        port: url.port().unwrap_or(51820),
        uuid: None,
        password: None,
        method: None,
        tls: false,
        sni: None,
        network: None,
        path: None,
        host: q.get("address").cloned(),
        flow: None,
        alpn: None,
        skip_cert_verify: false,
        public_key: q.get("publickey").cloned().or_else(|| q.get("publicKey").cloned()),
        private_key: Some(private_key),
        short_id: q.get("presharedkey").cloned(),
        fingerprint: None,
        congestion: None,
        udp: true,
        subscription_id: None,
        pinned: false,
        favorite: false,
        latency_ms: None,
        region: None,
    })
}

pub fn parse_clash_yaml(yaml: &str) -> AppResult<Vec<Node>> {
    let v: serde_yaml::Value = serde_yaml::from_str(yaml).map_err(|e| AppError::Parse(e.to_string()))?;
    let proxies = v
        .get("proxies")
        .and_then(|p| p.as_sequence())
        .ok_or_else(|| AppError::Parse("Clash YAML 缺少 proxies".into()))?;
    let mut nodes = Vec::new();
    for p in proxies {
        if let Some(n) = clash_proxy_to_node(p) {
            nodes.push(n);
        }
    }
    Ok(nodes)
}

fn yaml_str(v: &serde_yaml::Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| {
        x.as_str()
            .map(|s| s.to_string())
            .or_else(|| x.as_u64().map(|n| n.to_string()))
            .or_else(|| x.as_i64().map(|n| n.to_string()))
    })
}

fn clash_proxy_to_node(p: &serde_yaml::Value) -> Option<Node> {
    let typ = yaml_str(p, "type")?.to_ascii_lowercase();
    let protocol = match typ.as_str() {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "ss" | "shadowsocks" => Protocol::Shadowsocks,
        "hysteria2" | "hy2" => Protocol::Hysteria2,
        "tuic" => Protocol::Tuic,
        "wireguard" | "wg" => Protocol::Wireguard,
        _ => return None,
    };
    let server = yaml_str(p, "server")?;
    let port = yaml_str(p, "port")?.parse().ok()?;
    let name = yaml_str(p, "name").unwrap_or_else(|| server.clone());
    Some(Node {
        id: new_id(),
        name,
        protocol,
        server,
        port,
        uuid: yaml_str(p, "uuid"),
        password: yaml_str(p, "password").or_else(|| yaml_str(p, "auth-str")),
        method: yaml_str(p, "cipher").or_else(|| yaml_str(p, "method")),
        tls: p.get("tls").and_then(|x| x.as_bool()).unwrap_or(protocol != Protocol::Shadowsocks),
        sni: yaml_str(p, "sni").or_else(|| yaml_str(p, "servername")),
        network: yaml_str(p, "network"),
        path: p
            .get("ws-opts")
            .and_then(|w| yaml_str(w, "path"))
            .or_else(|| yaml_str(p, "path")),
        host: p
            .get("ws-opts")
            .and_then(|w| w.get("headers"))
            .and_then(|h| yaml_str(h, "Host")),
        flow: yaml_str(p, "flow"),
        alpn: None,
        skip_cert_verify: p.get("skip-cert-verify").and_then(|x| x.as_bool()).unwrap_or(false),
        public_key: yaml_str(p, "public-key"),
        private_key: yaml_str(p, "private-key"),
        short_id: yaml_str(p, "short-id"),
        fingerprint: yaml_str(p, "client-fingerprint"),
        congestion: yaml_str(p, "congestion-controller"),
        udp: p.get("udp").and_then(|x| x.as_bool()).unwrap_or(true),
        subscription_id: None,
        pinned: false,
        favorite: false,
        latency_ms: None,
        region: None,
    })
}

pub fn parse_singbox_json(json: &str) -> AppResult<Vec<Node>> {
    let v: Value = serde_json::from_str(json)?;
    let outbounds = v
        .get("outbounds")
        .and_then(|o| o.as_array())
        .ok_or_else(|| AppError::Parse("sing-box JSON 缺少 outbounds".into()))?;
    let mut nodes = Vec::new();
    for o in outbounds {
        if let Some(n) = singbox_outbound_to_node(o) {
            nodes.push(n);
        }
    }
    Ok(nodes)
}

fn json_str(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| {
        x.as_str()
            .map(|s| s.to_string())
            .or_else(|| x.as_u64().map(|n| n.to_string()))
    })
}

fn singbox_outbound_to_node(o: &Value) -> Option<Node> {
    let typ = json_str(o, "type")?.to_ascii_lowercase();
    let protocol = match typ.as_str() {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "shadowsocks" => Protocol::Shadowsocks,
        "hysteria2" => Protocol::Hysteria2,
        "tuic" => Protocol::Tuic,
        "wireguard" => Protocol::Wireguard,
        _ => return None,
    };
    let server = json_str(o, "server")?;
    let port = o.get("server_port").and_then(|x| x.as_u64()).unwrap_or(443) as u16;
    let name = json_str(o, "tag").unwrap_or_else(|| server.clone());
    let tls_obj = o.get("tls");
    Some(Node {
        id: new_id(),
        name,
        protocol,
        server,
        port,
        uuid: json_str(o, "uuid"),
        password: json_str(o, "password"),
        method: json_str(o, "method"),
        tls: tls_obj.and_then(|t| t.get("enabled")).and_then(|x| x.as_bool()).unwrap_or(false),
        sni: tls_obj.and_then(|t| json_str(t, "server_name")),
        network: o.get("transport").and_then(|t| json_str(t, "type")),
        path: o.get("transport").and_then(|t| json_str(t, "path")),
        host: None,
        flow: json_str(o, "flow"),
        alpn: None,
        skip_cert_verify: tls_obj
            .and_then(|t| t.get("insecure"))
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
        public_key: None,
        private_key: json_str(o, "private_key"),
        short_id: None,
        fingerprint: None,
        congestion: json_str(o, "congestion_control"),
        udp: true,
        subscription_id: None,
        pinned: false,
        favorite: false,
        latency_ms: None,
        region: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subscription::encode::encode_share_link;

    #[test]
    fn parse_vless_roundtrip() {
        let link = "vless://11111111-1111-1111-1111-111111111111@example.com:443?encryption=none&security=tls&sni=example.com&type=ws&path=%2Fws#HK-01";
        let n = parse_share_link(link).unwrap();
        assert_eq!(n.protocol, Protocol::Vless);
        assert_eq!(n.server, "example.com");
        assert_eq!(n.port, 443);
        let encoded = encode_share_link(&n).unwrap();
        let n2 = parse_share_link(&encoded).unwrap();
        assert_eq!(n.uuid, n2.uuid);
        assert_eq!(n.server, n2.server);
        assert_eq!(n.path, n2.path);
    }

    #[test]
    fn parse_vmess_roundtrip() {
        let json = r#"{"v":"2","ps":"JP","add":"jp.example","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"ws","type":"none","host":"jp.example","path":"/ray","tls":"tls","sni":"jp.example"}"#;
        let link = format!("vmess://{}", STANDARD.encode(json.as_bytes()));
        let n = parse_share_link(&link).unwrap();
        assert_eq!(n.name, "JP");
        let encoded = encode_share_link(&n).unwrap();
        let n2 = parse_share_link(&encoded).unwrap();
        assert_eq!(n.uuid, n2.uuid);
        assert_eq!(n.server, n2.server);
        assert_eq!(n.path, n2.path);
    }

    #[test]
    fn parse_trojan_ss_hy2_tuic_roundtrip() {
        let trojan = parse_share_link("trojan://secret@t.example:443?sni=t.example#TR").unwrap();
        let t2 = parse_share_link(&encode_share_link(&trojan).unwrap()).unwrap();
        assert_eq!(trojan.password, t2.password);

        let ss = parse_share_link("ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@ss.example:8388#SS").unwrap();
        assert_eq!(ss.method.as_deref(), Some("aes-128-gcm"));
        let ss2 = parse_share_link(&encode_share_link(&ss).unwrap()).unwrap();
        assert_eq!(ss.password, ss2.password);
        assert_eq!(ss.method, ss2.method);

        let hy = parse_share_link("hysteria2://hy-pass@hy.example:443?sni=hy.example#HY").unwrap();
        let hy2 = parse_share_link(&encode_share_link(&hy).unwrap()).unwrap();
        assert_eq!(hy.password, hy2.password);

        let tuic = parse_share_link(
            "tuic://11111111-1111-1111-1111-111111111111:tuic-pass@tu.example:443?congestion_control=bbr&alpn=h3&sni=tu.example#TU",
        )
        .unwrap();
        let tu2 = parse_share_link(&encode_share_link(&tuic).unwrap()).unwrap();
        assert_eq!(tuic.uuid, tu2.uuid);
        assert_eq!(tuic.password, tu2.password);
    }

    #[test]
    fn parse_clash_and_singbox() {
        let yaml = r#"
proxies:
  - name: n1
    type: trojan
    server: a.example
    port: 443
    password: p
    sni: a.example
"#;
        let nodes = parse_clash_yaml(yaml).unwrap();
        assert_eq!(nodes.len(), 1);
        let json = r#"{"outbounds":[{"type":"vless","tag":"n2","server":"b.example","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","tls":{"enabled":true,"server_name":"b.example"}}]}"#;
        let nodes = parse_singbox_json(json).unwrap();
        assert_eq!(nodes[0].protocol, Protocol::Vless);
    }
}
