use crate::error::{AppError, AppResult};
use crate::models::{Node, Protocol};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;
use url::Url;
use uuid::Uuid;

pub fn parse_any(input: &str) -> AppResult<Vec<Node>> {
    let (nodes, skipped) = parse_any_with_stats(input)?;
    if skipped > 0 {
        log::warn!("订阅解析跳过 {skipped} 条无效节点");
    }
    Ok(nodes)
}

pub fn parse_any_with_stats(input: &str) -> AppResult<(Vec<Node>, usize)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok((vec![], 0));
    }
    if trimmed.starts_with('{') {
        return Ok((parse_singbox_json(trimmed)?, 0));
    }
    if looks_like_clash_yaml(trimmed) {
        return Ok((parse_clash_yaml(trimmed)?, 0));
    }
    let decoded = super::decode::decode_subscription_body(trimmed);
    let dec_trimmed = decoded.trim();
    if dec_trimmed.starts_with('{') {
        return Ok((parse_singbox_json(dec_trimmed)?, 0));
    }
    if looks_like_clash_yaml(dec_trimmed) {
        return Ok((parse_clash_yaml(dec_trimmed)?, 0));
    }
    let mut nodes = Vec::new();
    let mut skipped = 0usize;
    for line in decoded.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_share_link(line) {
            Ok(n) => nodes.push(n),
            Err(_) => skipped += 1,
        }
    }
    if nodes.is_empty() {
        return Err(AppError::Parse("未识别到可用节点".into()));
    }
    Ok((nodes, skipped))
}

fn looks_like_clash_yaml(s: &str) -> bool {
    s.lines().any(|line| {
        let t = line.trim_start();
        if t.starts_with('#') {
            return false;
        }
        let indent = line.len() - t.len();
        indent == 0 && (t.starts_with("proxies:") || t.starts_with("proxy-groups:"))
    })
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
    if let Some(rest) = link
        .strip_prefix("hysteria2://")
        .or_else(|| link.strip_prefix("hy2://"))
    {
        return parse_hy2(rest);
    }
    if let Some(rest) = link.strip_prefix("tuic://") {
        return parse_tuic(rest);
    }
    if let Some(rest) = link
        .strip_prefix("wireguard://")
        .or_else(|| link.strip_prefix("wg://"))
    {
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
        (
            a,
            urlencoding::decode(b)
                .unwrap_or_else(|_| b.into())
                .into_owned(),
        )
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

fn strip_ipv6_brackets(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.and_then(|v| {
        let t = v.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

fn parse_bool_flag(v: Option<&String>) -> bool {
    v.map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn split_ws_early_data(
    raw_path: Option<String>,
) -> (Option<String>, Option<u32>, Option<String>) {
    let Some(path) = raw_path else {
        return (None, None, None);
    };
    let Some((base, query)) = path.split_once('?') else {
        return (Some(path), None, None);
    };
    let mut kept = Vec::new();
    let mut ed: Option<u32> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("ed") {
                if let Ok(n) = v.parse::<u32>() {
                    if n > 0 {
                        ed = Some(n.clamp(1, 4096));
                        continue;
                    }
                }
            }
        }
        kept.push(pair);
    }
    if let Some(max_ed) = ed {
        let clean_path = if kept.is_empty() {
            if base.is_empty() {
                "/".to_string()
            } else {
                base.to_string()
            }
        } else {
            format!("{base}?{}", kept.join("&"))
        };
        (
            Some(clean_path),
            Some(max_ed),
            Some("Sec-WebSocket-Protocol".to_string()),
        )
    } else {
        (Some(path), None, None)
    }
}

fn default_node(name: String, protocol: Protocol, server: String, port: u16) -> Node {
    let final_name = if name.is_empty() {
        server.clone()
    } else {
        name
    };
    Node {
        id: new_id(),
        name: final_name,
        protocol,
        server,
        port,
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
        ech: None,
        fragment: false,
        max_early_data: None,
        early_data_header_name: None,
        service_name: None,
        packet_encoding: None,
    }
}

fn parse_vless(rest: &str) -> AppResult<Node> {
    let (body, name) = split_name(rest);
    let url = Url::parse(&format!("vless://{body}")).map_err(|e| AppError::Parse(e.to_string()))?;
    let uuid = url.username().to_string();
    let raw_host = url
        .host_str()
        .ok_or_else(|| AppError::Parse("vless 缺少主机".into()))?;
    let server = strip_ipv6_brackets(raw_host);
    let port = url.port().unwrap_or(443);
    let q = query_map(&url);
    let security = q.get("security").cloned().unwrap_or_default().to_ascii_lowercase();
    let network = non_empty(q.get("type").cloned()).map(|s| s.to_ascii_lowercase());
    let raw_path = non_empty(q.get("path").cloned());
    let (path, max_early_data, early_data_header_name) = if network.as_deref() == Some("ws") {
        split_ws_early_data(raw_path)
    } else {
        (raw_path, None, None)
    };
    let mut host = non_empty(q.get("host").cloned());
    let mut sni = non_empty(q.get("sni").cloned().or_else(|| q.get("peer").cloned()));
    if matches!(network.as_deref(), Some("ws") | Some("httpupgrade")) {
        if sni.is_none() {
            sni = host.clone();
        }
        if host.is_none() {
            host = sni.clone();
        }
    }
    let mut node = default_node(name, Protocol::Vless, server, port);
    node.uuid = Some(uuid);
    node.method = non_empty(q.get("encryption").cloned());
    node.tls = security == "tls" || security == "reality";
    node.sni = sni;
    node.network = network;
    node.path = path;
    node.host = host;
    node.flow = non_empty(q.get("flow").cloned());
    node.alpn = non_empty(q.get("alpn").cloned());
    node.skip_cert_verify =
        parse_bool_flag(q.get("allowInsecure").or_else(|| q.get("insecure")));
    node.public_key = non_empty(q.get("pbk").cloned());
    node.short_id = non_empty(q.get("sid").cloned());
    node.fingerprint = non_empty(q.get("fp").cloned());
    node.ech = non_empty(q.get("ech").cloned());
    node.fragment = parse_bool_flag(q.get("fragment").or_else(|| q.get("frag")));
    node.max_early_data = max_early_data;
    node.early_data_header_name = early_data_header_name;
    node.service_name = non_empty(
        q.get("serviceName")
            .cloned()
            .or_else(|| q.get("service_name").cloned()),
    );
    node.packet_encoding = non_empty(
        q.get("packetEncoding")
            .cloned()
            .or_else(|| q.get("packet_encoding").cloned()),
    );
    Ok(node)
}

fn parse_vmess(rest: &str) -> AppResult<Node> {
    let (body, frag_name) = split_name(rest);
    let json_bytes = b64_decode(body)?;
    let v: Value = serde_json::from_slice(&json_bytes)?;
    let host_addr = strip_ipv6_brackets(v.get("add").and_then(|x| x.as_str()).unwrap_or(""));
    let port = v
        .get("port")
        .and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(443) as u16;
    let name = non_empty(v.get("ps").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .unwrap_or(frag_name);
    let tls = matches!(
        v.get("tls").and_then(|x| x.as_str()),
        Some("tls") | Some("reality")
    );
    let network = non_empty(v.get("net").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .map(|s| s.to_ascii_lowercase());
    let raw_path = non_empty(v.get("path").and_then(|x| x.as_str()).map(|s| s.to_string()));
    let (path, max_early_data, early_data_header_name) = if network.as_deref() == Some("ws") {
        split_ws_early_data(raw_path)
    } else {
        (raw_path, None, None)
    };
    let mut host = non_empty(v.get("host").and_then(|x| x.as_str()).map(|s| s.to_string()));
    let mut sni = non_empty(v.get("sni").and_then(|x| x.as_str()).map(|s| s.to_string()));
    if matches!(network.as_deref(), Some("ws") | Some("httpupgrade")) {
        if sni.is_none() {
            sni = host.clone();
        }
        if host.is_none() {
            host = sni.clone();
        }
    }
    let mut node = default_node(name, Protocol::Vmess, host_addr, port);
    node.uuid = non_empty(v.get("id").and_then(|x| x.as_str()).map(|s| s.to_string()));
    node.method = non_empty(v.get("scy").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .or_else(|| Some("auto".into()));
    node.tls = tls;
    node.sni = sni;
    node.network = network;
    node.path = path;
    node.host = host;
    node.alpn = non_empty(v.get("alpn").and_then(|x| x.as_str()).map(|s| s.to_string()));
    node.fingerprint = non_empty(v.get("fp").and_then(|x| x.as_str()).map(|s| s.to_string()));
    node.skip_cert_verify = v
        .get("allowInsecure")
        .or_else(|| v.get("insecure"))
        .map(|x| x.as_bool().unwrap_or_else(|| x.as_i64() == Some(1)))
        .unwrap_or(false);
    node.ech = non_empty(v.get("ech").and_then(|x| x.as_str()).map(|s| s.to_string()));
    node.max_early_data = max_early_data;
    node.early_data_header_name = early_data_header_name;
    Ok(node)
}

fn parse_trojan(rest: &str) -> AppResult<Node> {
    let (body, name) = split_name(rest);
    let url = Url::parse(&format!("trojan://{body}")).map_err(|e| AppError::Parse(e.to_string()))?;
    let password = urlencoding::decode(url.username())
        .unwrap_or_else(|_| url.username().into())
        .into_owned();
    let raw_host = url
        .host_str()
        .ok_or_else(|| AppError::Parse("trojan 缺少主机".into()))?;
    let server = strip_ipv6_brackets(raw_host);
    let q = query_map(&url);
    let network = non_empty(q.get("type").cloned()).map(|s| s.to_ascii_lowercase());
    let raw_path = non_empty(q.get("path").cloned());
    let (path, max_early_data, early_data_header_name) = if network.as_deref() == Some("ws") {
        split_ws_early_data(raw_path)
    } else {
        (raw_path, None, None)
    };
    let mut host = non_empty(q.get("host").cloned());
    let mut sni = non_empty(q.get("sni").cloned().or_else(|| q.get("peer").cloned()));
    if matches!(network.as_deref(), Some("ws") | Some("httpupgrade")) {
        if sni.is_none() {
            sni = host.clone();
        }
        if host.is_none() {
            host = sni.clone();
        }
    }
    let mut node = default_node(name, Protocol::Trojan, server, url.port().unwrap_or(443));
    node.password = Some(password);
    node.tls = true;
    node.sni = sni;
    node.network = network;
    node.path = path;
    node.host = host;
    node.alpn = non_empty(q.get("alpn").cloned());
    node.skip_cert_verify =
        parse_bool_flag(q.get("allowInsecure").or_else(|| q.get("insecure")));
    node.fingerprint = non_empty(q.get("fp").cloned());
    node.ech = non_empty(q.get("ech").cloned());
    node.fragment = parse_bool_flag(q.get("fragment").or_else(|| q.get("frag")));
    node.max_early_data = max_early_data;
    node.early_data_header_name = early_data_header_name;
    node.service_name = non_empty(
        q.get("serviceName")
            .cloned()
            .or_else(|| q.get("service_name").cloned()),
    );
    Ok(node)
}

fn parse_ss(rest: &str) -> AppResult<Node> {
    let (body, name) = split_name(rest);
    // Strip optional SIP002 ?plugin=... query suffix before splitting host:port.
    let body_no_query = body.split_once('?').map(|(a, _)| a).unwrap_or(body);
    let body_clean = body_no_query.trim_end_matches('/');
    if let Some((userinfo, hostport)) = body_clean.split_once('@') {
        let decoded = if userinfo.contains(':') {
            userinfo.to_string()
        } else {
            String::from_utf8(b64_decode(userinfo)?)
                .map_err(|_| AppError::Parse("ss 用户信息无效".into()))?
        };
        let (method, password) = decoded
            .split_once(':')
            .ok_or_else(|| AppError::Parse("ss 缺少 method:password".into()))?;
        let (host, port) = split_host_port(hostport)?;
        return Ok(ss_node(name, host, port, method, password));
    }
    let decoded = String::from_utf8(b64_decode(body_clean)?)
        .map_err(|_| AppError::Parse("ss 解码失败".into()))?;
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
    let mut node = default_node(name, Protocol::Shadowsocks, strip_ipv6_brackets(&host), port);
    node.password = Some(password.to_string());
    node.method = Some(method.to_string());
    node
}

fn split_host_port(s: &str) -> AppResult<(String, u16)> {
    let clean = s.split_once('?').map(|(a, _)| a).unwrap_or(s).trim_end_matches('/');
    if let Some(rest) = clean.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .ok_or_else(|| AppError::Parse("IPv6 主机格式无效".into()))?;
        return Ok((
            host.to_string(),
            port.parse()
                .map_err(|_| AppError::Parse("端口无效".into()))?,
        ));
    }
    let (host, port) = clean
        .rsplit_once(':')
        .ok_or_else(|| AppError::Parse("缺少端口".into()))?;
    Ok((
        host.to_string(),
        port.parse()
            .map_err(|_| AppError::Parse("端口无效".into()))?,
    ))
}

fn parse_hy2(rest: &str) -> AppResult<Node> {
    let (body, name) = split_name(rest);
    let url =
        Url::parse(&format!("hysteria2://{body}")).map_err(|e| AppError::Parse(e.to_string()))?;
    let password = urlencoding::decode(url.username())
        .unwrap_or_else(|_| url.username().into())
        .into_owned();
    let raw_host = url
        .host_str()
        .ok_or_else(|| AppError::Parse("hy2 缺少主机".into()))?;
    let server = strip_ipv6_brackets(raw_host);
    let q = query_map(&url);
    let mut node = default_node(name, Protocol::Hysteria2, server, url.port().unwrap_or(443));
    node.password = Some(password);
    node.tls = true;
    node.sni = non_empty(q.get("sni").cloned());
    node.alpn = non_empty(q.get("alpn").cloned());
    node.skip_cert_verify =
        parse_bool_flag(q.get("insecure").or_else(|| q.get("allowInsecure")));
    node.ech = non_empty(q.get("ech").cloned());
    Ok(node)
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
    let raw_host = url
        .host_str()
        .ok_or_else(|| AppError::Parse("tuic 缺少主机".into()))?;
    let server = strip_ipv6_brackets(raw_host);
    let q = query_map(&url);
    let mut node = default_node(name, Protocol::Tuic, server, url.port().unwrap_or(443));
    node.uuid = Some(uuid);
    node.password = password;
    node.tls = true;
    node.sni = non_empty(q.get("sni").cloned());
    node.alpn = non_empty(q.get("alpn").cloned());
    node.skip_cert_verify =
        parse_bool_flag(q.get("allow_insecure").or_else(|| q.get("allowInsecure")).or_else(|| q.get("insecure")));
    node.congestion = non_empty(q.get("congestion_control").cloned());
    node.ech = non_empty(q.get("ech").cloned());
    Ok(node)
}

fn parse_wg(rest: &str) -> AppResult<Node> {
    let (body, name) = split_name(rest);
    let url =
        Url::parse(&format!("wireguard://{body}")).map_err(|e| AppError::Parse(e.to_string()))?;
    let private_key = urlencoding::decode(url.username())
        .unwrap_or_else(|_| url.username().into())
        .into_owned();
    let raw_host = url
        .host_str()
        .ok_or_else(|| AppError::Parse("wireguard 缺少主机".into()))?;
    let server = strip_ipv6_brackets(raw_host);
    let q = query_map(&url);
    let mut node = default_node(
        name,
        Protocol::Wireguard,
        server,
        url.port().unwrap_or(51820),
    );
    node.host = non_empty(q.get("address").cloned());
    node.public_key = non_empty(
        q.get("publickey")
            .cloned()
            .or_else(|| q.get("publicKey").cloned()),
    );
    node.private_key = Some(private_key);
    node.short_id = non_empty(
        q.get("presharedkey")
            .cloned()
            .or_else(|| q.get("presharedKey").cloned()),
    );
    Ok(node)
}

pub fn parse_clash_yaml(yaml: &str) -> AppResult<Vec<Node>> {
    let v: serde_yaml::Value =
        serde_yaml::from_str(yaml).map_err(|e| AppError::Parse(e.to_string()))?;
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

fn yaml_alpn(v: &serde_yaml::Value) -> Option<String> {
    match v.get("alpn")? {
        serde_yaml::Value::String(s) => non_empty(Some(s.clone())),
        serde_yaml::Value::Sequence(seq) => {
            let items: Vec<String> = seq
                .iter()
                .filter_map(|i| i.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect();
            if items.is_empty() {
                None
            } else {
                Some(items.join(","))
            }
        }
        _ => None,
    }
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
    let server = strip_ipv6_brackets(&yaml_str(p, "server")?);
    let port = yaml_str(p, "port")?.parse().ok()?;
    let name = yaml_str(p, "name").unwrap_or_else(|| server.clone());
    let default_tls = matches!(
        protocol,
        Protocol::Trojan | Protocol::Hysteria2 | Protocol::Tuic
    );
    let network = non_empty(yaml_str(p, "network")).map(|s| s.to_ascii_lowercase());
    let ws_opts = p.get("ws-opts");
    let grpc_opts = p.get("grpc-opts");
    let reality_opts = p.get("reality-opts");
    let raw_path = ws_opts
        .and_then(|w| yaml_str(w, "path"))
        .or_else(|| yaml_str(p, "path"));
    let (path, ed_from_path, ed_hdr_from_path) = if network.as_deref() == Some("ws") {
        split_ws_early_data(raw_path)
    } else {
        (raw_path, None, None)
    };
    let max_early_data = ws_opts
        .and_then(|w| w.get("max-early-data").and_then(|x| x.as_u64()))
        .map(|n| n as u32)
        .or(ed_from_path);
    let early_data_header_name = ws_opts
        .and_then(|w| yaml_str(w, "early-data-header-name"))
        .or(ed_hdr_from_path)
        .or_else(|| max_early_data.map(|_| "Sec-WebSocket-Protocol".to_string()));
    let mut host = ws_opts
        .and_then(|w| w.get("headers"))
        .and_then(|h| yaml_str(h, "Host").or_else(|| yaml_str(h, "host")));
    let mut sni = non_empty(yaml_str(p, "sni").or_else(|| yaml_str(p, "servername")));
    if matches!(network.as_deref(), Some("ws") | Some("httpupgrade")) {
        if sni.is_none() {
            sni = host.clone();
        }
        if host.is_none() {
            host = sni.clone();
        }
    }
    let mut node = default_node(name, protocol, server, port);
    node.uuid = yaml_str(p, "uuid");
    node.password = yaml_str(p, "password").or_else(|| yaml_str(p, "auth-str"));
    node.method = yaml_str(p, "cipher").or_else(|| yaml_str(p, "method"));
    node.tls = p.get("tls").and_then(|x| x.as_bool()).unwrap_or(default_tls);
    node.sni = sni;
    node.network = network;
    node.path = path;
    node.host = host;
    node.flow = non_empty(yaml_str(p, "flow"));
    node.alpn = yaml_alpn(p);
    node.skip_cert_verify = p
        .get("skip-cert-verify")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    node.public_key = reality_opts
        .and_then(|r| yaml_str(r, "public-key"))
        .or_else(|| yaml_str(p, "public-key"));
    node.private_key = yaml_str(p, "private-key");
    node.short_id = reality_opts
        .and_then(|r| yaml_str(r, "short-id"))
        .or_else(|| yaml_str(p, "short-id"))
        .or_else(|| yaml_str(p, "pre-shared-key"));
    node.fingerprint = non_empty(yaml_str(p, "client-fingerprint"));
    node.congestion = non_empty(yaml_str(p, "congestion-controller"));
    node.udp = p.get("udp").and_then(|x| x.as_bool()).unwrap_or(true);
    node.max_early_data = max_early_data;
    node.early_data_header_name = early_data_header_name;
    node.service_name = grpc_opts.and_then(|g| yaml_str(g, "grpc-service-name"));
    if protocol == Protocol::Wireguard {
        let mut addrs = Vec::new();
        if let Some(ip) = yaml_str(p, "ip") {
            addrs.push(ip);
        }
        if let Some(ip6) = yaml_str(p, "ipv6") {
            addrs.push(ip6);
        }
        if !addrs.is_empty() {
            node.host = Some(addrs.join(","));
        }
    }
    Some(node)
}

pub fn parse_singbox_json(json: &str) -> AppResult<Vec<Node>> {
    let v: Value = serde_json::from_str(json)?;
    let mut nodes = Vec::new();
    if let Some(outbounds) = v.get("outbounds").and_then(|o| o.as_array()) {
        for o in outbounds {
            if let Some(n) = singbox_outbound_to_node(o) {
                nodes.push(n);
            }
        }
    }
    if let Some(endpoints) = v.get("endpoints").and_then(|e| e.as_array()) {
        for ep in endpoints {
            if let Some(n) = singbox_endpoint_to_node(ep) {
                nodes.push(n);
            }
        }
    }
    if nodes.is_empty()
        && v.get("outbounds").is_none()
        && v.get("endpoints").is_none()
    {
        return Err(AppError::Parse("sing-box JSON 缺少 outbounds/endpoints".into()));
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

fn json_alpn(tls_obj: &Value) -> Option<String> {
    match tls_obj.get("alpn")? {
        Value::String(s) => non_empty(Some(s.clone())),
        Value::Array(arr) => {
            let items: Vec<String> = arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect();
            if items.is_empty() {
                None
            } else {
                Some(items.join(","))
            }
        }
        _ => None,
    }
}

fn singbox_endpoint_to_node(ep: &Value) -> Option<Node> {
    let typ = json_str(ep, "type")?.to_ascii_lowercase();
    if typ != "wireguard" {
        return None;
    }
    let peer = ep.get("peers")?.as_array()?.first()?;
    let server = strip_ipv6_brackets(&json_str(peer, "address")?);
    let port = peer.get("port").and_then(|x| x.as_u64()).unwrap_or(51820) as u16;
    let name = json_str(ep, "tag").unwrap_or_else(|| server.clone());
    let mut node = default_node(name, Protocol::Wireguard, server, port);
    node.private_key = json_str(ep, "private_key");
    node.public_key = json_str(peer, "public_key");
    node.short_id = json_str(peer, "pre_shared_key");
    if let Some(arr) = ep.get("address").and_then(|a| a.as_array()) {
        let addrs: Vec<String> = arr
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
        if !addrs.is_empty() {
            node.host = Some(addrs.join(","));
        }
    }
    Some(node)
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
    let server = strip_ipv6_brackets(&json_str(o, "server")?);
    let port = o.get("server_port").and_then(|x| x.as_u64()).unwrap_or(443) as u16;
    let name = json_str(o, "tag").unwrap_or_else(|| server.clone());
    let tls_obj = o.get("tls");
    let tr = o.get("transport");
    let network = tr
        .and_then(|t| json_str(t, "type"))
        .map(|s| s.to_ascii_lowercase());
    let raw_path = tr.and_then(|t| json_str(t, "path"));
    let (path, ed_from_path, ed_hdr_from_path) = if network.as_deref() == Some("ws") {
        split_ws_early_data(raw_path)
    } else {
        (raw_path, None, None)
    };
    let max_early_data = tr
        .and_then(|t| t.get("max_early_data").and_then(|x| x.as_u64()))
        .map(|n| n as u32)
        .or(ed_from_path);
    let early_data_header_name = tr
        .and_then(|t| json_str(t, "early_data_header_name"))
        .or(ed_hdr_from_path)
        .or_else(|| max_early_data.map(|_| "Sec-WebSocket-Protocol".to_string()));
    let host = tr.and_then(|t| {
        t.get("headers")
            .and_then(|h| json_str(h, "Host").or_else(|| json_str(h, "host")))
            .or_else(|| {
                t.get("host").and_then(|h| match h {
                    Value::String(s) => non_empty(Some(s.clone())),
                    Value::Array(arr) => arr.first().and_then(|x| x.as_str()).map(str::to_string),
                    _ => None,
                })
            })
    });
    let mut node = default_node(name, protocol, server, port);
    node.uuid = json_str(o, "uuid");
    node.password = json_str(o, "password");
    node.method = json_str(o, "method");
    node.tls = tls_obj
        .and_then(|t| t.get("enabled"))
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    node.sni = tls_obj.and_then(|t| json_str(t, "server_name"));
    node.network = network;
    node.path = path;
    node.host = host;
    node.flow = non_empty(json_str(o, "flow"));
    node.alpn = tls_obj.and_then(json_alpn);
    node.skip_cert_verify = tls_obj
        .and_then(|t| t.get("insecure"))
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    node.public_key = tls_obj
        .and_then(|t| t.get("reality"))
        .and_then(|r| json_str(r, "public_key"))
        .or_else(|| json_str(o, "peer_public_key"));
    node.private_key = json_str(o, "private_key");
    node.short_id = tls_obj
        .and_then(|t| t.get("reality"))
        .and_then(|r| json_str(r, "short_id"));
    node.fingerprint = tls_obj
        .and_then(|t| t.get("utls"))
        .and_then(|u| json_str(u, "fingerprint"));
    node.ech = tls_obj.and_then(|t| t.get("ech")).and_then(|e| {
        if e.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false) {
            json_str(e, "query_server_name").or_else(|| Some("true".into()))
        } else {
            None
        }
    });
    node.fragment = tls_obj
        .and_then(|t| t.get("fragment"))
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    node.congestion = non_empty(json_str(o, "congestion_control"));
    node.max_early_data = max_early_data;
    node.early_data_header_name = early_data_header_name;
    node.service_name = tr.and_then(|t| json_str(t, "service_name"));
    node.packet_encoding = non_empty(json_str(o, "packet_encoding"));
    Some(node)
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
    fn parse_edgetunnel_vless_ws_ech_ed_and_ipv6() {
        let link = "vless://11111111-1111-1111-1111-111111111111@[2606:4700::1]:2053?security=tls&type=WS&ech=cloudflare-ech.com%2Bhttps%3A%2F%2Fdns.alidns.com%2Fdns-query&host=node.example.com&fp=chrome&path=%2Fproxyip%3D1.1.1.1%3F%26ed%3D2560&encryption=none#CF1";
        let n = parse_share_link(link).unwrap();
        assert_eq!(n.server, "2606:4700::1");
        assert_eq!(n.port, 2053);
        assert_eq!(n.network.as_deref(), Some("ws"));
        assert_eq!(n.sni.as_deref(), Some("node.example.com"));
        assert_eq!(n.host.as_deref(), Some("node.example.com"));
        assert_eq!(n.fingerprint.as_deref(), Some("chrome"));
        assert_eq!(
            n.ech.as_deref(),
            Some("cloudflare-ech.com+https://dns.alidns.com/dns-query")
        );
        assert_eq!(n.max_early_data, Some(2560));
        assert_eq!(
            n.early_data_header_name.as_deref(),
            Some("Sec-WebSocket-Protocol")
        );
        assert!(!n.path.as_deref().unwrap_or("").contains("ed="));
        let encoded = encode_share_link(&n).unwrap();
        assert!(encoded.contains("[2606:4700::1]:2053"));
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
        let trojan = parse_share_link("trojan://secret@t.example:443?sni=t.example&type=ws&path=%2Fw%3Fed%3D2048#TR").unwrap();
        assert_eq!(trojan.max_early_data, Some(2048));
        let t2 = parse_share_link(&encode_share_link(&trojan).unwrap()).unwrap();
        assert_eq!(trojan.password, t2.password);
        assert_eq!(t2.network.as_deref(), Some("ws"));

        let ss = parse_share_link("ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@ss.example:8388?plugin=obfs-local#SS").unwrap();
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
    alpn: [h2, http/1.1]
"#;
        let nodes = parse_clash_yaml(yaml).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].alpn.as_deref(), Some("h2,http/1.1"));
        let json = r#"{"outbounds":[{"type":"vless","tag":"n2","server":"b.example","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","tls":{"enabled":true,"server_name":"b.example"}}],"endpoints":[{"type":"wireguard","tag":"wg1","address":["10.0.0.2/32"],"private_key":"priv","peers":[{"address":"1.2.3.4","port":51820,"public_key":"pub"}]}]}"#;
        let nodes = parse_singbox_json(json).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].protocol, Protocol::Vless);
        assert_eq!(nodes[1].protocol, Protocol::Wireguard);
    }
}
