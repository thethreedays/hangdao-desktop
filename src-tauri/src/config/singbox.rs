use super::BuildInput;
use crate::error::AppResult;
use crate::models::{Node, Protocol, ProxyMode, PRIVATE_CIDRS};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use url::Url;

pub fn build(input: &BuildInput<'_>) -> AppResult<String> {
    let listen = if input.settings.lan_share {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": listen,
        "listen_port": input.settings.mixed_port
    })];
    if input.tun {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "auto_route": true,
            "strict_route": true,
            "stack": "mixed"
        }));
    }

    let tags = disambiguate_tags(input.nodes);
    let mut endpoints: Vec<Value> = Vec::new();
    let mut outbounds: Vec<Value> = Vec::new();
    let mut proxy_tags: Vec<String> = Vec::new();
    let mut all_tags: Vec<String> = Vec::new();
    let mut selected_tag: Option<String> = None;

    for (node, tag) in input.nodes.iter().zip(tags.iter()) {
        if input.selected == Some(node.name.as_str()) || input.selected == Some(node.id.as_str()) {
            selected_tag = Some(tag.clone());
        }
        if node.protocol == Protocol::Wireguard {
            endpoints.push(wireguard_endpoint(node, tag));
        } else {
            outbounds.push(node_to_outbound(node, tag));
            proxy_tags.push(tag.clone());
        }
        all_tags.push(tag.clone());
    }

    let selected = selected_tag
        .or_else(|| all_tags.first().cloned())
        .unwrap_or_else(|| "direct".into());

    if !all_tags.is_empty() {
        let mut selector_outs = Vec::new();
        if !proxy_tags.is_empty() {
            outbounds.push(json!({
                "type": "urltest",
                "tag": "auto",
                "outbounds": proxy_tags,
                "url": "https://www.gstatic.com/generate_204",
                "interval": "5m",
                "tolerance": 50
            }));
            selector_outs.push("auto".to_string());
        }
        selector_outs.extend(all_tags);
        let default_tag = if selector_outs.contains(&selected) {
            selected
        } else {
            selector_outs[0].clone()
        };
        outbounds.push(json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": selector_outs,
            "default": default_tag
        }));
    } else {
        outbounds.push(json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": ["direct"],
            "default": "direct"
        }));
    }
    outbounds.push(json!({"type": "direct", "tag": "direct"}));

    let mut rule_sets: Vec<Value> = Vec::new();
    let mut rules = vec![
        json!({"action": "sniff"}),
        json!({"protocol": "dns", "action": "hijack-dns"}),
        json!({"ip_is_private": true, "outbound": "direct"}),
    ];
    for cidr in PRIVATE_CIDRS {
        rules.push(json!({"ip_cidr": [cidr], "outbound": "direct"}));
    }
    for cidr in &input.settings.intranet_cidrs {
        rules.push(json!({"ip_cidr": [cidr], "outbound": "direct"}));
    }
    if !input.settings.intranet_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": input.settings.intranet_domains,
            "outbound": "direct"
        }));
    }
    if input.settings.content_blocking {
        rule_sets.push(json!({
            "tag": "geosite-ads",
            "type": "remote",
            "format": "binary",
            "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
            "download_detour": "proxy"
        }));
        rules.push(json!({"rule_set": ["geosite-ads"], "action": "reject"}));
    }
    if input.mode == ProxyMode::Rule {
        rule_sets.push(json!({
            "tag": "geosite-cn",
            "type": "remote",
            "format": "binary",
            "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
            "download_detour": "proxy"
        }));
        rule_sets.push(json!({
            "tag": "geoip-cn",
            "type": "remote",
            "format": "binary",
            "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
            "download_detour": "proxy"
        }));
        rules.push(json!({
            "rule_set": ["geosite-cn", "geoip-cn"],
            "outbound": "direct"
        }));
    }

    let final_out = match input.mode {
        ProxyMode::Direct => "direct",
        ProxyMode::Global | ProxyMode::Rule => "proxy",
    };

    let mut dns_servers = vec![build_dns_server("remote", &input.settings.dns_servers[0])];
    // Direct IP-based bootstrap resolver prevents chicken-and-egg loops when resolving proxy domains.
    dns_servers.push(json!({
        "type": "https",
        "tag": "bootstrap",
        "server": "223.5.5.5",
        "server_port": 443,
        "path": "/dns-query",
        "tls": { "enabled": true, "server_name": "dns.alidns.com" }
    }));

    let mut dns_rules: Vec<Value> = Vec::new();
    if input.settings.fake_ip {
        dns_servers.push(json!({
            "type": "fakeip",
            "tag": "fakeip",
            "inet4_range": "198.18.0.0/15",
            "inet6_range": "fc00::/18"
        }));
        dns_rules.push(json!({
            "query_type": ["A", "AAAA"],
            "action": "route",
            "server": "fakeip"
        }));
    }
    if input.mode == ProxyMode::Rule {
        dns_rules.push(json!({
            "rule_set": ["geosite-cn"],
            "action": "route",
            "server": "bootstrap"
        }));
    }

    let mut route_map = Map::new();
    route_map.insert("rules".into(), Value::Array(rules));
    if !rule_sets.is_empty() {
        route_map.insert("rule_set".into(), Value::Array(rule_sets));
    }
    route_map.insert("final".into(), json!(final_out));
    route_map.insert("auto_detect_interface".into(), json!(true));
    route_map.insert("default_domain_resolver".into(), json!("bootstrap"));

    let mut cfg_map = Map::new();
    cfg_map.insert("log".into(), json!({ "level": "warn", "timestamp": true }));
    cfg_map.insert(
        "dns".into(),
        json!({
            "servers": dns_servers,
            "rules": dns_rules,
            "final": "remote",
            "strategy": "prefer_ipv4"
        }),
    );
    cfg_map.insert("inbounds".into(), Value::Array(inbounds));
    if !endpoints.is_empty() {
        cfg_map.insert("endpoints".into(), Value::Array(endpoints));
    }
    cfg_map.insert("outbounds".into(), Value::Array(outbounds));
    cfg_map.insert("route".into(), Value::Object(route_map));
    cfg_map.insert(
        "experimental".into(),
        json!({
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", input.settings.clash_port),
                "secret": input.clash_secret
            }
        }),
    );
    Ok(serde_json::to_string_pretty(&Value::Object(cfg_map))?)
}

fn disambiguate_tags(nodes: &[Node]) -> Vec<String> {
    let reserved: HashSet<&'static str> = ["proxy", "auto", "direct", "block", "dns-out"]
        .into_iter()
        .collect();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut used: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(nodes.len());
    for n in nodes {
        let base = if n.name.trim().is_empty() || reserved.contains(n.name.as_str()) {
            format!("node-{}", n.name.trim())
        } else {
            n.name.trim().to_string()
        };
        let mut candidate = base.clone();
        if used.contains(&candidate) {
            let entry = counts.entry(base.clone()).or_insert(1);
            loop {
                *entry += 1;
                candidate = format!("{base} ({entry})");
                if !used.contains(&candidate) {
                    break;
                }
            }
        }
        used.insert(candidate.clone());
        out.push(candidate);
    }
    out
}

fn build_dns_server(tag: &str, raw: &str) -> Value {
    let parsed = Url::parse(raw.trim());
    let (scheme, host, port, path) = if let Ok(u) = parsed {
        let sch = u.scheme().to_ascii_lowercase();
        let h = u
            .host_str()
            .unwrap_or("1.1.1.1")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let p = u.port().unwrap_or(match sch.as_str() {
            "tls" => 853,
            "quic" => 853,
            _ => 443,
        });
        let pa = if u.path().is_empty() || u.path() == "/" {
            "/dns-query".to_string()
        } else {
            u.path().to_string()
        };
        (sch, h, p, pa)
    } else {
        ("https".into(), "1.1.1.1".into(), 443, "/dns-query".into())
    };
    let kind = match scheme.as_str() {
        "tls" => "tls",
        "quic" => "quic",
        "h3" => "h3",
        _ => "https",
    };
    let mut obj = Map::new();
    obj.insert("type".into(), json!(kind));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(host));
    obj.insert("server_port".into(), json!(port));
    if kind == "https" || kind == "h3" {
        obj.insert("path".into(), json!(path));
    }
    obj.insert("detour".into(), json!("proxy"));
    if host.parse::<std::net::IpAddr>().is_err() {
        obj.insert("domain_resolver".into(), json!("bootstrap"));
        obj.insert("tls".into(), json!({ "enabled": true, "server_name": host }));
    }
    Value::Object(obj)
}

fn wireguard_endpoint(n: &Node, tag: &str) -> Value {
    let addrs: Vec<String> = n
        .host
        .as_deref()
        .unwrap_or("10.0.0.2/32")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let final_addrs = if addrs.is_empty() {
        vec!["10.0.0.2/32".to_string()]
    } else {
        addrs
    };
    let mut peer = Map::new();
    peer.insert("address".into(), json!(n.server));
    peer.insert("port".into(), json!(n.port));
    peer.insert("public_key".into(), json!(n.public_key.as_deref().unwrap_or("")));
    if let Some(psk) = &n.short_id {
        if !psk.is_empty() {
            peer.insert("pre_shared_key".into(), json!(psk));
        }
    }
    peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
    json!({
        "type": "wireguard",
        "tag": tag,
        "system": false,
        "address": final_addrs,
        "private_key": n.private_key.as_deref().unwrap_or(""),
        "peers": [Value::Object(peer)]
    })
}

fn node_to_outbound(n: &Node, tag: &str) -> Value {
    match n.protocol {
        Protocol::Vless => {
            let mut m = Map::new();
            m.insert("type".into(), json!("vless"));
            m.insert("tag".into(), json!(tag));
            m.insert("server".into(), json!(n.server));
            m.insert("server_port".into(), json!(n.port));
            m.insert("uuid".into(), json!(n.uuid));
            if let Some(flow) = &n.flow {
                m.insert("flow".into(), json!(flow));
            }
            if let Some(pe) = &n.packet_encoding {
                m.insert("packet_encoding".into(), json!(pe));
            }
            if n.tls || n.public_key.is_some() {
                m.insert("tls".into(), tls_obj(n));
            }
            if let Some(tr) = transport(n) {
                m.insert("transport".into(), tr);
            }
            Value::Object(m)
        }
        Protocol::Vmess => {
            let mut m = Map::new();
            m.insert("type".into(), json!("vmess"));
            m.insert("tag".into(), json!(tag));
            m.insert("server".into(), json!(n.server));
            m.insert("server_port".into(), json!(n.port));
            m.insert("uuid".into(), json!(n.uuid));
            m.insert(
                "security".into(),
                json!(n.method.clone().unwrap_or_else(|| "auto".into())),
            );
            if n.tls {
                m.insert("tls".into(), tls_obj(n));
            }
            if let Some(tr) = transport(n) {
                m.insert("transport".into(), tr);
            }
            Value::Object(m)
        }
        Protocol::Trojan => {
            let mut m = Map::new();
            m.insert("type".into(), json!("trojan"));
            m.insert("tag".into(), json!(tag));
            m.insert("server".into(), json!(n.server));
            m.insert("server_port".into(), json!(n.port));
            m.insert("password".into(), json!(n.password));
            m.insert("tls".into(), tls_obj(n));
            if let Some(tr) = transport(n) {
                m.insert("transport".into(), tr);
            }
            Value::Object(m)
        }
        Protocol::Shadowsocks => json!({
            "type": "shadowsocks",
            "tag": tag,
            "server": n.server,
            "server_port": n.port,
            "method": n.method,
            "password": n.password
        }),
        Protocol::Hysteria2 => json!({
            "type": "hysteria2",
            "tag": tag,
            "server": n.server,
            "server_port": n.port,
            "password": n.password,
            "tls": tls_obj(n)
        }),
        Protocol::Tuic => json!({
            "type": "tuic",
            "tag": tag,
            "server": n.server,
            "server_port": n.port,
            "uuid": n.uuid,
            "password": n.password,
            "congestion_control": n.congestion.clone().unwrap_or_else(|| "bbr".into()),
            "tls": tls_obj(n)
        }),
        Protocol::Wireguard => wireguard_endpoint(n, tag),
    }
}

fn tls_obj(n: &Node) -> Value {
    let is_quic = matches!(n.protocol, Protocol::Hysteria2 | Protocol::Tuic);
    let enabled = n.tls
        || n.public_key.is_some()
        || matches!(n.protocol, Protocol::Trojan | Protocol::Hysteria2 | Protocol::Tuic);
    let server_name = n
        .sni
        .clone()
        .or_else(|| n.host.clone())
        .unwrap_or_else(|| n.server.clone());
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(enabled));
    tls.insert("server_name".into(), json!(server_name));
    tls.insert("insecure".into(), json!(n.skip_cert_verify));

    if let Some(alpn) = &n.alpn {
        let items: Vec<&str> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !items.is_empty() {
            tls.insert("alpn".into(), json!(items));
        }
    }

    if let Some(pbk) = &n.public_key {
        let mut reality = Map::new();
        reality.insert("enabled".into(), json!(true));
        reality.insert("public_key".into(), json!(pbk));
        if let Some(sid) = &n.short_id {
            if !sid.is_empty() {
                reality.insert("short_id".into(), json!(sid));
            }
        }
        tls.insert("reality".into(), Value::Object(reality));
    }

    if !is_quic && (n.fingerprint.is_some() || n.public_key.is_some()) {
        let fp = n
            .fingerprint
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "off")
            .unwrap_or("chrome");
        tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
    }

    if let Some(raw_ech) = &n.ech {
        let trimmed = raw_ech.trim();
        if !trimmed.is_empty()
            && !matches!(trimmed.to_ascii_lowercase().as_str(), "0" | "false" | "off")
        {
            let mut ech = Map::new();
            ech.insert("enabled".into(), json!(true));
            let lower = trimmed.to_ascii_lowercase();
            if lower != "1" && lower != "true" {
                let qsn = trimmed.split('+').next().unwrap_or(trimmed).trim();
                if !qsn.is_empty() {
                    ech.insert("query_server_name".into(), json!(qsn));
                }
            }
            tls.insert("ech".into(), Value::Object(ech));
        }
    }

    if !is_quic && n.fragment {
        tls.insert("fragment".into(), json!(true));
        tls.insert("fragment_fallback_delay".into(), json!("500ms"));
    }

    Value::Object(tls)
}

fn transport(n: &Node) -> Option<Value> {
    let net = n.network.as_deref()?.to_ascii_lowercase();
    match net.as_str() {
        "ws" => {
            let mut m = Map::new();
            m.insert("type".into(), json!("ws"));
            m.insert("path".into(), json!(n.path.clone().unwrap_or_else(|| "/".into())));
            let host = n
                .host
                .clone()
                .or_else(|| n.sni.clone())
                .unwrap_or_else(|| n.server.clone());
            m.insert("headers".into(), json!({ "Host": host }));
            if let Some(ed) = n.max_early_data {
                if ed > 0 {
                    m.insert("max_early_data".into(), json!(ed));
                    m.insert(
                        "early_data_header_name".into(),
                        json!(n
                            .early_data_header_name
                            .as_deref()
                            .unwrap_or("Sec-WebSocket-Protocol")),
                    );
                }
            }
            Some(Value::Object(m))
        }
        "grpc" => Some(json!({
            "type": "grpc",
            "service_name": n.service_name.clone().or_else(|| n.path.clone()).unwrap_or_default()
        })),
        "http" => {
            let mut m = Map::new();
            m.insert("type".into(), json!("http"));
            if let Some(host) = &n.host {
                m.insert("host".into(), json!([host]));
            }
            if let Some(path) = &n.path {
                m.insert("path".into(), json!(path));
            }
            Some(Value::Object(m))
        }
        "httpupgrade" => {
            let mut m = Map::new();
            m.insert("type".into(), json!("httpupgrade"));
            if let Some(host) = n.host.as_ref().or(n.sni.as_ref()) {
                m.insert("host".into(), json!(host));
            }
            if let Some(path) = &n.path {
                m.insert("path".into(), json!(path));
            }
            Some(Value::Object(m))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{build_config, BuildInput};
    use crate::models::{CoreKind, SecuritySettings};
    use crate::subscription::parse::parse_share_link;

    fn input<'a>(
        nodes: &'a [Node],
        settings: &'a SecuritySettings,
        tun: bool,
        mode: ProxyMode,
    ) -> BuildInput<'a> {
        BuildInput {
            nodes,
            selected: None,
            settings,
            tun,
            mode,
            clash_secret: "s",
        }
    }

    #[test]
    fn tun_on_off_and_defaults() {
        let settings = SecuritySettings::default();
        assert!(!settings.fake_ip);
        assert!(!settings.lan_share);
        let off = build_config(CoreKind::SingBox, &input(&[], &settings, false, ProxyMode::Rule)).unwrap();
        assert!(!off.contains("\"type\": \"tun\""));
        assert!(off.contains("127.0.0.1"));
        assert!(!off.contains("fakeip"));
        assert!(!off.contains("\"type\": \"block\""));
        assert!(!off.contains("\"type\": \"dns\""));
        let on = build_config(CoreKind::SingBox, &input(&[], &settings, true, ProxyMode::Rule)).unwrap();
        assert!(on.contains("\"type\": \"tun\""));
        assert!(on.contains("hijack-dns"));
        assert!(on.contains("default_domain_resolver"));
        for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
            assert!(on.contains(cidr), "missing {cidr}");
        }
    }

    #[test]
    fn edgetunnel_and_non_tls_and_reality_config() {
        let et = parse_share_link("vless://11111111-1111-1111-1111-111111111111@104.16.0.1:443?security=tls&type=ws&ech=cloudflare-ech.com%2Bhttps%3A%2F%2Fdns.alidns.com%2Fdns-query&host=node.example.com&fp=chrome&sni=node.example.com&path=%2F%3Fed%3D2560#CF").unwrap();
        let plain = parse_share_link("vless://11111111-1111-1111-1111-111111111111@104.16.0.2:80?security=none&type=ws&host=node.example.com&path=%2F#CF80").unwrap();
        let reality = parse_share_link("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&sni=www.microsoft.com#CF").unwrap();
        let nodes = vec![et, plain, reality];
        let settings = SecuritySettings {
            fake_ip: true,
            content_blocking: true,
            ..SecuritySettings::default()
        };
        let cfg_str = build_config(CoreKind::SingBox, &input(&nodes, &settings, true, ProxyMode::Rule)).unwrap();
        let cfg: Value = serde_json::from_str(&cfg_str).unwrap();
        let outs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(outs[0]["tls"]["ech"]["query_server_name"], "cloudflare-ech.com");
        assert_eq!(outs[0]["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(outs[0]["transport"]["max_early_data"], 2560);
        assert!(outs[1].get("tls").is_none());
        assert_eq!(outs[2]["tag"], "CF (2)");
        assert_eq!(outs[2]["tls"]["utls"]["enabled"], true);
        assert_eq!(outs[2]["tls"]["reality"]["enabled"], true);
        assert!(cfg["dns"]["rules"].as_array().unwrap().iter().any(|r| r["server"] == "fakeip"));
    }

    #[test]
    fn rejects_plaintext_dns_and_empty() {
        let settings = SecuritySettings {
            dns_servers: vec!["8.8.8.8".into()],
            ..SecuritySettings::default()
        };
        let err = build_config(CoreKind::SingBox, &input(&[], &settings, false, ProxyMode::Rule)).unwrap_err();
        assert!(err.to_string().contains("明文 DNS"));

        let empty = SecuritySettings {
            dns_servers: vec![],
            ..SecuritySettings::default()
        };
        assert!(build_config(CoreKind::SingBox, &input(&[], &empty, false, ProxyMode::Rule)).is_err());
    }
}
