use super::BuildInput;
use crate::error::AppResult;
use crate::models::{Node, Protocol, ProxyMode, PRIVATE_CIDRS};
use serde_json::{json, Value};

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
            "address": ["172.19.0.1/30"],
            "auto_route": true,
            "strict_route": true,
            "stack": "mixed",
            "sniff": true
        }));
    }

    let mut outbounds: Vec<Value> = input.nodes.iter().map(node_to_outbound).collect();
    let node_tags: Vec<String> = input.nodes.iter().map(|n| n.name.clone()).collect();
    let selected = input
        .selected
        .map(|s| s.to_string())
        .or_else(|| node_tags.first().cloned())
        .unwrap_or_else(|| "direct".into());

    if !node_tags.is_empty() {
        outbounds.push(json!({
            "type": "urltest",
            "tag": "auto",
            "outbounds": node_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m"
        }));
        let mut selector_outs = vec!["auto".to_string()];
        selector_outs.extend(node_tags.clone());
        outbounds.push(json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": selector_outs,
            "default": selected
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
    outbounds.push(json!({"type": "block", "tag": "block"}));
    outbounds.push(json!({"type": "dns", "tag": "dns-out"}));

    let mut rules = vec![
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
        rules.push(json!({"geosite": ["category-ads-all"], "outbound": "block"}));
    }

    let final_out = match input.mode {
        ProxyMode::Direct => "direct",
        ProxyMode::Global | ProxyMode::Rule => "proxy",
    };

    // FakeIP 默认关闭：仅在用户显式开启时写入 fakeip 服务器。
    let mut dns_servers = vec![json!({
        "type": "https",
        "tag": "remote",
        "server": dns_host(&input.settings.dns_servers[0]),
        "path": "/dns-query",
        "detour": "proxy"
    })];
    if input.settings.fake_ip {
        dns_servers.push(json!({
            "type": "fakeip",
            "tag": "fakeip",
            "inet4_range": "198.18.0.0/15"
        }));
    }

    let cfg = json!({
        "log": { "level": "warn", "timestamp": true },
        "dns": {
            "servers": dns_servers,
            "strategy": "prefer_ipv4",
            "independent_cache": true
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": final_out,
            "auto_detect_interface": true
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", input.settings.clash_port),
                "secret": input.clash_secret
            }
        }
    });
    Ok(serde_json::to_string_pretty(&cfg)?)
}

fn dns_host(server: &str) -> String {
    server
        .trim_start_matches("https://")
        .trim_start_matches("tls://")
        .split('/')
        .next()
        .unwrap_or("1.1.1.1")
        .to_string()
}

fn node_to_outbound(n: &Node) -> Value {
    match n.protocol {
        Protocol::Vless => json!({
            "type": "vless",
            "tag": n.name,
            "server": n.server,
            "server_port": n.port,
            "uuid": n.uuid,
            "flow": n.flow,
            "tls": tls_obj(n),
            "transport": transport(n)
        }),
        Protocol::Vmess => json!({
            "type": "vmess",
            "tag": n.name,
            "server": n.server,
            "server_port": n.port,
            "uuid": n.uuid,
            "security": n.method.clone().unwrap_or_else(|| "auto".into()),
            "tls": tls_obj(n),
            "transport": transport(n)
        }),
        Protocol::Trojan => json!({
            "type": "trojan",
            "tag": n.name,
            "server": n.server,
            "server_port": n.port,
            "password": n.password,
            "tls": tls_obj(n)
        }),
        Protocol::Shadowsocks => json!({
            "type": "shadowsocks",
            "tag": n.name,
            "server": n.server,
            "server_port": n.port,
            "method": n.method,
            "password": n.password
        }),
        Protocol::Hysteria2 => json!({
            "type": "hysteria2",
            "tag": n.name,
            "server": n.server,
            "server_port": n.port,
            "password": n.password,
            "tls": tls_obj(n)
        }),
        Protocol::Tuic => json!({
            "type": "tuic",
            "tag": n.name,
            "server": n.server,
            "server_port": n.port,
            "uuid": n.uuid,
            "password": n.password,
            "congestion_control": n.congestion.clone().unwrap_or_else(|| "bbr".into()),
            "tls": tls_obj(n)
        }),
        Protocol::Wireguard => json!({
            "type": "wireguard",
            "tag": n.name,
            "server": n.server,
            "server_port": n.port,
            "private_key": n.private_key,
            "peer_public_key": n.public_key,
            "local_address": [n.host.clone().unwrap_or_else(|| "10.0.0.2/32".into())]
        }),
    }
}

fn tls_obj(n: &Node) -> Value {
    json!({
        "enabled": n.tls || matches!(n.protocol, Protocol::Trojan | Protocol::Hysteria2 | Protocol::Tuic | Protocol::Vless),
        "server_name": n.sni.clone().unwrap_or_else(|| n.server.clone()),
        "insecure": n.skip_cert_verify
    })
}

fn transport(n: &Node) -> Option<Value> {
    match n.network.as_deref() {
        Some("ws") => Some(json!({
            "type": "ws",
            "path": n.path.clone().unwrap_or_else(|| "/".into()),
            "headers": { "Host": n.host.clone().unwrap_or_else(|| n.server.clone()) }
        })),
        Some("grpc") => Some(json!({
            "type": "grpc",
            "service_name": n.path.clone().unwrap_or_default()
        })),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{build_config, BuildInput};
    use crate::models::{CoreKind, SecuritySettings};

    fn input<'a>(settings: &'a SecuritySettings, tun: bool, secret: &'a str) -> BuildInput<'a> {
        BuildInput {
            nodes: &[],
            selected: None,
            settings,
            tun,
            mode: ProxyMode::Rule,
            clash_secret: secret,
        }
    }

    #[test]
    fn tun_on_off_and_defaults() {
        let settings = SecuritySettings::default();
        assert!(!settings.fake_ip);
        assert!(!settings.lan_share);
        let off = build_config(CoreKind::SingBox, &input(&settings, false, "s")).unwrap();
        assert!(!off.contains("\"type\": \"tun\""));
        assert!(off.contains("127.0.0.1"));
        assert!(!off.contains("fakeip"));
        let on = build_config(CoreKind::SingBox, &input(&settings, true, "s")).unwrap();
        assert!(on.contains("\"type\": \"tun\""));
        assert!(on.contains("hijack-dns"));
        for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
            assert!(on.contains(cidr), "missing {cidr}");
        }
    }

    #[test]
    fn rejects_plaintext_dns() {
        let settings = SecuritySettings {
            dns_servers: vec!["8.8.8.8".into()],
            ..SecuritySettings::default()
        };
        let err = build_config(CoreKind::SingBox, &input(&settings, false, "s")).unwrap_err();
        assert!(err.to_string().contains("明文 DNS"));
    }
}
