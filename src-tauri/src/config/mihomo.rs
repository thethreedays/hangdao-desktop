use super::BuildInput;
use crate::error::AppResult;
use crate::models::{Node, Protocol, ProxyMode, PRIVATE_CIDRS};
use serde_yaml::{Mapping, Value};

pub fn build(input: &BuildInput<'_>) -> AppResult<String> {
    let mut root = Mapping::new();
    root.insert(Value::from("mixed-port"), Value::from(input.settings.mixed_port));
    root.insert(Value::from("allow-lan"), Value::from(input.settings.lan_share));
    root.insert(
        Value::from("bind-address"),
        Value::from(if input.settings.lan_share { "*" } else { "127.0.0.1" }),
    );
    root.insert(
        Value::from("mode"),
        Value::from(match input.mode {
            ProxyMode::Rule => "rule",
            ProxyMode::Global => "global",
            ProxyMode::Direct => "direct",
        }),
    );
    root.insert(Value::from("log-level"), Value::from("warning"));
    root.insert(Value::from("ipv6"), Value::from(false));
    root.insert(
        Value::from("external-controller"),
        Value::from(format!("127.0.0.1:{}", input.settings.clash_port)),
    );
    root.insert(Value::from("secret"), Value::from(input.clash_secret));

    // FakeIP 默认 redir-host；仅显式开启才切 fake-ip。
    let mut dns = Mapping::new();
    dns.insert(Value::from("enable"), Value::from(true));
    dns.insert(Value::from("listen"), Value::from("127.0.0.1:1053"));
    dns.insert(
        Value::from("enhanced-mode"),
        Value::from(if input.settings.fake_ip { "fake-ip" } else { "redir-host" }),
    );
    dns.insert(
        Value::from("nameserver"),
        Value::Sequence(input.settings.dns_servers.iter().map(|s| Value::from(s.clone())).collect()),
    );
    dns.insert(
        Value::from("proxy-server-nameserver"),
        Value::Sequence(input.settings.dns_servers.iter().map(|s| Value::from(s.clone())).collect()),
    );
    root.insert(Value::from("dns"), Value::Mapping(dns));

    let mut tun = Mapping::new();
    tun.insert(Value::from("enable"), Value::from(input.tun));
    tun.insert(Value::from("stack"), Value::from("mixed"));
    tun.insert(Value::from("auto-route"), Value::from(true));
    tun.insert(Value::from("auto-detect-interface"), Value::from(true));
    tun.insert(
        Value::from("dns-hijack"),
        Value::Sequence(vec![Value::from("any:53"), Value::from("tcp://any:53")]),
    );
    root.insert(Value::from("tun"), Value::Mapping(tun));

    let proxies: Vec<Value> = input.nodes.iter().map(node_to_proxy).collect();
    root.insert(Value::from("proxies"), Value::Sequence(proxies));

    let names: Vec<Value> = input.nodes.iter().map(|n| Value::from(n.name.clone())).collect();
    let mut groups = Vec::new();
    let mut auto = Mapping::new();
    auto.insert(Value::from("name"), Value::from("AUTO"));
    auto.insert(Value::from("type"), Value::from("url-test"));
    auto.insert(Value::from("url"), Value::from("https://www.gstatic.com/generate_204"));
    auto.insert(Value::from("interval"), Value::from(300));
    auto.insert(
        Value::from("proxies"),
        Value::Sequence(if names.is_empty() {
            vec![Value::from("DIRECT")]
        } else {
            names.clone()
        }),
    );
    groups.push(Value::Mapping(auto));

    let mut select = Mapping::new();
    select.insert(Value::from("name"), Value::from("PROXY"));
    select.insert(Value::from("type"), Value::from("select"));
    let mut sel = vec![Value::from("AUTO")];
    sel.extend(names);
    if sel.len() == 1 {
        sel.push(Value::from("DIRECT"));
    }
    select.insert(Value::from("proxies"), Value::Sequence(sel));
    groups.push(Value::Mapping(select));
    root.insert(Value::from("proxy-groups"), Value::Sequence(groups));

    let mut rules = Vec::new();
    for cidr in PRIVATE_CIDRS {
        rules.push(Value::from(format!("IP-CIDR,{cidr},DIRECT,no-resolve")));
    }
    for cidr in &input.settings.intranet_cidrs {
        rules.push(Value::from(format!("IP-CIDR,{cidr},DIRECT,no-resolve")));
    }
    for d in &input.settings.intranet_domains {
        rules.push(Value::from(format!("DOMAIN-SUFFIX,{d},DIRECT")));
    }
    if input.settings.content_blocking {
        rules.push(Value::from("GEOSITE,category-ads-all,REJECT"));
    }
    rules.push(Value::from("MATCH,PROXY"));
    root.insert(Value::from("rules"), Value::Sequence(rules));

    serde_yaml::to_string(&Value::Mapping(root)).map_err(|e| crate::error::AppError::Message(e.to_string()))
}

fn node_to_proxy(n: &Node) -> Value {
    let mut m = Mapping::new();
    m.insert(Value::from("name"), Value::from(n.name.clone()));
    m.insert(Value::from("server"), Value::from(n.server.clone()));
    m.insert(Value::from("port"), Value::from(n.port));
    m.insert(Value::from("udp"), Value::from(true));
    match n.protocol {
        Protocol::Vless => {
            m.insert(Value::from("type"), Value::from("vless"));
            m.insert(Value::from("uuid"), Value::from(n.uuid.clone().unwrap_or_default()));
            m.insert(Value::from("tls"), Value::from(true));
            m.insert(Value::from("network"), Value::from(n.network.clone().unwrap_or_else(|| "tcp".into())));
            if let Some(sni) = &n.sni {
                m.insert(Value::from("servername"), Value::from(sni.clone()));
            }
        }
        Protocol::Vmess => {
            m.insert(Value::from("type"), Value::from("vmess"));
            m.insert(Value::from("uuid"), Value::from(n.uuid.clone().unwrap_or_default()));
            m.insert(Value::from("alterId"), Value::from(0));
            m.insert(Value::from("cipher"), Value::from(n.method.clone().unwrap_or_else(|| "auto".into())));
            m.insert(Value::from("tls"), Value::from(n.tls));
        }
        Protocol::Trojan => {
            m.insert(Value::from("type"), Value::from("trojan"));
            m.insert(Value::from("password"), Value::from(n.password.clone().unwrap_or_default()));
            m.insert(Value::from("sni"), Value::from(n.sni.clone().unwrap_or_else(|| n.server.clone())));
        }
        Protocol::Shadowsocks => {
            m.insert(Value::from("type"), Value::from("ss"));
            m.insert(Value::from("cipher"), Value::from(n.method.clone().unwrap_or_default()));
            m.insert(Value::from("password"), Value::from(n.password.clone().unwrap_or_default()));
        }
        Protocol::Hysteria2 => {
            m.insert(Value::from("type"), Value::from("hysteria2"));
            m.insert(Value::from("password"), Value::from(n.password.clone().unwrap_or_default()));
            m.insert(Value::from("sni"), Value::from(n.sni.clone().unwrap_or_else(|| n.server.clone())));
        }
        Protocol::Tuic => {
            m.insert(Value::from("type"), Value::from("tuic"));
            m.insert(Value::from("uuid"), Value::from(n.uuid.clone().unwrap_or_default()));
            m.insert(Value::from("password"), Value::from(n.password.clone().unwrap_or_default()));
            m.insert(Value::from("sni"), Value::from(n.sni.clone().unwrap_or_else(|| n.server.clone())));
        }
        Protocol::Wireguard => {
            m.insert(Value::from("type"), Value::from("wireguard"));
            m.insert(Value::from("private-key"), Value::from(n.private_key.clone().unwrap_or_default()));
            m.insert(Value::from("public-key"), Value::from(n.public_key.clone().unwrap_or_default()));
        }
    }
    Value::Mapping(m)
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
        let off = build_config(CoreKind::Mihomo, &input(&settings, false, "s")).unwrap();
        assert!(off.contains("enable: false") || off.contains("enable:false"));
        assert!(off.contains("allow-lan: false") || off.contains("allow-lan:false"));
        assert!(off.contains("redir-host"));
        assert!(!off.to_ascii_lowercase().contains("enhanced-mode: fake-ip"));
        let on = build_config(CoreKind::Mihomo, &input(&settings, true, "s")).unwrap();
        assert!(on.contains("enable: true") || on.contains("enable:true"));
        assert!(on.contains("dns-hijack") || on.contains("any:53"));
        for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
            assert!(on.contains(cidr), "missing {cidr}");
        }
        assert!(on.contains("127.0.0.1"));
    }

    #[test]
    fn rejects_plaintext_dns() {
        let settings = SecuritySettings {
            dns_servers: vec!["udp://8.8.8.8".into()],
            ..SecuritySettings::default()
        };
        assert!(build_config(CoreKind::Mihomo, &input(&settings, true, "s")).is_err());
    }
}
