use super::BuildInput;
use crate::error::AppResult;
use crate::models::{Node, Protocol, ProxyMode, PRIVATE_CIDRS};
use serde_yaml::{Mapping, Value};
use std::collections::{HashMap, HashSet};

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
    root.insert(Value::from("ipv6"), Value::from(true));
    root.insert(
        Value::from("external-controller"),
        Value::from(format!("127.0.0.1:{}", input.settings.clash_port)),
    );
    root.insert(Value::from("secret"), Value::from(input.clash_secret));

    let mut dns = Mapping::new();
    dns.insert(Value::from("enable"), Value::from(true));
    dns.insert(Value::from("listen"), Value::from("127.0.0.1:1053"));
    dns.insert(
        Value::from("enhanced-mode"),
        Value::from(if input.settings.fake_ip { "fake-ip" } else { "redir-host" }),
    );
    dns.insert(
        Value::from("nameserver"),
        Value::Sequence(
            input
                .settings
                .dns_servers
                .iter()
                .map(|s| Value::from(s.clone()))
                .collect(),
        ),
    );
    dns.insert(
        Value::from("proxy-server-nameserver"),
        Value::Sequence(vec![Value::from("https://223.5.5.5/dns-query")]),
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

    let unique_names = disambiguate_names(input.nodes);
    let proxies: Vec<Value> = input
        .nodes
        .iter()
        .zip(unique_names.iter())
        .map(|(n, name)| node_to_proxy(n, name))
        .collect();
    root.insert(Value::from("proxies"), Value::Sequence(proxies));

    let mut selected_name: Option<String> = None;
    for (n, uname) in input.nodes.iter().zip(unique_names.iter()) {
        if input.selected == Some(n.name.as_str()) || input.selected == Some(n.id.as_str()) {
            selected_name = Some(uname.clone());
            break;
        }
    }

    let names: Vec<Value> = unique_names.iter().cloned().map(Value::from).collect();
    let mut groups = Vec::new();
    let mut auto = Mapping::new();
    auto.insert(Value::from("name"), Value::from("AUTO"));
    auto.insert(Value::from("type"), Value::from("url-test"));
    auto.insert(Value::from("url"), Value::from("https://www.gstatic.com/generate_204"));
    auto.insert(Value::from("interval"), Value::from(300));
    auto.insert(Value::from("tolerance"), Value::from(50));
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
    let mut sel: Vec<Value> = Vec::new();
    if let Some(s) = selected_name {
        sel.push(Value::from(s.clone()));
        sel.push(Value::from("AUTO"));
        for n in unique_names {
            if n != s {
                sel.push(Value::from(n));
            }
        }
    } else {
        sel.push(Value::from("AUTO"));
        sel.extend(names);
    }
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
    if input.mode == ProxyMode::Rule {
        rules.push(Value::from("GEOSITE,cn,DIRECT"));
        rules.push(Value::from("GEOIP,CN,DIRECT,no-resolve"));
    }
    rules.push(Value::from("MATCH,PROXY"));
    root.insert(Value::from("rules"), Value::Sequence(rules));

    serde_yaml::to_string(&Value::Mapping(root))
        .map_err(|e| crate::error::AppError::Message(e.to_string()))
}

fn disambiguate_names(nodes: &[Node]) -> Vec<String> {
    let reserved: HashSet<&'static str> = ["AUTO", "PROXY", "DIRECT", "REJECT"]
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

fn insert_alpn(m: &mut Mapping, alpn: &Option<String>) {
    if let Some(a) = alpn {
        let items: Vec<Value> = a
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Value::from(s.to_string()))
            .collect();
        if !items.is_empty() {
            m.insert(Value::from("alpn"), Value::Sequence(items));
        }
    }
}

fn insert_transport(m: &mut Mapping, n: &Node) {
    let Some(net) = n.network.as_deref() else {
        return;
    };
    let net = net.to_ascii_lowercase();
    m.insert(Value::from("network"), Value::from(net.clone()));
    match net.as_str() {
        "ws" => {
            let mut ws = Mapping::new();
            ws.insert(
                Value::from("path"),
                Value::from(n.path.clone().unwrap_or_else(|| "/".into())),
            );
            let host = n
                .host
                .clone()
                .or_else(|| n.sni.clone())
                .unwrap_or_else(|| n.server.clone());
            let mut headers = Mapping::new();
            headers.insert(Value::from("Host"), Value::from(host));
            ws.insert(Value::from("headers"), Value::Mapping(headers));
            if let Some(ed) = n.max_early_data {
                if ed > 0 {
                    ws.insert(Value::from("max-early-data"), Value::from(ed));
                    ws.insert(
                        Value::from("early-data-header-name"),
                        Value::from(
                            n.early_data_header_name
                                .as_deref()
                                .unwrap_or("Sec-WebSocket-Protocol"),
                        ),
                    );
                }
            }
            m.insert(Value::from("ws-opts"), Value::Mapping(ws));
        }
        "grpc" => {
            let mut grpc = Mapping::new();
            grpc.insert(
                Value::from("grpc-service-name"),
                Value::from(n.service_name.clone().or_else(|| n.path.clone()).unwrap_or_default()),
            );
            m.insert(Value::from("grpc-opts"), Value::Mapping(grpc));
        }
        _ => {}
    }
}

fn node_to_proxy(n: &Node, name: &str) -> Value {
    let mut m = Mapping::new();
    m.insert(Value::from("name"), Value::from(name));
    m.insert(Value::from("server"), Value::from(n.server.clone()));
    m.insert(Value::from("port"), Value::from(n.port));
    m.insert(Value::from("udp"), Value::from(n.udp));
    match n.protocol {
        Protocol::Vless => {
            m.insert(Value::from("type"), Value::from("vless"));
            m.insert(Value::from("uuid"), Value::from(n.uuid.clone().unwrap_or_default()));
            m.insert(Value::from("tls"), Value::from(n.tls || n.public_key.is_some()));
            if let Some(flow) = &n.flow {
                m.insert(Value::from("flow"), Value::from(flow.clone()));
            }
            if let Some(sni) = n.sni.as_ref().or(n.host.as_ref()) {
                m.insert(Value::from("servername"), Value::from(sni.clone()));
            }
            if let Some(fp) = &n.fingerprint {
                m.insert(Value::from("client-fingerprint"), Value::from(fp.clone()));
            }
            if let Some(pbk) = &n.public_key {
                let mut reality = Mapping::new();
                reality.insert(Value::from("public-key"), Value::from(pbk.clone()));
                if let Some(sid) = &n.short_id {
                    reality.insert(Value::from("short-id"), Value::from(sid.clone()));
                }
                m.insert(Value::from("reality-opts"), Value::Mapping(reality));
            }
            if n.skip_cert_verify {
                m.insert(Value::from("skip-cert-verify"), Value::from(true));
            }
            insert_alpn(&mut m, &n.alpn);
            insert_transport(&mut m, n);
        }
        Protocol::Vmess => {
            m.insert(Value::from("type"), Value::from("vmess"));
            m.insert(Value::from("uuid"), Value::from(n.uuid.clone().unwrap_or_default()));
            m.insert(Value::from("alterId"), Value::from(0));
            m.insert(
                Value::from("cipher"),
                Value::from(n.method.clone().unwrap_or_else(|| "auto".into())),
            );
            m.insert(Value::from("tls"), Value::from(n.tls));
            if let Some(sni) = n.sni.as_ref().or(n.host.as_ref()) {
                m.insert(Value::from("servername"), Value::from(sni.clone()));
            }
            if let Some(fp) = &n.fingerprint {
                m.insert(Value::from("client-fingerprint"), Value::from(fp.clone()));
            }
            if n.skip_cert_verify {
                m.insert(Value::from("skip-cert-verify"), Value::from(true));
            }
            insert_alpn(&mut m, &n.alpn);
            insert_transport(&mut m, n);
        }
        Protocol::Trojan => {
            m.insert(Value::from("type"), Value::from("trojan"));
            m.insert(
                Value::from("password"),
                Value::from(n.password.clone().unwrap_or_default()),
            );
            m.insert(
                Value::from("sni"),
                Value::from(
                    n.sni
                        .clone()
                        .or_else(|| n.host.clone())
                        .unwrap_or_else(|| n.server.clone()),
                ),
            );
            if let Some(fp) = &n.fingerprint {
                m.insert(Value::from("client-fingerprint"), Value::from(fp.clone()));
            }
            if n.skip_cert_verify {
                m.insert(Value::from("skip-cert-verify"), Value::from(true));
            }
            insert_alpn(&mut m, &n.alpn);
            insert_transport(&mut m, n);
        }
        Protocol::Shadowsocks => {
            m.insert(Value::from("type"), Value::from("ss"));
            m.insert(
                Value::from("cipher"),
                Value::from(n.method.clone().unwrap_or_default()),
            );
            m.insert(
                Value::from("password"),
                Value::from(n.password.clone().unwrap_or_default()),
            );
        }
        Protocol::Hysteria2 => {
            m.insert(Value::from("type"), Value::from("hysteria2"));
            m.insert(
                Value::from("password"),
                Value::from(n.password.clone().unwrap_or_default()),
            );
            m.insert(
                Value::from("sni"),
                Value::from(n.sni.clone().unwrap_or_else(|| n.server.clone())),
            );
            if n.skip_cert_verify {
                m.insert(Value::from("skip-cert-verify"), Value::from(true));
            }
            insert_alpn(&mut m, &n.alpn);
        }
        Protocol::Tuic => {
            m.insert(Value::from("type"), Value::from("tuic"));
            m.insert(Value::from("uuid"), Value::from(n.uuid.clone().unwrap_or_default()));
            m.insert(
                Value::from("password"),
                Value::from(n.password.clone().unwrap_or_default()),
            );
            m.insert(
                Value::from("sni"),
                Value::from(n.sni.clone().unwrap_or_else(|| n.server.clone())),
            );
            m.insert(
                Value::from("congestion-controller"),
                Value::from(n.congestion.clone().unwrap_or_else(|| "bbr".into())),
            );
            if n.skip_cert_verify {
                m.insert(Value::from("skip-cert-verify"), Value::from(true));
            }
            insert_alpn(&mut m, &n.alpn);
        }
        Protocol::Wireguard => {
            m.insert(Value::from("type"), Value::from("wireguard"));
            m.insert(
                Value::from("private-key"),
                Value::from(n.private_key.clone().unwrap_or_default()),
            );
            m.insert(
                Value::from("public-key"),
                Value::from(n.public_key.clone().unwrap_or_default()),
            );
            if let Some(ip) = &n.host {
                m.insert(Value::from("ip"), Value::from(ip.clone()));
            }
            if let Some(psk) = &n.short_id {
                m.insert(Value::from("preshared-key"), Value::from(psk.clone()));
            }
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
