use crate::models::Node;
use std::collections::HashSet;

/// 按协议+地址+凭据去重，保留先出现的节点（增量更新时旧节点优先）。
pub fn dedupe_nodes(nodes: Vec<Node>) -> Vec<Node> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for n in nodes {
        if seen.insert(n.fingerprint_key()) {
            out.push(n);
        }
    }
    out
}

/// 增量合并：已有节点保留 pin/favorite/latency，新节点追加。
pub fn incremental_merge(existing: &[Node], incoming: Vec<Node>) -> Vec<Node> {
    let mut map: std::collections::HashMap<String, Node> = existing
        .iter()
        .cloned()
        .map(|n| (n.fingerprint_key(), n))
        .collect();
    for n in incoming {
        let key = n.fingerprint_key();
        if let Some(old) = map.get_mut(&key) {
            old.name = n.name;
            old.subscription_id = n.subscription_id.or(old.subscription_id.clone());
        } else {
            map.insert(key, n);
        }
    }
    let mut out: Vec<Node> = map.into_values().collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Protocol;

    fn node(name: &str, server: &str) -> Node {
        Node {
            id: name.into(),
            name: name.into(),
            protocol: Protocol::Trojan,
            server: server.into(),
            port: 443,
            uuid: None,
            password: Some("p".into()),
            method: None,
            tls: true,
            sni: Some(server.into()),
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

    #[test]
    fn dedupes_same_endpoint() {
        let a = node("A", "a.example");
        let b = node("B", "a.example");
        let c = node("C", "c.example");
        let out = dedupe_nodes(vec![a, b, c]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].name, "A");
    }
}
