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

/// 增量合并：已有节点保留 pin/favorite/latency 与原有顺序，新节点追加。
pub fn incremental_merge(existing: &[Node], incoming: Vec<Node>) -> Vec<Node> {
    let mut index_by_key: std::collections::HashMap<String, usize> =
        std::collections::HashMap::with_capacity(existing.len());
    let mut out: Vec<Node> = Vec::with_capacity(existing.len() + incoming.len());
    for n in existing {
        let key = n.fingerprint_key();
        if let std::collections::hash_map::Entry::Vacant(e) = index_by_key.entry(key) {
            e.insert(out.len());
            out.push(n.clone());
        }
    }
    for n in incoming {
        let key = n.fingerprint_key();
        if let Some(&idx) = index_by_key.get(&key) {
            let old = &mut out[idx];
            old.name = n.name;
            old.subscription_id = n.subscription_id.or_else(|| old.subscription_id.clone());
        } else {
            index_by_key.insert(key, out.len());
            out.push(n);
        }
    }
    out
}

/// 按订阅刷新并移除该订阅下已经消失的节点，保留其它订阅节点与原有顺序。
pub fn replace_subscription_nodes(
    existing: &[Node],
    subscription_id: &str,
    incoming: Vec<Node>,
) -> Vec<Node> {
    let others: Vec<Node> = existing
        .iter()
        .filter(|n| n.subscription_id.as_deref() != Some(subscription_id))
        .cloned()
        .collect();
    let old_sub_map: std::collections::HashMap<String, &Node> = existing
        .iter()
        .filter(|n| n.subscription_id.as_deref() == Some(subscription_id))
        .map(|n| (n.fingerprint_key(), n))
        .collect();
    let mut refreshed = Vec::with_capacity(incoming.len());
    for mut n in incoming {
        n.subscription_id = Some(subscription_id.to_string());
        if let Some(old) = old_sub_map.get(&n.fingerprint_key()) {
            n.id = old.id.clone();
            n.pinned = old.pinned;
            n.favorite = old.favorite;
            n.latency_ms = old.latency_ms;
        }
        refreshed.push(n);
    }
    incremental_merge(&others, refreshed)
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
            ech: None,
            fragment: false,
            max_early_data: None,
            early_data_header_name: None,
            service_name: None,
            packet_encoding: None,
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

    #[test]
    fn keeps_distinct_proxyip_paths() {
        let mut a = node("A", "cf.example");
        a.protocol = Protocol::Vless;
        a.path = Some("/proxyip=1.1.1.1:443".into());
        let mut b = a.clone();
        b.name = "B".into();
        b.path = Some("/proxyip=2.2.2.2:443".into());
        assert_eq!(dedupe_nodes(vec![a, b]).len(), 2);
    }
}
