use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    Wireguard,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Vless => "vless",
            Protocol::Vmess => "vmess",
            Protocol::Trojan => "trojan",
            Protocol::Shadowsocks => "ss",
            Protocol::Hysteria2 => "hysteria2",
            Protocol::Tuic => "tuic",
            Protocol::Wireguard => "wireguard",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub alpn: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub short_id: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub congestion: Option<String>,
    #[serde(default)]
    pub udp: bool,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub ech: Option<String>,
    #[serde(default)]
    pub fragment: bool,
    #[serde(default)]
    pub max_early_data: Option<u32>,
    #[serde(default)]
    pub early_data_header_name: Option<String>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub packet_encoding: Option<String>,
}

impl Node {
    pub fn fingerprint_key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.protocol.as_str(),
            self.server.to_ascii_lowercase(),
            self.port,
            self.uuid.as_deref().unwrap_or_default(),
            self.password.as_deref().unwrap_or_default(),
            self.sni.as_deref().unwrap_or_default().to_ascii_lowercase(),
            self.network.as_deref().unwrap_or_default().to_ascii_lowercase(),
            self.path.as_deref().unwrap_or_default(),
            self.host.as_deref().unwrap_or_default().to_ascii_lowercase(),
            self.alpn.as_deref().unwrap_or_default().to_ascii_lowercase(),
            self.flow.as_deref().unwrap_or_default(),
            self.public_key.as_deref().unwrap_or_default(),
            self.short_id.as_deref().unwrap_or_default(),
            self.ech.as_deref().unwrap_or_default().to_ascii_lowercase(),
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub upload: Option<u64>,
    #[serde(default)]
    pub download: Option<u64>,
    #[serde(default)]
    pub total: Option<u64>,
    #[serde(default)]
    pub expire: Option<i64>,
    #[serde(default)]
    pub updated_at: Option<i64>,
    #[serde(default)]
    pub fetch_route: FetchRoute,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum FetchRoute {
    #[default]
    Auto,
    Direct,
    Proxy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CoreKind {
    #[default]
    SingBox,
    Mihomo,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    #[default]
    Rule,
    Global,
    Direct,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecuritySettings {
    pub dns_servers: Vec<String>,
    pub fake_ip: bool,
    pub lan_share: bool,
    pub mixed_port: u16,
    pub clash_port: u16,
    pub intranet_cidrs: Vec<String>,
    pub intranet_domains: Vec<String>,
    pub content_blocking: bool,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            dns_servers: crate::dns::default_doh(),
            fake_ip: false,
            lan_share: false,
            mixed_port: 7890,
            clash_port: 9090,
            intranet_cidrs: vec![],
            intranet_domains: vec![],
            content_blocking: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeFlags {
    pub system_proxy: bool,
    pub tun: bool,
    pub core: CoreKind,
    pub mode: ProxyMode,
    pub selected_node: Option<String>,
}

impl Default for RuntimeFlags {
    fn default() -> Self {
        Self {
            system_proxy: false,
            tun: false,
            core: CoreKind::SingBox,
            mode: ProxyMode::Rule,
            selected_node: None,
        }
    }
}

pub const PRIVATE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];
