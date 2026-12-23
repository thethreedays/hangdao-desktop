pub mod mihomo;
pub mod singbox;

use crate::dns::reject_plaintext_dns;
use crate::error::AppResult;
use crate::models::{CoreKind, Node, ProxyMode, SecuritySettings};

#[derive(Debug, Clone)]
pub struct BuildInput<'a> {
    pub nodes: &'a [Node],
    pub selected: Option<&'a str>,
    pub settings: &'a SecuritySettings,
    pub tun: bool,
    pub mode: ProxyMode,
    pub clash_secret: &'a str,
}

pub fn build_config(core: CoreKind, input: &BuildInput<'_>) -> AppResult<String> {
    reject_plaintext_dns(&input.settings.dns_servers)?;
    match core {
        CoreKind::SingBox => singbox::build(input),
        CoreKind::Mihomo => mihomo::build(input),
    }
}
