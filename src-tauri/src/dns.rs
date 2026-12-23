//! DNS 安全策略：只接受加密上游（DoH/DoT/DoQ），明文 53 端口一律拒绝。

use crate::error::{AppError, AppResult};
use url::Url;

const ENCRYPTED_SCHEMES: &[&str] = &["https", "tls", "quic", "h3", "sdns"];

pub fn is_encrypted_dns(server: &str) -> bool {
    let s = server.trim();
    if s.is_empty() {
        return false;
    }
    // 无 scheme 的 IP / host 视为明文 UDP/53。
    if !s.contains("://") {
        return false;
    }
    if let Ok(u) = Url::parse(s) {
        return ENCRYPTED_SCHEMES.contains(&u.scheme());
    }
    let lower = s.to_ascii_lowercase();
    ENCRYPTED_SCHEMES
        .iter()
        .any(|sch| lower.starts_with(&format!("{sch}://")))
}

pub fn reject_plaintext_dns(servers: &[String]) -> AppResult<()> {
    if servers.is_empty() {
        return Err(AppError::PlaintextDns("DNS 服务器列表不能为空".into()));
    }
    for s in servers {
        if !is_encrypted_dns(s) {
            return Err(AppError::PlaintextDns(s.clone()));
        }
    }
    Ok(())
}

pub fn default_doh() -> Vec<String> {
    vec![
        "https://1.1.1.1/dns-query".into(),
        "https://8.8.8.8/dns-query".into(),
    ]
}

pub fn default_dot() -> Vec<String> {
    vec!["tls://1.1.1.1".into(), "tls://8.8.8.8".into()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_plain_ip_and_udp() {
        assert!(!is_encrypted_dns("8.8.8.8"));
        assert!(!is_encrypted_dns("udp://1.1.1.1"));
        assert!(!is_encrypted_dns("tcp://8.8.8.8"));
        assert!(reject_plaintext_dns(&["8.8.8.8".into()]).is_err());
        assert!(reject_plaintext_dns(&[]).is_err());
    }

    #[test]
    fn accepts_doh_dot() {
        assert!(is_encrypted_dns("https://1.1.1.1/dns-query"));
        assert!(is_encrypted_dns("tls://8.8.8.8"));
        reject_plaintext_dns(&default_doh()).unwrap();
    }
}
