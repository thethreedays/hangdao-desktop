use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<i64>,
}

/// 解析机场常见的 `Subscription-Userinfo` 响应头。
pub fn parse_subscription_userinfo(header: &str) -> UserInfo {
    let mut info = UserInfo::default();
    for part in header.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        let k = kv.next().unwrap_or("").trim().to_ascii_lowercase();
        let v = kv.next().unwrap_or("").trim();
        match k.as_str() {
            "upload" => info.upload = v.parse().ok(),
            "download" => info.download = v.parse().ok(),
            "total" => info.total = v.parse().ok(),
            "expire" => info.expire = v.parse().ok(),
            _ => {}
        }
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_userinfo() {
        let info = parse_subscription_userinfo(
            "upload=1; download=2; total=100; expire=1893456000",
        );
        assert_eq!(info.upload, Some(1));
        assert_eq!(info.download, Some(2));
        assert_eq!(info.total, Some(100));
        assert_eq!(info.expire, Some(1893456000));
    }
}
