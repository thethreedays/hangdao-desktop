use crate::subscription::parse::parse_share_link;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;

/// 订阅正文可能是明文多行链接，也可能是整包 Base64。
pub fn decode_subscription_body(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed
        .lines()
        .map(str::trim)
        .any(|l| !l.is_empty() && !l.starts_with('#') && l.contains("://"))
    {
        return trimmed.to_string();
    }
    let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned));
    if let Ok(bytes) = decoded {
        if let Ok(text) = String::from_utf8(bytes) {
            let inner = text.trim();
            if inner.contains("://") || inner.contains("proxies:") || inner.starts_with('{') {
                return text;
            }
        }
    }
    trimmed.to_string()
}

#[allow(dead_code)]
fn _keep() {
    let _ = parse_share_link;
}
