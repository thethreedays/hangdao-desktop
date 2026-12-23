//! 日志脱敏：UUID、Bearer、订阅 token、密码不得落入明文日志。

use regex::Regex;
use std::sync::OnceLock;

fn patterns() -> &'static [Regex] {
    static PATS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            Regex::new(r"(?i)(authorization:\s*bearer\s+)[A-Za-z0-9._\-]+").unwrap(),
            Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}").unwrap(),
            Regex::new(r"(?i)(token|secret|password|passwd|pwd|uuid|id)=([^\s&]+)").unwrap(),
            Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}").unwrap(),
            Regex::new(r"(?i)(https?://[^\s]+[?&](?:token|key|auth)=)[^&\s]+").unwrap(),
            Regex::new(r"ss://[A-Za-z0-9+/=_\-]+").unwrap(),
            Regex::new(r"vmess://[A-Za-z0-9+/=_\-]+").unwrap(),
        ]
    })
}

pub fn redact(input: &str) -> String {
    let mut out = input.to_string();
    for (i, re) in patterns().iter().enumerate() {
        out = match i {
            0 | 1 => re.replace_all(&out, "${1}***").into_owned(),
            2 => re.replace_all(&out, "${1}=***").into_owned(),
            4 => re.replace_all(&out, "${1}***").into_owned(),
            _ => re.replace_all(&out, "***").into_owned(),
        };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_uuid_and_bearer() {
        let raw = "auth Authorization: Bearer abcdef123456 uuid 123e4567-e89b-12d3-a456-426614174000";
        let out = redact(raw);
        assert!(!out.contains("abcdef123456"));
        assert!(!out.contains("123e4567-e89b-12d3-a456-426614174000"));
        assert!(out.contains("***"));
    }

    #[test]
    fn redacts_share_links_and_query_token() {
        let raw = "fetch https://example.com/sub?token=supersecret ss://YWVzLTEyOC1nY206cGFzcw==";
        let out = redact(raw);
        assert!(!out.contains("supersecret"));
        assert!(!out.contains("YWVzLTEyOC1nY206cGFzcw"));
    }
}
