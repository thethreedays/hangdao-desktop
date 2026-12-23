//! 日志脱敏：UUID、Bearer、订阅 token、密码与分享链接不得落入明文日志。

use regex::Regex;
use std::sync::OnceLock;

fn patterns() -> &'static [(Regex, &'static str)] {
    static PATS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            (
                Regex::new(r"(?i)(authorization:\s*bearer\s+)[A-Za-z0-9._\-]+").unwrap(),
                "${1}***",
            ),
            (
                Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}").unwrap(),
                "${1}***",
            ),
            (
                Regex::new(
                    r"(?i)(token|secret|password|passwd|pwd|uuid|id|psk|pbk|sid|auth|key)=([^\s&]+)",
                )
                .unwrap(),
                "${1}=***",
            ),
            (
                Regex::new(
                    r#"(?i)("(?:password|passwd|secret|uuid|private_key|pre_shared_key|token|auth)"\s*:\s*")[^"]*(")"#,
                )
                .unwrap(),
                "${1}***${2}",
            ),
            (
                Regex::new(
                    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                )
                .unwrap(),
                "***",
            ),
            (
                Regex::new(r"(?i)(https?://[^\s]+[?&](?:token|key|auth)=)[^&\s]+").unwrap(),
                "${1}***",
            ),
            (
                Regex::new(
                    r"(?i)\b(?:ss|vmess|vless|trojan|hysteria2|hy2|tuic|wireguard|wg)://[^\s#]+(?:#[^\s]*)?",
                )
                .unwrap(),
                "***",
            ),
            (
                Regex::new(r"(?i)(https?://)[^/@\s]+:[^/@\s]+@").unwrap(),
                "${1}***@",
            ),
        ]
    })
}

pub fn redact(input: &str) -> String {
    let mut out = input.to_string();
    for (re, rep) in patterns() {
        out = re.replace_all(&out, *rep).into_owned();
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
        let raw = "fetch https://example.com/sub?token=supersecret ss://YWVzLTEyOC1nY206cGFzcw== vless://abc@host:443?pbk=secretpbk#tag trojan://pw@h:443#n";
        let out = redact(raw);
        assert!(!out.contains("supersecret"));
        assert!(!out.contains("YWVzLTEyOC1nY206cGFzcw"));
        assert!(!out.contains("secretpbk"));
        assert!(!out.contains("trojan://pw"));
    }

    #[test]
    fn redacts_json_secrets() {
        let raw = r#"{"secret":"myclashsecret","password":"pw1","private_key":"pk1"}"#;
        let out = redact(raw);
        assert!(!out.contains("myclashsecret"));
        assert!(!out.contains("pw1"));
        assert!(!out.contains("pk1"));
    }
}
