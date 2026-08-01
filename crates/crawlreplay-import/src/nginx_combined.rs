use once_cell::sync::Lazy;
use regex::Regex;

use crawlreplay_core::{ImportFormat, ObservedRequest};

use crate::error::ImportError;
use crate::normalizer::{parse_request_target, redact_query};

/// Nginx combined log format pattern.
///
/// Format: `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`
static COMBINED_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) \S+" (\d{3}) \d+ "([^"]*)" "([^"]*)""#)
        .expect("invalid combined log regex")
});

/// Parser for Nginx combined log format.
pub struct NginxCombinedParser {
    source_id: String,
    next_record: u64,
    drop_client_ip: bool,
}

impl NginxCombinedParser {
    pub fn new(source_id: impl Into<String>, drop_client_ip: bool) -> Self {
        Self {
            source_id: source_id.into(),
            next_record: 1,
            drop_client_ip,
        }
    }

    /// Parse a single line of Nginx combined log format.
    ///
    /// Returns `Ok(None)` for blank lines.
    pub fn parse_line(&mut self, line: &str) -> Result<Option<ObservedRequest>, ImportError> {
        let record_number = self.next_record;
        self.next_record += 1;

        self.parse_line_at(line, record_number)
    }

    pub(crate) fn parse_line_at(
        &self,
        line: &str,
        record_number: u64,
    ) -> Result<Option<ObservedRequest>, ImportError> {
        let line = line.trim();
        if line.is_empty() {
            return Ok(None);
        }

        let caps = COMBINED_RE
            .captures(line)
            .ok_or_else(|| ImportError::MalformedRecord {
                source_id: self.source_id.clone(),
                line: record_number,
                reason: "does not match Nginx combined format".into(),
            })?;

        let remote_addr = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let time_local = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let method = caps.get(3).map(|m| m.as_str()).unwrap_or("GET");
        let request_uri = caps.get(4).map(|m| m.as_str()).unwrap_or("/");
        let _status = caps.get(5).map(|m| m.as_str()).unwrap_or("200");
        let user_agent = caps.get(7).map(|m| m.as_str()).unwrap_or("");

        let target =
            parse_request_target(request_uri).map_err(|reason| ImportError::MalformedRecord {
                source_id: self.source_id.clone(),
                line: record_number,
                reason,
            })?;

        Ok(Some(ObservedRequest {
            source_id: self.source_id.clone(),
            record_number,
            timestamp: Some(time_local.to_string()),
            source_ip: if self.drop_client_ip {
                None
            } else {
                Some(remote_addr.to_string())
            },
            method: method.to_string(),
            host: target.host.unwrap_or_default(),
            path: target.path,
            query_shape: redact_query(target.raw_query.as_deref()),
            raw_query: target.raw_query,
            user_agent: if user_agent.is_empty() {
                None
            } else {
                Some(user_agent.to_string())
            },
            format: ImportFormat::NginxCombined,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_combined() {
        let mut parser = NginxCombinedParser::new("test.log", false);
        let line = r#"192.168.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET /catalog/widgets?id=123 HTTP/1.1" 200 2326 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)""#;

        let result = parser.parse_line(line).unwrap().unwrap();
        assert_eq!(result.method, "GET");
        assert_eq!(result.path, "/catalog/widgets");
        assert_eq!(result.query_shape, Some("id=<REDACTED>".to_string()));
        assert_eq!(result.raw_query.as_deref(), Some("id=123"));
        assert_eq!(result.source_ip, Some("192.168.1.1".to_string()));
        assert!(result.user_agent.unwrap().contains("Googlebot"));
    }

    #[test]
    fn test_parse_blank_line() {
        let mut parser = NginxCombinedParser::new("test.log", false);
        assert!(parser.parse_line("").unwrap().is_none());
        assert!(parser.parse_line("   ").unwrap().is_none());
    }

    #[test]
    fn test_parse_malformed() {
        let mut parser = NginxCombinedParser::new("test.log", false);
        assert!(parser.parse_line("not a log line").is_err());
    }

    #[test]
    fn test_drop_client_ip() {
        let mut parser = NginxCombinedParser::new("test.log", true);
        let line =
            r#"192.168.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET / HTTP/1.1" 200 100 "-" "bot""#;

        let result = parser.parse_line(line).unwrap().unwrap();
        assert!(result.source_ip.is_none());
    }
}
