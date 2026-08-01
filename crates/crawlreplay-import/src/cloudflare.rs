use serde_json::Value;

use crawlreplay_core::{ImportFormat, ObservedRequest};

use crate::error::ImportError;
use crate::normalizer::{parse_request_target, redact_query};

/// Parser for Cloudflare Logpush HTTP request log format.
pub struct CloudflareParser {
    source_id: String,
    next_record: u64,
    drop_client_ip: bool,
}

impl CloudflareParser {
    pub fn new(source_id: impl Into<String>, drop_client_ip: bool) -> Self {
        Self {
            source_id: source_id.into(),
            next_record: 1,
            drop_client_ip,
        }
    }

    /// Parse a single Cloudflare Logpush JSON record.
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

        let value: Value =
            serde_json::from_str(line).map_err(|e| ImportError::MalformedRecord {
                source_id: self.source_id.clone(),
                line: record_number,
                reason: format!("invalid JSON: {e}"),
            })?;

        let obj = value
            .as_object()
            .ok_or_else(|| ImportError::MalformedRecord {
                source_id: self.source_id.clone(),
                line: record_number,
                reason: "expected JSON object".into(),
            })?;

        let method =
            get_cf_str(obj, "ClientRequestMethod").ok_or_else(|| ImportError::MalformedRecord {
                source_id: self.source_id.clone(),
                line: record_number,
                reason: "missing string field: ClientRequestMethod".to_string(),
            })?;
        let request_uri =
            get_cf_str(obj, "ClientRequestURI").ok_or_else(|| ImportError::MalformedRecord {
                source_id: self.source_id.clone(),
                line: record_number,
                reason: "missing string field: ClientRequestURI".to_string(),
            })?;
        let client_ip = get_cf_str(obj, "ClientIP");
        let user_agent = get_cf_str(obj, "ClientRequestUserAgent");
        let host = get_cf_str(obj, "ClientRequestHost").unwrap_or("");

        let target =
            parse_request_target(request_uri).map_err(|reason| ImportError::MalformedRecord {
                source_id: self.source_id.clone(),
                line: record_number,
                reason,
            })?;

        Ok(Some(ObservedRequest {
            source_id: self.source_id.clone(),
            record_number,
            timestamp: get_cf_str(obj, "EdgeStartTimestamp").map(|s| s.to_string()),
            source_ip: if self.drop_client_ip {
                None
            } else {
                client_ip.map(|s| s.to_string())
            },
            method: method.to_string(),
            host: if host.is_empty() {
                target.host.unwrap_or_default()
            } else {
                host.to_string()
            },
            path: target.path,
            query_shape: redact_query(target.raw_query.as_deref()),
            raw_query: target.raw_query,
            user_agent: user_agent.map(|s| s.to_string()),
            format: ImportFormat::CloudflareLogpush,
        }))
    }
}

fn get_cf_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(|value| value.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cloudflare() {
        let mut parser = CloudflareParser::new("test.log", false);
        let line = r#"{"ClientIP":"203.0.113.1","ClientRequestHost":"example.com","ClientRequestMethod":"GET","ClientRequestURI":"/path?q=1","EdgeResponseStatus":200,"ClientRequestUserAgent":"Googlebot/2.1","RayID":"abc123"}"#;

        let result = parser.parse_line(line).unwrap().unwrap();
        assert_eq!(result.method, "GET");
        assert_eq!(result.path, "/path");
        assert_eq!(result.query_shape, Some("q=<REDACTED>".to_string()));
        assert_eq!(result.host, "example.com");
        assert_eq!(result.source_ip, Some("203.0.113.1".to_string()));
    }

    #[test]
    fn test_parse_blank() {
        let mut parser = CloudflareParser::new("test.log", false);
        assert!(parser.parse_line("").unwrap().is_none());
    }
}
