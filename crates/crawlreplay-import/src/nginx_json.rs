use serde_json::Value;

use crawlreplay_core::{ImportFormat, ObservedRequest};

use crate::error::ImportError;
use crate::normalizer::{parse_request_target, redact_query};

/// Parser for Nginx JSON log format with configurable field mappings.
pub struct NginxJsonParser {
    source_id: String,
    next_record: u64,
    drop_client_ip: bool,
    field_map: JsonFieldMap,
}

/// Field mappings for Nginx JSON log format.
pub struct JsonFieldMap {
    pub time_local: String,
    pub remote_addr: String,
    pub request_method: String,
    pub request_uri: String,
    pub status: String,
    pub body_bytes_sent: String,
    pub http_user_agent: String,
    pub http_referer: String,
    pub server_name: String,
}

impl Default for JsonFieldMap {
    fn default() -> Self {
        Self {
            time_local: "time_local".into(),
            remote_addr: "remote_addr".into(),
            request_method: "request_method".into(),
            request_uri: "request_uri".into(),
            status: "status".into(),
            body_bytes_sent: "body_bytes_sent".into(),
            http_user_agent: "http_user_agent".into(),
            http_referer: "http_referer".into(),
            server_name: "server_name".into(),
        }
    }
}

impl NginxJsonParser {
    pub fn new(source_id: impl Into<String>, drop_client_ip: bool) -> Self {
        Self {
            source_id: source_id.into(),
            next_record: 1,
            drop_client_ip,
            field_map: JsonFieldMap::default(),
        }
    }

    pub fn with_field_map(mut self, field_map: JsonFieldMap) -> Self {
        self.field_map = field_map;
        self
    }

    /// Parse a single JSON log line.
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

        let method = self
            .get_str(obj, &self.field_map.request_method)
            .ok_or_else(|| ImportError::MalformedRecord {
                source_id: self.source_id.clone(),
                line: record_number,
                reason: format!("missing string field: {}", self.field_map.request_method),
            })?;
        let request_uri = self
            .get_str(obj, &self.field_map.request_uri)
            .ok_or_else(|| ImportError::MalformedRecord {
                source_id: self.source_id.clone(),
                line: record_number,
                reason: format!("missing string field: {}", self.field_map.request_uri),
            })?;
        let time_local = self.get_str(obj, &self.field_map.time_local);
        let remote_addr = self.get_str(obj, &self.field_map.remote_addr);
        let user_agent = self.get_str(obj, &self.field_map.http_user_agent);
        let server_name = self.get_str(obj, &self.field_map.server_name).unwrap_or("");

        let target =
            parse_request_target(request_uri).map_err(|reason| ImportError::MalformedRecord {
                source_id: self.source_id.clone(),
                line: record_number,
                reason,
            })?;

        Ok(Some(ObservedRequest {
            source_id: self.source_id.clone(),
            record_number,
            timestamp: time_local.map(|s| s.to_string()),
            source_ip: if self.drop_client_ip {
                None
            } else {
                remote_addr.map(|s| s.to_string())
            },
            method: method.to_string(),
            host: if server_name.is_empty() {
                target.host.unwrap_or_default()
            } else {
                server_name.to_string()
            },
            path: target.path,
            query_shape: redact_query(target.raw_query.as_deref()),
            raw_query: target.raw_query,
            user_agent: user_agent.map(|s| s.to_string()),
            format: ImportFormat::NginxJson,
        }))
    }

    fn get_str<'a>(&self, obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
        obj.get(key).and_then(|v| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_json_log() {
        let mut parser = NginxJsonParser::new("test.log", false);
        let line = r#"{"time_local":"10/Oct/2023:13:55:36 +0000","remote_addr":"192.168.1.1","request_method":"GET","request_uri":"/page?q=test","status":200,"body_bytes_sent":1234,"http_user_agent":"Googlebot/2.1","http_referer":"-","server_name":"example.com"}"#;

        let result = parser.parse_line(line).unwrap().unwrap();
        assert_eq!(result.method, "GET");
        assert_eq!(result.path, "/page");
        assert_eq!(result.query_shape, Some("q=<REDACTED>".to_string()));
        assert_eq!(result.host, "example.com");
    }

    #[test]
    fn test_parse_blank() {
        let mut parser = NginxJsonParser::new("test.log", false);
        assert!(parser.parse_line("").unwrap().is_none());
    }

    #[test]
    fn test_parse_invalid_json() {
        let mut parser = NginxJsonParser::new("test.log", false);
        assert!(parser.parse_line("{bad json}").is_err());
    }
}
