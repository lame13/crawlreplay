//! Streaming log parsers and normalization for crawlreplay.

mod cloudflare;
mod error;
mod nginx_combined;
mod nginx_json;
mod normalizer;
mod reader;

pub use cloudflare::CloudflareParser;
pub use error::ImportError;
pub use nginx_combined::NginxCombinedParser;
pub use nginx_json::NginxJsonParser;
pub use normalizer::{normalize_url, redact_query};
pub use reader::LogReader;

use crawlreplay_core::{LogFormat, ObservedRequest};

/// Stateful parser that preserves source record numbers and locks automatic
/// detection to the first non-blank record in a source.
pub struct LogParser {
    format: Option<LogFormat>,
    next_record: u64,
    combined: NginxCombinedParser,
    nginx_json: NginxJsonParser,
    cloudflare: CloudflareParser,
}

impl LogParser {
    pub fn new(source_id: impl Into<String>, drop_ip: bool, format: Option<LogFormat>) -> Self {
        let source_id = source_id.into();
        Self {
            format,
            next_record: 1,
            combined: NginxCombinedParser::new(&source_id, drop_ip),
            nginx_json: NginxJsonParser::new(&source_id, drop_ip),
            cloudflare: CloudflareParser::new(source_id, drop_ip),
        }
    }

    pub fn parse_line(&mut self, line: &str) -> Result<Option<ObservedRequest>, ImportError> {
        let record_number = self.next_record;
        self.next_record += 1;

        if line.trim().is_empty() {
            return Ok(None);
        }

        let format = self.format.clone().unwrap_or_else(|| detect_format(line));
        self.format = Some(format.clone());
        match format {
            LogFormat::NginxCombined => self.combined.parse_line_at(line, record_number),
            LogFormat::NginxJson => self.nginx_json.parse_line_at(line, record_number),
            LogFormat::Cloudflare => self.cloudflare.parse_line_at(line, record_number),
        }
    }
}

fn detect_format(line: &str) -> LogFormat {
    if !line.trim_start().starts_with('{') {
        return LogFormat::NginxCombined;
    }

    let is_cloudflare = serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|value| value.as_object().cloned())
        .is_some_and(|object| {
            object.contains_key("ClientRequestURI") || object.contains_key("ClientRequestMethod")
        });
    if is_cloudflare {
        LogFormat::Cloudflare
    } else {
        LogFormat::NginxJson
    }
}

/// Parse a single log line, using explicit format or auto-detection.
///
/// When `format` is `None`, detects Nginx combined text or inspects JSON field
/// names to distinguish Nginx JSON from Cloudflare Logpush. Returns `Ok(None)`
/// for blank lines.
pub fn parse_line(
    source_id: &str,
    line: &str,
    drop_ip: bool,
    format: &Option<LogFormat>,
) -> Result<Option<ObservedRequest>, ImportError> {
    LogParser::new(source_id, drop_ip, format.clone()).parse_line(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_line_auto_detect_combined() {
        let line = r#"192.168.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET /page HTTP/1.1" 200 100 "-" "Googlebot/2.1""#;
        let result = parse_line("test", line, false, &None).unwrap().unwrap();
        assert_eq!(result.method, "GET");
        assert_eq!(result.path, "/page");
    }

    #[test]
    fn test_parse_line_auto_detect_json() {
        let line = r#"{"request_method":"GET","request_uri":"/page","http_user_agent":"bot"}"#;
        let result = parse_line("test", line, false, &None).unwrap().unwrap();
        assert_eq!(result.method, "GET");
        assert_eq!(result.path, "/page");
    }

    #[test]
    fn test_parse_line_explicit_format() {
        let line = r#"{"ClientRequestMethod":"GET","ClientRequestURI":"/page","ClientRequestHost":"example.com"}"#;
        let result = parse_line("test", line, false, &Some(LogFormat::Cloudflare))
            .unwrap()
            .unwrap();
        assert_eq!(result.method, "GET");
        assert_eq!(result.path, "/page");
    }

    #[test]
    fn test_parse_line_blank() {
        let result = parse_line("test", "", false, &None).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_auto_detect_cloudflare_json() {
        let line = r#"{"ClientRequestMethod":"GET","ClientRequestURI":"/page","ClientRequestHost":"example.com"}"#;
        let result = parse_line("test", line, true, &None).unwrap().unwrap();
        assert!(matches!(
            result.format,
            crawlreplay_core::ImportFormat::CloudflareLogpush
        ));
    }

    #[test]
    fn test_stateful_parser_preserves_record_numbers() {
        let mut parser = LogParser::new("test", true, Some(LogFormat::NginxJson));
        assert!(parser.parse_line("").unwrap().is_none());
        let result = parser
            .parse_line(r#"{"request_method":"GET","request_uri":"/page"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(result.record_number, 2);
    }

    #[test]
    fn automatic_detection_is_locked_for_the_source() {
        let mut parser = LogParser::new("test", true, None);
        parser
            .parse_line(r#"{"request_method":"GET","request_uri":"/page"}"#)
            .unwrap();
        let error = parser
            .parse_line(r#"{"ClientRequestMethod":"GET","ClientRequestURI":"/other"}"#)
            .unwrap_err();
        assert!(error.to_string().contains("request_method"));
    }
}
