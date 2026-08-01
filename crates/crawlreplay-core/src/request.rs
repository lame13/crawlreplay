use serde::{Deserialize, Serialize};

/// A single observed request parsed from a server log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedRequest {
    /// Source file identifier.
    pub source_id: String,
    /// Line or record number within the source.
    pub record_number: u64,
    /// Request timestamp as RFC 3339 string.
    pub timestamp: Option<String>,
    /// Source IP address, present only when privacy mode permits retention.
    pub source_ip: Option<String>,
    /// HTTP method (GET, HEAD, etc.).
    pub method: String,
    /// Original host header value.
    pub host: String,
    /// Normalized request path.
    pub path: String,
    /// Redacted query shape (parameter names retained, values replaced).
    pub query_shape: Option<String>,
    /// Raw query retained only in memory for replay and never serialized.
    #[serde(skip)]
    pub raw_query: Option<String>,
    /// User-Agent claim string.
    pub user_agent: Option<String>,
    /// Import format that produced this record.
    pub format: ImportFormat,
}

/// The log format from which a request was parsed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ImportFormat {
    NginxCombined,
    NginxJson,
    CloudflareLogpush,
}

/// Supported log formats for CLI input.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LogFormat {
    NginxCombined,
    NginxJson,
    Cloudflare,
}

impl ObservedRequest {
    /// Return the full normalized path with redacted query shape.
    pub fn normalized_path(&self) -> String {
        match &self.query_shape {
            Some(qs) if !qs.is_empty() => format!("{}?{}", self.path, qs),
            _ => self.path.clone(),
        }
    }

    /// Return the original path and query used for policy matching.
    ///
    /// This value can contain sensitive query data and must stay in memory.
    /// Reports and fingerprints must use [`Self::normalized_path`] instead.
    pub fn policy_match_path(&self) -> String {
        match &self.raw_query {
            Some(query) if !query.is_empty() => format!("{}?{}", self.path, query),
            _ => self.path.clone(),
        }
    }

    /// Return the path and original query used for an HTTP replay.
    ///
    /// Callers must never place this value in reports, logs, or errors.
    pub fn fetch_path(&self, replay_query_values: bool) -> String {
        if replay_query_values {
            match &self.raw_query {
                Some(query) if !query.is_empty() => format!("{}?{}", self.path, query),
                _ => self.path.clone(),
            }
        } else {
            match &self.query_shape {
                Some(shape) if !shape.is_empty() => {
                    let empty_values = shape
                        .split('&')
                        .map(|part| {
                            let key = part.split_once('=').map_or(part, |(key, _)| key);
                            format!("{key}=")
                        })
                        .collect::<Vec<_>>()
                        .join("&");
                    format!("{}?{empty_values}", self.path)
                }
                _ => self.path.clone(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> ObservedRequest {
        ObservedRequest {
            source_id: "test".into(),
            record_number: 1,
            timestamp: None,
            source_ip: None,
            method: "GET".into(),
            host: "example.com".into(),
            path: "/page".into(),
            query_shape: Some("token=<REDACTED>&token=<REDACTED>".into()),
            raw_query: Some("token=secret&token=other".into()),
            user_agent: None,
            format: ImportFormat::NginxJson,
        }
    }

    #[test]
    fn query_values_are_empty_by_default_for_fetches() {
        assert_eq!(request().fetch_path(false), "/page?token=&token=");
    }

    #[test]
    fn raw_query_replay_requires_an_explicit_choice() {
        assert_eq!(request().fetch_path(true), "/page?token=secret&token=other");
    }

    #[test]
    fn policy_matching_uses_the_original_query_only_in_memory() {
        assert_eq!(
            request().policy_match_path(),
            "/page?token=secret&token=other"
        );
        assert!(!request().normalized_path().contains("secret"));
    }
}
