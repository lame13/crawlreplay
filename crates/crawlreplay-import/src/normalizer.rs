use crawlreplay_core::CoreError;

/// Parsed, safe HTTP request-target fields.
pub(crate) struct RequestTarget {
    pub host: Option<String>,
    pub path: String,
    pub raw_query: Option<String>,
}

/// Parse an origin-form or absolute-form HTTP request target.
pub(crate) fn parse_request_target(raw: &str) -> Result<RequestTarget, String> {
    if raw.bytes().any(|byte| byte <= b' ' || byte == 0x7f) {
        return Err("request target must not contain spaces or control bytes".to_string());
    }
    if raw.contains('#') {
        return Err("request target must not contain a fragment".to_string());
    }

    if !raw.starts_with('/') {
        let url = url::Url::parse(raw).map_err(|_| "invalid absolute request target")?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err("request target must be origin-form or an HTTP(S) URL".to_string());
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("request target must not contain credentials".to_string());
        }
        let host = url[url::Position::BeforeHost..url::Position::AfterPort].to_string();
        return Ok(RequestTarget {
            host: Some(host),
            path: url.path().to_string(),
            raw_query: url.query().map(str::to_string),
        });
    }

    let (path, raw_query) = match raw.split_once('?') {
        Some((path, query)) => (path, Some(query.to_string())),
        None => (raw, None),
    };

    Ok(RequestTarget {
        host: None,
        path: path.to_string(),
        raw_query,
    })
}

/// Normalize a URL according to the crawlreplay contract.
///
/// - Lowercase scheme and host.
/// - Remove fragments.
/// - Normalize default ports.
/// - Preserve path semantics.
pub fn normalize_url(raw: &str) -> Result<String, CoreError> {
    let mut url = url::Url::parse(raw).map_err(|e| CoreError::InvalidUrl(format!("{raw}: {e}")))?;

    // Lowercase scheme.
    let _scheme = url.scheme().to_lowercase();
    // url crate doesn't let us set scheme directly, so we work with the string.
    let _normalized = url.to_string();

    // Remove fragment.
    url.set_fragment(None);

    // Normalize default ports.
    let default_port = match url.scheme() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };
    if let Some(default) = default_port {
        if url.port() == Some(default) {
            url.set_port(None).ok();
        }
    }

    // Lowercase host.
    if let Some(host) = url.host_str().map(|h| h.to_lowercase()) {
        url.set_host(Some(&host))
            .map_err(|e| CoreError::Normalization(e.to_string()))?;
    }

    Ok(url.to_string())
}

/// Redact query values while retaining parameter names and structure.
///
/// Replaces each query value with `<REDACTED>` while preserving parameter names
/// and their order. Returns `None` if the query is empty or absent.
pub fn redact_query(query: Option<&str>) -> Option<String> {
    let query = query?;
    if query.is_empty() {
        return None;
    }

    let parts: Vec<String> = query
        .split('&')
        .map(|pair| {
            if let Some((key, _value)) = pair.split_once('=') {
                format!("{key}=<REDACTED>")
            } else {
                // Key-only parameter.
                format!("{pair}=<REDACTED>")
            }
        })
        .collect();

    Some(parts.join("&"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_query_basic() {
        let result = redact_query(Some("id=123&name=test"));
        assert_eq!(result, Some("id=<REDACTED>&name=<REDACTED>".to_string()));
    }

    #[test]
    fn test_redact_query_empty() {
        assert_eq!(redact_query(None), None);
        assert_eq!(redact_query(Some("")), None);
    }

    #[test]
    fn test_redact_query_no_value() {
        let result = redact_query(Some("key"));
        assert_eq!(result, Some("key=<REDACTED>".to_string()));
    }

    #[test]
    fn test_redact_preserves_structure() {
        let result = redact_query(Some("a=1&b=2&c=3"));
        assert_eq!(
            result,
            Some("a=<REDACTED>&b=<REDACTED>&c=<REDACTED>".to_string())
        );
    }

    #[test]
    fn request_target_accepts_case_insensitive_http_scheme() {
        let target = parse_request_target("HTTP://Example.COM/page?q=1").unwrap();
        assert_eq!(target.host.as_deref(), Some("example.com"));
        assert_eq!(target.path, "/page");
        assert_eq!(target.raw_query.as_deref(), Some("q=1"));
    }

    #[test]
    fn request_target_rejects_credentials_and_controls() {
        assert!(parse_request_target("https://user@example.com/page").is_err());
        assert!(parse_request_target("/page with-space").is_err());
        assert!(parse_request_target("ftp://example.com/file").is_err());
    }
}
