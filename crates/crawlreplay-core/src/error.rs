use thiserror::Error;

/// Errors originating from core domain operations.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    #[error("normalization failed: {0}")]
    Normalization(String),

    #[error("robots parse error at line {line}: {reason}")]
    RobotsParse { line: usize, reason: String },

    #[error("extraction failed: {0}")]
    Extraction(String),

    #[error("fetch error: {0}")]
    Fetch(#[from] FetchError),
}

/// Errors from HTTP fetching.
#[derive(Debug, Error)]
pub enum FetchError {
    #[error("network error: {0}")]
    Network(String),

    #[error("timeout after {0}ms")]
    Timeout(u64),

    #[error("response too large: {0} bytes")]
    ResponseTooLarge(u64),

    #[error("too many redirects: {0}")]
    TooManyRedirects(usize),

    #[error("blocked target: {0}")]
    BlockedTarget(String),

    #[error("unsupported scheme: {0}")]
    UnsupportedScheme(String),

    #[error("request build error: {0}")]
    RequestBuild(String),
}
