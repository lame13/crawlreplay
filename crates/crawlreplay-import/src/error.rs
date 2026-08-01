use thiserror::Error;

/// Errors originating from log import and parsing.
#[derive(Debug, Error)]
pub enum ImportError {
    #[error("malformed record at {source_id}:{line}: {reason}")]
    MalformedRecord {
        source_id: String,
        line: u64,
        reason: String,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("decompression error: {0}")]
    Decompression(String),

    #[error("record at {source_id}:{line} exceeds the {limit_bytes}-byte limit")]
    RecordTooLarge {
        source_id: String,
        line: u64,
        limit_bytes: usize,
    },

    #[error("malformed record threshold exceeded: {count} errors in {source_id}")]
    ThresholdExceeded { source_id: String, count: usize },
}
