use serde::{Deserialize, Serialize};

use crate::identity::CrawlerIdentity;

/// Observations from fetching a URL for release comparison.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseObservation {
    /// The public URL that was requested.
    pub requested_url: String,
    /// The actual URL after redirects, if different.
    pub fetch_url: Option<String>,
    /// HTTP method used.
    pub method: String,
    /// Final response status code.
    pub status: Option<u16>,
    /// Bounded redirect trace.
    pub redirects: Vec<RedirectStep>,
    /// Canonical link target, if present.
    pub canonical: Option<String>,
    /// Robots meta tag directives.
    pub robots_meta: Vec<String>,
    /// X-Robots-Tag header directives.
    pub x_robots_tags: Vec<String>,
    /// Normalized hreflang links.
    pub hreflang: Vec<HreflangLink>,
    /// Schema.org @type values found.
    pub schema_types: Vec<String>,
    /// Whether the page is indexable based on directives.
    pub indexable: Option<bool>,
    /// Normalized content fingerprint.
    pub content_fingerprint: Option<String>,
    /// Fetch timing in milliseconds.
    pub timing_ms: Option<u64>,
    /// Error encountered during fetch, if any.
    pub error: Option<String>,
}

/// A single redirect step in a redirect chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectStep {
    pub from: String,
    pub to: String,
    pub status: u16,
}

/// A hreflang link found in the document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HreflangLink {
    pub lang: String,
    pub href: String,
}

/// Crawler traffic represented by a sampled URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlerExposure {
    pub identity: CrawlerIdentity,
    pub request_count: u64,
}

impl CrawlerExposure {
    pub fn report_key(&self) -> String {
        self.identity.report_label()
    }
}

/// Versioned, privacy-safe baseline observations stored by `snapshot create`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotPack {
    pub schema_version: String,
    pub tool_version: String,
    pub origin: String,
    pub entries: Vec<SnapshotEntry>,
}

/// A single baseline URL in a snapshot pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotEntry {
    pub public_url: String,
    pub request_count: u64,
    pub crawlers: Vec<CrawlerExposure>,
    pub observation: Option<ReleaseObservation>,
    pub error: Option<String>,
}

impl SnapshotPack {
    pub const SCHEMA_VERSION: &'static str = "1.0.0";

    pub fn new(origin: impl Into<String>, entries: Vec<SnapshotEntry>) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION.to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            origin: origin.into(),
            entries,
        }
    }
}
