use serde::{Deserialize, Serialize};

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
