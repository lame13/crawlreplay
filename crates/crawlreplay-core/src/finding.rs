use serde::{Deserialize, Serialize};

/// Severity level of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info = 0,
    Warning = 1,
    Error = 2,
    Critical = 3,
}

/// Built-in finding rule identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingRule {
    /// Historically crawled URL changed from success to 4xx/5xx.
    StatusRegression,
    /// Baseline fetch succeeds and candidate fetch fails.
    CandidateFailure,
    /// Baseline URL could not be fetched, so no comparison was possible.
    BaselineFailure,
    /// Final redirect destination changed.
    RedirectChanged,
    /// Redirect chain length increased beyond threshold.
    RedirectChainGrew,
    /// Canonical removed, multiplied, invalidated, or changed.
    CanonicalChanged,
    /// Candidate canonical leaks the preview origin.
    CanonicalLeak,
    /// Indexable baseline becomes noindex.
    NewlyNoindex,
    /// Crawler-specific robots directive becomes more restrictive.
    NewlyBlocked,
    /// Crawler-specific robots directive becomes less restrictive.
    NewlyAllowed,
    /// Hreflang alternate removed or leaks the preview origin.
    HreflangChanged,
    /// Schema type removed.
    SchemaTypeRemoved,
    /// Content fingerprint changed materially.
    ContentChanged,
}

impl FindingRule {
    pub fn id(&self) -> &'static str {
        match self {
            Self::StatusRegression => "status_regression",
            Self::CandidateFailure => "candidate_failure",
            Self::BaselineFailure => "baseline_failure",
            Self::RedirectChanged => "redirect_changed",
            Self::RedirectChainGrew => "redirect_chain_grew",
            Self::CanonicalChanged => "canonical_changed",
            Self::CanonicalLeak => "canonical_leak",
            Self::NewlyNoindex => "newly_noindex",
            Self::NewlyBlocked => "newly_blocked",
            Self::NewlyAllowed => "newly_allowed",
            Self::HreflangChanged => "hreflang_changed",
            Self::SchemaTypeRemoved => "schema_type_removed",
            Self::ContentChanged => "content_changed",
        }
    }

    pub fn default_severity(&self) -> Severity {
        match self {
            Self::StatusRegression => Severity::Error,
            Self::CandidateFailure => Severity::Error,
            Self::BaselineFailure => Severity::Error,
            Self::RedirectChanged => Severity::Warning,
            Self::RedirectChainGrew => Severity::Warning,
            Self::CanonicalChanged => Severity::Warning,
            Self::CanonicalLeak => Severity::Critical,
            Self::NewlyNoindex => Severity::Error,
            Self::NewlyBlocked => Severity::Error,
            Self::NewlyAllowed => Severity::Info,
            Self::HreflangChanged => Severity::Warning,
            Self::SchemaTypeRemoved => Severity::Warning,
            Self::ContentChanged => Severity::Info,
        }
    }
}

/// A comparison finding produced by policy or release replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Stable rule identifier (e.g., "newly_blocked", "status_regression").
    pub rule_id: String,
    /// Deterministic fingerprint for deduplication.
    pub fingerprint: String,
    pub severity: Severity,
    /// Crawler identity associated with this finding.
    pub crawler: Option<String>,
    /// The affected request or URL.
    pub url: String,
    /// Evidence before the change.
    pub before: Option<String>,
    /// Evidence after the change.
    pub after: Option<String>,
    /// Human-readable explanation.
    pub explanation: String,
    /// References to source records.
    pub source_refs: Vec<String>,
    /// Deterministic sort key for stable output ordering.
    pub sort_key: String,
    /// Number of requests this finding represents.
    pub request_count: u64,
    /// Path cohorts that contain the affected URL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cohorts: Vec<String>,
}

/// Count the historical traffic affected by one rule. Multiple details about
/// the same URL and crawler represent the same group of requests.
pub fn rule_request_count(findings: &[&Finding]) -> u64 {
    let mut traffic = std::collections::BTreeMap::new();
    for finding in findings {
        let count = traffic.entry((&finding.url, &finding.crawler)).or_insert(0);
        *count = finding.request_count.max(*count);
    }
    traffic.values().sum()
}
