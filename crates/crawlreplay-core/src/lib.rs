//! Domain types, policy/release comparisons for crawlreplay.

mod comparator;
mod config;
mod error;
mod exit_code;
mod extractor;
mod fetcher;
mod finding;
mod identity;
mod policy;
mod release;
mod request;
mod robots;
mod threshold;

pub use comparator::{compare_observations, ComparisonSignal};
pub use config::{Config, OutputFormat};
pub use error::{CoreError, FetchError};
pub use exit_code::ExitCode;
pub use fetcher::{redact_url_for_output, Fetcher, FetcherConfig};
pub use finding::{rule_request_count, Finding, FindingRule, Severity};
pub use identity::{
    classify_crawler, crawler_token_from_user_agent, verify_identity, CrawlerFamily,
    CrawlerIdentity, IdentityVerdict,
};
pub use policy::{evaluate, TransitionCategory};
pub use release::{
    CrawlerExposure, HreflangLink, RedirectStep, ReleaseObservation, SnapshotEntry, SnapshotPack,
};
pub use request::{ImportFormat, LogFormat, ObservedRequest};
pub use robots::{RobotsMatcher, RobotsTxt};
pub use threshold::{
    apply_severity_overrides, evaluate_thresholds, ThresholdConfig, ThresholdOutcome,
};
