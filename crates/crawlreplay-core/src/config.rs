use serde::{Deserialize, Serialize};

use crate::threshold::ThresholdConfig;

/// Resolved configuration for a crawlreplay run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Drop client IP addresses from output.
    pub drop_client_ip: bool,
    /// Output format.
    pub format: OutputFormat,
    /// Maximum concurrent requests (release replay).
    pub concurrency: usize,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
    /// Max response body bytes.
    pub max_response_bytes: u64,
    /// Max redirect hops.
    pub max_redirects: usize,
    /// Requests per second limit.
    pub requests_per_second: f64,
    /// Max URLs to sample for release replay.
    pub max_urls: Option<usize>,
    /// Deterministic sampling seed.
    pub seed: u64,
    /// Crawler identity verification mode.
    pub verify_mode: VerifyMode,
    /// Threshold configuration.
    pub thresholds: ThresholdConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OutputFormat {
    Terminal,
    Json,
    Markdown,
    Sarif,
    Html,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum VerifyMode {
    /// Use IP range verification where available.
    Auto,
    /// Trust User-Agent claims only.
    Claimed,
    /// Hard fail when verification data is stale.
    Strict,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            drop_client_ip: true,
            format: OutputFormat::Terminal,
            concurrency: 10,
            timeout_secs: 30,
            max_response_bytes: 5 * 1024 * 1024, // 5 MiB
            max_redirects: 10,
            requests_per_second: 10.0,
            max_urls: None,
            seed: 42,
            verify_mode: VerifyMode::Auto,
            thresholds: ThresholdConfig::default(),
        }
    }
}

impl Config {
    /// Create a policy-specific config from CLI args.
    pub fn policy(drop_client_ip: bool, format: OutputFormat) -> Self {
        Self {
            drop_client_ip,
            format,
            ..Default::default()
        }
    }

    /// Create a release-specific config from CLI args.
    pub fn release(
        drop_client_ip: bool,
        format: OutputFormat,
        concurrency: usize,
        timeout_secs: u64,
        max_urls: Option<usize>,
        requests_per_second: f64,
    ) -> Self {
        Self {
            drop_client_ip,
            format,
            concurrency,
            timeout_secs,
            max_urls,
            requests_per_second,
            ..Default::default()
        }
    }
}
