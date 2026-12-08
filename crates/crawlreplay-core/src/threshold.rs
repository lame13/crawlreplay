use serde::{Deserialize, Serialize};

use std::collections::{BTreeMap, HashSet};

use crate::finding::{Finding, Severity};

/// Threshold configuration for CI pass/fail decisions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ThresholdConfig {
    pub fail: BTreeMap<String, RuleThreshold>,
    pub severity_overrides: Vec<SeverityOverride>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuleThreshold {
    pub identity: Option<String>,
    pub cohort: Option<String>,
    pub unique_urls: Option<usize>,
    pub weighted_requests: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeverityOverride {
    pub rule_id: String,
    pub severity: String,
}

/// Outcome of threshold evaluation.
#[derive(Debug)]
pub struct ThresholdOutcome {
    /// Whether any threshold was exceeded.
    pub failed: bool,
    /// Reasons for failure.
    pub reasons: Vec<String>,
}

/// Evaluate findings against threshold configuration.
pub fn evaluate_thresholds(findings: &[Finding], config: &ThresholdConfig) -> ThresholdOutcome {
    let mut reasons = Vec::new();

    for (rule_id, threshold) in &config.fail {
        evaluate_rule_threshold(findings, rule_id, threshold, &mut reasons);
    }

    ThresholdOutcome {
        failed: !reasons.is_empty(),
        reasons,
    }
}

/// Apply configured severity overrides after validating all rule IDs and levels.
pub fn apply_severity_overrides(
    findings: &mut [Finding],
    config: &ThresholdConfig,
) -> Result<(), String> {
    for (rule_id, threshold) in &config.fail {
        if !is_known_rule(rule_id) {
            return Err(format!("unknown threshold rule: {rule_id}"));
        }
        if threshold.unique_urls.is_none() && threshold.weighted_requests.is_none() {
            return Err(format!(
                "threshold rule {rule_id} must set unique_urls or weighted_requests"
            ));
        }
    }

    for severity_override in &config.severity_overrides {
        if !is_known_rule(&severity_override.rule_id) {
            return Err(format!(
                "unknown severity override rule: {}",
                severity_override.rule_id
            ));
        }
        let severity = parse_severity(&severity_override.severity).ok_or_else(|| {
            format!(
                "invalid severity '{}' for rule {}",
                severity_override.severity, severity_override.rule_id
            )
        })?;

        for finding in findings
            .iter_mut()
            .filter(|finding| finding.rule_id == severity_override.rule_id)
        {
            finding.severity = severity;
            let suffix = finding
                .sort_key
                .split_once(':')
                .map_or(finding.sort_key.as_str(), |(_, suffix)| suffix);
            finding.sort_key = format!("{:04}:{suffix}", severity as u8);
        }
    }

    findings.sort_by(|left, right| left.sort_key.cmp(&right.sort_key));
    Ok(())
}

fn evaluate_rule_threshold(
    findings: &[Finding],
    rule_id: &str,
    threshold: &RuleThreshold,
    reasons: &mut Vec<String>,
) {
    let matching: Vec<&Finding> = findings
        .iter()
        .filter(|finding| finding.rule_id == rule_id)
        .filter(|finding| {
            threshold.identity.as_ref().is_none_or(|identity| {
                finding.crawler.as_ref().is_some_and(|crawler| {
                    crawler.to_lowercase().contains(&identity.to_lowercase())
                })
            })
        })
        .filter(|finding| {
            threshold.cohort.as_ref().is_none_or(|cohort| {
                finding
                    .cohorts
                    .iter()
                    .any(|value| value.eq_ignore_ascii_case(cohort))
            })
        })
        .collect();

    if let Some(limit) = threshold.unique_urls {
        let unique_urls = matching
            .iter()
            .map(|finding| finding.url.as_str())
            .collect::<HashSet<_>>()
            .len();
        if unique_urls >= limit {
            reasons.push(format!(
                "{rule_id}: {unique_urls} unique URLs (threshold: {limit})"
            ));
        }
    }

    if let Some(limit) = threshold.weighted_requests {
        let total_requests = crate::rule_request_count(&matching);
        if total_requests >= limit {
            reasons.push(format!(
                "{rule_id}: {total_requests} weighted requests (threshold: {limit})"
            ));
        }
    }
}

fn parse_severity(value: &str) -> Option<Severity> {
    match value.to_ascii_lowercase().as_str() {
        "info" => Some(Severity::Info),
        "warning" => Some(Severity::Warning),
        "error" => Some(Severity::Error),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

fn is_known_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "status_regression"
            | "candidate_failure"
            | "baseline_failure"
            | "redirect_changed"
            | "redirect_chain_grew"
            | "canonical_changed"
            | "canonical_leak"
            | "newly_noindex"
            | "newly_blocked"
            | "newly_allowed"
            | "hreflang_changed"
            | "schema_type_removed"
            | "content_changed"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(rule_id: &str, url: &str, count: u64) -> Finding {
        Finding {
            rule_id: rule_id.into(),
            fingerprint: format!("{rule_id}:{url}"),
            severity: Severity::Warning,
            crawler: Some("Google".into()),
            url: url.into(),
            before: None,
            after: None,
            explanation: "test".into(),
            source_refs: vec![],
            sort_key: format!("0001:{rule_id}:{url}"),
            request_count: count,
            cohorts: vec!["products".into()],
        }
    }

    #[test]
    fn counts_unique_urls_instead_of_findings() {
        let findings = vec![
            finding("newly_blocked", "/same", 1),
            finding("newly_blocked", "/same", 2),
        ];
        let config = ThresholdConfig {
            fail: [(
                "newly_blocked".to_string(),
                RuleThreshold {
                    unique_urls: Some(2),
                    ..RuleThreshold::default()
                },
            )]
            .into_iter()
            .collect(),
            ..ThresholdConfig::default()
        };
        assert!(!evaluate_thresholds(&findings, &config).failed);
    }

    #[test]
    fn multiple_hreflang_findings_count_each_crawlers_traffic_once() {
        let google = finding("hreflang_changed", "/page", 3);
        let mut bing = google.clone();
        bing.crawler = Some("Bing".into());
        bing.request_count = 2;
        let findings = [google.clone(), google, bing];
        let mut threshold = RuleThreshold {
            weighted_requests: Some(6),
            ..Default::default()
        };
        let mut reasons = Vec::new();
        evaluate_rule_threshold(&findings, "hreflang_changed", &threshold, &mut reasons);
        assert!(reasons.is_empty());
        threshold.weighted_requests = Some(5);
        evaluate_rule_threshold(&findings, "hreflang_changed", &threshold, &mut reasons);
        assert_eq!(reasons.len(), 1);
    }

    #[test]
    fn applies_severity_override() {
        let mut findings = vec![finding("newly_blocked", "/page", 1)];
        let config = ThresholdConfig {
            severity_overrides: vec![SeverityOverride {
                rule_id: "newly_blocked".into(),
                severity: "critical".into(),
            }],
            ..ThresholdConfig::default()
        };
        apply_severity_overrides(&mut findings, &config).unwrap();
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn cohort_filter_limits_threshold_counts() {
        let findings = vec![finding("newly_blocked", "/page", 1)];
        let config = ThresholdConfig {
            fail: [(
                "newly_blocked".to_string(),
                RuleThreshold {
                    cohort: Some("articles".to_string()),
                    unique_urls: Some(1),
                    ..RuleThreshold::default()
                },
            )]
            .into_iter()
            .collect(),
            ..ThresholdConfig::default()
        };
        assert!(!evaluate_thresholds(&findings, &config).failed);
    }
}
