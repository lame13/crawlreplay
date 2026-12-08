use crate::finding::{Finding, FindingRule, Severity};
use crate::release::{HreflangLink, ReleaseObservation};

/// A comparison signal between baseline and candidate observations.
#[derive(Debug, Clone)]
pub enum ComparisonSignal {
    StatusChanged {
        before: u16,
        after: Option<u16>,
    },
    CandidateFailed,
    RedirectChanged {
        before: String,
        after: String,
    },
    RedirectChainGrew {
        before_len: usize,
        after_len: usize,
    },
    CanonicalChanged {
        before: Option<String>,
        after: Option<String>,
    },
    CanonicalLeak {
        leak_origin: String,
    },
    NewlyNoindex {
        was_indexable: bool,
        is_indexable: bool,
    },
    HreflangRemoved {
        removed: Vec<HreflangLink>,
    },
    HreflangLeak {
        leak_origin: String,
    },
    SchemaTypeRemoved {
        before: Vec<String>,
        after: Vec<String>,
    },
    ContentChanged,
}

/// Compare baseline and candidate observations, producing findings.
pub fn compare_observations(
    url: &str,
    baseline: &ReleaseObservation,
    candidate: &ReleaseObservation,
    candidate_origin: Option<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    // A snapshot can be compared with a later deployment on the same origin.
    let candidate_origin = candidate_origin.filter(|origin| !url_has_origin(url, origin));

    // Status comparison.
    findings.extend(compare_status(url, baseline, candidate));

    // Redirect comparison.
    findings.extend(compare_redirects(
        url,
        baseline,
        candidate,
        candidate_origin,
    ));

    // Canonical comparison.
    findings.extend(compare_canonical(
        url,
        baseline,
        candidate,
        candidate_origin,
    ));

    // Indexability comparison.
    findings.extend(compare_indexability(url, baseline, candidate));

    // Hreflang comparison.
    findings.extend(compare_hreflang(url, baseline, candidate, candidate_origin));

    // Schema type comparison.
    findings.extend(compare_schema_types(url, baseline, candidate));

    // Content fingerprint comparison.
    findings.extend(compare_content(url, baseline, candidate));

    findings.sort_by(|left, right| left.sort_key.cmp(&right.sort_key));
    findings
}

fn compare_status(
    url: &str,
    baseline: &ReleaseObservation,
    candidate: &ReleaseObservation,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    match (baseline.status, candidate.status) {
        (Some(before), Some(after)) => {
            let before_class = status_class(before);
            let after_class = status_class(after);

            // Success -> 4xx/5xx is a regression.
            if before_class == 2 && (after_class == 4 || after_class == 5) {
                findings.push(Finding {
                    rule_id: FindingRule::StatusRegression.id().to_string(),
                    fingerprint: format!("status_regression:{url}:{before}:{after}"),
                    severity: FindingRule::StatusRegression.default_severity(),
                    crawler: None,
                    url: url.to_string(),
                    before: Some(before.to_string()),
                    after: Some(after.to_string()),
                    explanation: format!("Status changed from {before} to {after}"),
                    source_refs: vec![],
                    sort_key: format!(
                        "{:04}:status_regression:{url}",
                        FindingRule::StatusRegression.default_severity() as u8
                    ),
                    request_count: 1,
                    cohorts: vec![],
                });
            }
        }
        (Some(_), None) => {
            // Baseline succeeded but candidate failed to get a response.
            findings.push(Finding {
                rule_id: FindingRule::CandidateFailure.id().to_string(),
                fingerprint: format!("candidate_failure:{url}"),
                severity: FindingRule::CandidateFailure.default_severity(),
                crawler: None,
                url: url.to_string(),
                before: baseline.status.map(|s| s.to_string()),
                after: candidate
                    .error
                    .clone()
                    .or_else(|| Some("no response".into())),
                explanation: "Baseline fetch succeeded but candidate fetch failed".to_string(),
                source_refs: vec![],
                sort_key: format!(
                    "{:04}:candidate_failure:{url}",
                    FindingRule::CandidateFailure.default_severity() as u8
                ),
                request_count: 1,
                cohorts: vec![],
            });
        }
        _ => {}
    }

    findings
}

fn compare_redirects(
    url: &str,
    baseline: &ReleaseObservation,
    candidate: &ReleaseObservation,
    candidate_origin: Option<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let baseline_dest = baseline
        .redirects
        .last()
        .map_or_else(|| baseline.requested_url.clone(), |step| step.to.clone());
    let candidate_dest = candidate
        .redirects
        .last()
        .map_or_else(|| candidate.requested_url.clone(), |step| step.to.clone());
    let candidate_dest = candidate_origin.map_or(candidate_dest.clone(), |origin| {
        map_candidate_url_to_public(&candidate_dest, url, origin)
    });

    if baseline_dest != candidate_dest {
        findings.push(Finding {
            rule_id: FindingRule::RedirectChanged.id().to_string(),
            fingerprint: format!("redirect_changed:{url}"),
            severity: FindingRule::RedirectChanged.default_severity(),
            crawler: None,
            url: url.to_string(),
            before: Some(baseline_dest.clone()),
            after: Some(candidate_dest.clone()),
            explanation: format!(
                "Final destination changed from {baseline_dest} to {candidate_dest}"
            ),
            source_refs: vec![],
            sort_key: format!(
                "{:04}:redirect_changed:{url}",
                FindingRule::RedirectChanged.default_severity() as u8
            ),
            request_count: 1,
            cohorts: vec![],
        });
    }

    // Check redirect chain length growth.
    let baseline_len = baseline.redirects.len();
    let candidate_len = candidate.redirects.len();
    if candidate_len > baseline_len && candidate_len > 3 {
        findings.push(Finding {
            rule_id: FindingRule::RedirectChainGrew.id().to_string(),
            fingerprint: format!("redirect_chain_grew:{url}"),
            severity: FindingRule::RedirectChainGrew.default_severity(),
            crawler: None,
            url: url.to_string(),
            before: Some(baseline_len.to_string()),
            after: Some(candidate_len.to_string()),
            explanation: format!("Redirect chain grew from {baseline_len} to {candidate_len} hops"),
            source_refs: vec![],
            sort_key: format!(
                "{:04}:redirect_chain_grew:{url}",
                FindingRule::RedirectChainGrew.default_severity() as u8
            ),
            request_count: 1,
            cohorts: vec![],
        });
    }

    findings
}

fn compare_canonical(
    url: &str,
    baseline: &ReleaseObservation,
    candidate: &ReleaseObservation,
    candidate_origin: Option<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let (Some(after), Some(origin)) = (&candidate.canonical, candidate_origin) {
        let baseline_already_uses_origin = baseline
            .canonical
            .as_deref()
            .is_some_and(|before| url_has_origin(before, origin));
        if url_has_origin(after, origin) && !baseline_already_uses_origin {
            findings.push(Finding {
                rule_id: FindingRule::CanonicalLeak.id().to_string(),
                fingerprint: format!("canonical_leak:{url}"),
                severity: FindingRule::CanonicalLeak.default_severity(),
                crawler: None,
                url: url.to_string(),
                before: baseline.canonical.clone(),
                after: Some(after.clone()),
                explanation: format!("Canonical points to the candidate origin: {after}"),
                source_refs: vec![],
                sort_key: format!(
                    "{:04}:canonical_leak:{url}",
                    FindingRule::CanonicalLeak.default_severity() as u8
                ),
                request_count: 1,
                cohorts: vec![],
            });
        }
    }

    match (&baseline.canonical, &candidate.canonical) {
        (Some(before), Some(after)) => {
            let normalized_after = candidate_origin.map_or_else(
                || after.clone(),
                |origin| map_candidate_url_to_public(after, url, origin),
            );

            if before != after && before != &normalized_after {
                findings.push(Finding {
                    rule_id: FindingRule::CanonicalChanged.id().to_string(),
                    fingerprint: format!("canonical_changed:{url}"),
                    severity: FindingRule::CanonicalChanged.default_severity(),
                    crawler: None,
                    url: url.to_string(),
                    before: Some(before.clone()),
                    after: Some(normalized_after),
                    explanation: "Canonical link changed".to_string(),
                    source_refs: vec![],
                    sort_key: format!(
                        "{:04}:canonical_changed:{url}",
                        FindingRule::CanonicalChanged.default_severity() as u8
                    ),
                    request_count: 1,
                    cohorts: vec![],
                });
            }
        }
        (Some(before), None) => {
            findings.push(Finding {
                rule_id: FindingRule::CanonicalChanged.id().to_string(),
                fingerprint: format!("canonical_removed:{url}"),
                severity: FindingRule::CanonicalChanged.default_severity(),
                crawler: None,
                url: url.to_string(),
                before: Some(before.clone()),
                after: Some("removed".to_string()),
                explanation: "Canonical link was removed".to_string(),
                source_refs: vec![],
                sort_key: format!(
                    "{:04}:canonical_changed:{url}",
                    FindingRule::CanonicalChanged.default_severity() as u8
                ),
                request_count: 1,
                cohorts: vec![],
            });
        }
        (None, Some(after)) => {
            let normalized_after = candidate_origin.map_or_else(
                || after.clone(),
                |origin| map_candidate_url_to_public(after, url, origin),
            );
            findings.push(Finding {
                rule_id: FindingRule::CanonicalChanged.id().to_string(),
                fingerprint: format!("canonical_added:{url}"),
                severity: FindingRule::CanonicalChanged.default_severity(),
                crawler: None,
                url: url.to_string(),
                before: None,
                after: Some(normalized_after),
                explanation: "Canonical link was added".to_string(),
                source_refs: vec![],
                sort_key: format!(
                    "{:04}:canonical_changed:{url}",
                    FindingRule::CanonicalChanged.default_severity() as u8
                ),
                request_count: 1,
                cohorts: vec![],
            });
        }
        (None, None) => {}
    }

    findings
}

fn compare_indexability(
    url: &str,
    baseline: &ReleaseObservation,
    candidate: &ReleaseObservation,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let (Some(true), Some(false)) = (baseline.indexable, candidate.indexable) {
        findings.push(Finding {
            rule_id: FindingRule::NewlyNoindex.id().to_string(),
            fingerprint: format!("newly_noindex:{url}"),
            severity: FindingRule::NewlyNoindex.default_severity(),
            crawler: None,
            url: url.to_string(),
            before: Some("indexable".to_string()),
            after: Some("noindex".to_string()),
            explanation: "Page changed from indexable to noindex".to_string(),
            source_refs: vec![],
            sort_key: format!(
                "{:04}:newly_noindex:{url}",
                FindingRule::NewlyNoindex.default_severity() as u8
            ),
            request_count: 1,
            cohorts: vec![],
        });
    }

    findings
}

fn compare_hreflang(
    url: &str,
    baseline: &ReleaseObservation,
    candidate: &ReleaseObservation,
    candidate_origin: Option<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let baseline_links: std::collections::BTreeMap<&str, &str> = baseline
        .hreflang
        .iter()
        .map(|link| (link.lang.as_str(), link.href.as_str()))
        .collect();
    let candidate_links: std::collections::BTreeMap<&str, &str> = candidate
        .hreflang
        .iter()
        .map(|link| (link.lang.as_str(), link.href.as_str()))
        .collect();
    let changed: Vec<&str> = baseline_links
        .iter()
        .filter_map(|(lang, href)| {
            let matches = candidate_links.get(lang).is_some_and(|after| {
                after == href
                    || candidate_origin.is_some_and(|origin| {
                        map_candidate_url_to_public(after, url, origin) == *href
                    })
            });
            (!matches).then_some(*lang)
        })
        .collect();

    if !changed.is_empty() {
        findings.push(Finding {
            rule_id: FindingRule::HreflangChanged.id().to_string(),
            fingerprint: format!("hreflang_changed:{url}"),
            severity: FindingRule::HreflangChanged.default_severity(),
            crawler: None,
            url: url.to_string(),
            before: Some(
                baseline
                    .hreflang
                    .iter()
                    .map(|h| h.lang.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            after: Some(
                candidate
                    .hreflang
                    .iter()
                    .map(|h| h.lang.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            explanation: format!(
                "{} hreflang alternate(s) were removed or changed",
                changed.len()
            ),
            source_refs: vec![],
            sort_key: format!(
                "{:04}:hreflang_changed:{url}",
                FindingRule::HreflangChanged.default_severity() as u8
            ),
            request_count: 1,
            cohorts: vec![],
        });
    }

    // Check for origin leaks in hreflang.
    if let Some(origin) = candidate_origin {
        for h in &candidate.hreflang {
            if url_has_origin(&h.href, origin)
                && !baseline
                    .hreflang
                    .iter()
                    .any(|link| link.lang == h.lang && url_has_origin(&link.href, origin))
            {
                findings.push(Finding {
                    rule_id: FindingRule::HreflangChanged.id().to_string(),
                    fingerprint: format!("hreflang_leak:{url}:{}", h.lang),
                    severity: Severity::Critical,
                    crawler: None,
                    url: url.to_string(),
                    before: None,
                    after: Some(h.href.clone()),
                    explanation: format!("Hreflang {} leaks candidate origin", h.lang),
                    source_refs: vec![],
                    sort_key: format!("{:04}:hreflang_leak:{url}", Severity::Critical as u8),
                    request_count: 1,
                    cohorts: vec![],
                });
            }
        }
    }

    findings
}

fn compare_schema_types(
    url: &str,
    baseline: &ReleaseObservation,
    candidate: &ReleaseObservation,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let baseline_types: std::collections::HashSet<&str> =
        baseline.schema_types.iter().map(|s| s.as_str()).collect();
    let candidate_types: std::collections::HashSet<&str> =
        candidate.schema_types.iter().map(|s| s.as_str()).collect();

    let mut removed: Vec<&str> = baseline_types
        .difference(&candidate_types)
        .copied()
        .collect();
    removed.sort_unstable();

    if !removed.is_empty() {
        findings.push(Finding {
            rule_id: FindingRule::SchemaTypeRemoved.id().to_string(),
            fingerprint: format!("schema_type_removed:{url}"),
            severity: FindingRule::SchemaTypeRemoved.default_severity(),
            crawler: None,
            url: url.to_string(),
            before: Some(baseline.schema_types.join(", ")),
            after: Some(candidate.schema_types.join(", ")),
            explanation: format!("Schema types removed: {}", removed.join(", ")),
            source_refs: vec![],
            sort_key: format!(
                "{:04}:schema_type_removed:{url}",
                FindingRule::SchemaTypeRemoved.default_severity() as u8
            ),
            request_count: 1,
            cohorts: vec![],
        });
    }

    findings
}

fn compare_content(
    url: &str,
    baseline: &ReleaseObservation,
    candidate: &ReleaseObservation,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    match (
        &baseline.content_fingerprint,
        &candidate.content_fingerprint,
    ) {
        (Some(before), Some(after)) if before != after => {
            findings.push(Finding {
                rule_id: FindingRule::ContentChanged.id().to_string(),
                fingerprint: format!("content_changed:{url}"),
                severity: FindingRule::ContentChanged.default_severity(),
                crawler: None,
                url: url.to_string(),
                before: Some(before.clone()),
                after: Some(after.clone()),
                explanation: "Content fingerprint changed".to_string(),
                source_refs: vec![],
                sort_key: format!(
                    "{:04}:content_changed:{url}",
                    FindingRule::ContentChanged.default_severity() as u8
                ),
                request_count: 1,
                cohorts: vec![],
            });
        }
        _ => {}
    }

    findings
}

fn status_class(status: u16) -> u8 {
    match status {
        200..=299 => 2,
        300..=399 => 3,
        400..=499 => 4,
        500..=599 => 5,
        _ => 0,
    }
}

fn map_candidate_url_to_public(
    candidate: &str,
    public_url: &str,
    candidate_origin: &str,
) -> String {
    let Ok(mut candidate_url) = url::Url::parse(candidate) else {
        return candidate.to_string();
    };
    let Ok(candidate_origin) = url::Url::parse(candidate_origin) else {
        return candidate.to_string();
    };
    let Ok(public_url) = url::Url::parse(public_url) else {
        return candidate.to_string();
    };
    if candidate_url.origin() != candidate_origin.origin() {
        return candidate.to_string();
    }

    if candidate_url.set_scheme(public_url.scheme()).is_err()
        || candidate_url.set_host(public_url.host_str()).is_err()
        || candidate_url.set_port(public_url.port()).is_err()
    {
        return candidate.to_string();
    }
    crate::fetcher::redact_url_for_output(candidate_url.as_str())
}

fn url_has_origin(value: &str, expected_origin: &str) -> bool {
    match (url::Url::parse(value), url::Url::parse(expected_origin)) {
        (Ok(value), Ok(expected)) => value.origin() == expected.origin(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(requested_url: &str) -> ReleaseObservation {
        ReleaseObservation {
            requested_url: requested_url.to_string(),
            fetch_url: None,
            method: "GET".to_string(),
            status: Some(200),
            redirects: vec![],
            canonical: None,
            robots_meta: vec![],
            x_robots_tags: vec![],
            hreflang: vec![],
            schema_types: vec![],
            indexable: Some(true),
            content_fingerprint: None,
            timing_ms: None,
            error: None,
        }
    }

    #[test]
    fn equivalent_candidate_urls_are_mapped_to_the_public_origin() {
        let public = "https://www.example.com/page";
        let mut baseline = observation(public);
        baseline.canonical = Some(public.to_string());
        let mut candidate = observation("https://preview.example.net/page");
        candidate.canonical = Some("https://preview.example.net/page".to_string());

        let findings = compare_observations(
            public,
            &baseline,
            &candidate,
            Some("https://preview.example.net"),
        );

        assert!(!findings
            .iter()
            .any(|finding| finding.rule_id == "canonical_changed"));
        assert!(findings
            .iter()
            .any(|finding| finding.rule_id == "canonical_leak"));
    }

    #[test]
    fn an_added_candidate_canonical_is_reported_and_leak_checked() {
        let public = "https://www.example.com/page";
        let baseline = observation(public);
        let mut candidate = observation("https://preview.example.net/page");
        candidate.canonical = Some("https://preview.example.net/page".to_string());

        let findings = compare_observations(
            public,
            &baseline,
            &candidate,
            Some("https://preview.example.net"),
        );

        assert!(findings
            .iter()
            .any(|finding| finding.rule_id == "canonical_changed"));
        assert!(findings
            .iter()
            .any(|finding| finding.rule_id == "canonical_leak"));
        assert!(findings
            .iter()
            .all(|finding| { !finding.after.as_deref().unwrap_or_default().contains('?') }));
    }

    #[test]
    fn new_links_to_the_public_site_are_not_preview_leaks() {
        let public = "https://example.com/page";
        let baseline = observation(public);
        let mut candidate = observation(public);
        candidate.canonical = Some(public.into());
        candidate.hreflang.push(HreflangLink {
            lang: "en".into(),
            href: public.into(),
        });
        let findings =
            compare_observations(public, &baseline, &candidate, Some("https://example.com"));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "canonical_changed");
    }

    #[test]
    fn an_existing_hreflang_leak_does_not_hide_another_language() {
        let public = "https://example.com/page";
        let preview = "https://preview.example/page";
        let mut baseline = observation(public);
        baseline.hreflang.push(HreflangLink {
            lang: "en".into(),
            href: preview.into(),
        });
        let mut candidate = baseline.clone();
        candidate.hreflang.push(HreflangLink {
            lang: "fr".into(),
            href: preview.into(),
        });
        let findings = compare_observations(
            public,
            &baseline,
            &candidate,
            Some("https://preview.example"),
        );
        assert_eq!(findings.len(), 1);
        let leaks: Vec<_> = findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .collect();
        assert_eq!(leaks.len(), 1);
        assert!(leaks[0].fingerprint.ends_with(":fr"));
    }

    #[test]
    fn success_to_server_error_is_a_status_regression() {
        let public = "https://www.example.com/page";
        let baseline = observation(public);
        let mut candidate = observation("https://preview.example.net/page");
        candidate.status = Some(503);

        let findings = compare_observations(
            public,
            &baseline,
            &candidate,
            Some("https://preview.example.net"),
        );
        assert!(findings
            .iter()
            .any(|finding| finding.rule_id == "status_regression"));
    }

    #[test]
    fn candidate_mapping_keeps_redacted_queries_stable() {
        let mapped = map_candidate_url_to_public(
            "https://preview.example.net/page?token=<REDACTED>",
            "https://www.example.com/page?token=<REDACTED>",
            "https://preview.example.net",
        );
        assert_eq!(mapped, "https://www.example.com/page?token=<REDACTED>");
    }
}
