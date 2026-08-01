use serde::{Deserialize, Serialize};

use crate::finding::{Finding, Severity};
use crate::identity::{CrawlerIdentity, IdentityVerdict};
use crate::request::ObservedRequest;
use crate::robots::RobotsMatcher;

/// The result of evaluating a crawler request against a robots policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDecision {
    /// Normalized crawler token used for matching.
    pub crawler_token: String,
    /// Normalized URL evaluated.
    pub url: String,
    /// Whether the request is allowed.
    pub allowed: bool,
    /// The rule that determined the outcome.
    pub winning_rule: Option<WinningRule>,
    /// Diagnostics from policy parsing (invalid records, unsupported directives).
    pub diagnostics: Vec<String>,
    /// Number of requests this URL/crawler combination represents.
    pub request_count: u64,
}

/// Details of the rule that determined a policy decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinningRule {
    /// The rule text.
    pub rule: String,
    /// Source file or identifier where the rule was defined.
    pub source: String,
    /// Line number within the source.
    pub line_number: u64,
    /// Match length used for specificity ranking.
    pub match_length: usize,
}

/// Transition categories for policy comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransitionCategory {
    /// Was allowed, now blocked.
    NewlyBlocked,
    /// Was blocked, now allowed.
    NewlyAllowed,
    /// Was blocked, still blocked.
    UnchangedBlocked,
    /// Was allowed, still allowed.
    UnchangedAllowed,
    /// Policy or request is invalid; cannot determine.
    Indeterminate,
}

/// Evaluate all requests against both old and new robots policies.
///
/// Returns findings for policy transitions.
pub fn evaluate(
    requests: &[ObservedRequest],
    old_matcher: &RobotsMatcher,
    new_matcher: &RobotsMatcher,
    identities: &[CrawlerIdentity],
    filter_identity: Option<IdentityVerdict>,
) -> Vec<Finding> {
    // Deduplicate matching-equivalent requests without combining identity
    // verdicts. Raw query values remain only in this in-memory key.
    let mut decisions: Vec<(PolicyDecision, PolicyDecision, CrawlerIdentity, u64)> = Vec::new();
    let mut seen: std::collections::HashMap<(String, String, String, String), usize> =
        std::collections::HashMap::new();

    for (i, req) in requests.iter().enumerate() {
        let identity = identities.get(i).cloned().unwrap_or(CrawlerIdentity {
            family: crate::identity::CrawlerFamily::Unknown,
            product: None,
            verdict: IdentityVerdict::Unknown,
            verification_method: None,
            evidence_timestamp: None,
            registry_version: None,
        });

        // Apply identity filter if specified.
        if let Some(ref filter) = filter_identity {
            if identity.verdict != *filter {
                continue;
            }
        }

        let report_path = req.normalized_path();
        let match_path = req.policy_match_path();
        let crawler_token =
            crate::identity::crawler_token_from_user_agent(req.user_agent.as_deref().unwrap_or(""));

        let key = (
            crawler_token.clone(),
            match_path.clone(),
            identity.family_discr(),
            verdict_id(&identity.verdict).to_string(),
        );
        if let Some(&idx) = seen.get(&key) {
            decisions[idx].3 += 1;
            continue;
        }

        let (old_allowed, old_rule) = old_matcher.is_allowed(&crawler_token, &match_path);
        let (new_allowed, new_rule) = new_matcher.is_allowed(&crawler_token, &match_path);

        let old_decision = PolicyDecision {
            crawler_token: crawler_token.clone(),
            url: report_path.clone(),
            allowed: old_allowed,
            winning_rule: old_rule,
            diagnostics: vec![],
            request_count: 1,
        };

        let new_decision = PolicyDecision {
            crawler_token: crawler_token.clone(),
            url: report_path,
            allowed: new_allowed,
            winning_rule: new_rule,
            diagnostics: vec![],
            request_count: 1,
        };

        let idx = decisions.len();
        seen.insert(key, idx);
        decisions.push((old_decision, new_decision, identity, 1));
    }

    // Generate findings for transitions.
    let mut findings = std::collections::BTreeMap::<String, Finding>::new();

    for (old, new, identity, count) in &decisions {
        let category = classify_transition(old.allowed, new.allowed);

        let (severity, rule_id) = match category {
            TransitionCategory::NewlyBlocked => {
                let sev = match identity.verdict {
                    IdentityVerdict::Verified => Severity::Error,
                    IdentityVerdict::Claimed => Severity::Warning,
                    _ => Severity::Info,
                };
                (sev, "newly_blocked")
            }
            TransitionCategory::NewlyAllowed => (Severity::Info, "newly_allowed"),
            _ => continue, // Only report transitions.
        };

        let before = if old.allowed { "allowed" } else { "blocked" };
        let after = if new.allowed { "allowed" } else { "blocked" };
        let mut source_refs: Vec<String> = new
            .winning_rule
            .iter()
            .chain(old.winning_rule.iter())
            .map(|rule| format!("{}:{}", rule.source, rule.line_number))
            .collect();
        source_refs.sort();
        source_refs.dedup();

        let family_id = identity.family_discr();
        let verdict = verdict_id(&identity.verdict);
        let fingerprint = format!("{rule_id}:{family_id}:{verdict}:{}", new.url);
        let finding = Finding {
            rule_id: rule_id.to_string(),
            fingerprint: fingerprint.clone(),
            severity,
            crawler: Some(format!(
                "{} ({})",
                family_display(&identity.family),
                verdict
            )),
            url: new.url.clone(),
            before: Some(before.to_string()),
            after: Some(after.to_string()),
            explanation: String::new(),
            source_refs,
            sort_key: format!(
                "{:04}:{rule_id}:{family_id}:{verdict}:{}",
                severity as u8, new.url
            ),
            request_count: *count,
        };

        if let Some(existing) = findings.get_mut(&fingerprint) {
            existing.request_count += count;
            existing.source_refs.extend(finding.source_refs);
            existing.source_refs.sort();
            existing.source_refs.dedup();
        } else {
            findings.insert(fingerprint, finding);
        }
    }

    let mut findings: Vec<Finding> = findings.into_values().collect();
    for finding in &mut findings {
        let request_word = if finding.request_count == 1 {
            "request"
        } else {
            "requests"
        };
        let evidence = match finding.source_refs.as_slice() {
            [] => "No explicit rule won; the default policy applied.".to_string(),
            [source] => format!("Rule evidence: {source}."),
            sources => format!(
                "Rule evidence: {} and {} additional sources.",
                sources[0],
                sources.len() - 1
            ),
        };
        finding.explanation = format!(
            "{} {request_word} changed from {} to {}. {evidence}",
            finding.request_count,
            finding.before.as_deref().unwrap_or("unknown"),
            finding.after.as_deref().unwrap_or("unknown")
        );
    }

    findings.sort_by(|a, b| a.sort_key.cmp(&b.sort_key));

    findings
}

fn classify_transition(old_allowed: bool, new_allowed: bool) -> TransitionCategory {
    match (old_allowed, new_allowed) {
        (true, false) => TransitionCategory::NewlyBlocked,
        (false, true) => TransitionCategory::NewlyAllowed,
        (false, false) => TransitionCategory::UnchangedBlocked,
        (true, true) => TransitionCategory::UnchangedAllowed,
    }
}

/// Helper trait to get a discriminant string for CrawlerFamily.
trait FamilyDiscr {
    fn family_discr(&self) -> String;
}

impl FamilyDiscr for CrawlerIdentity {
    fn family_discr(&self) -> String {
        match &self.family {
            crate::identity::CrawlerFamily::Google => "google".to_string(),
            crate::identity::CrawlerFamily::Bing => "bing".to_string(),
            crate::identity::CrawlerFamily::OpenAi => "openai".to_string(),
            crate::identity::CrawlerFamily::Anthropic => "anthropic".to_string(),
            crate::identity::CrawlerFamily::Perplexity => "perplexity".to_string(),
            crate::identity::CrawlerFamily::Other(s) => s.clone(),
            crate::identity::CrawlerFamily::Unknown => "unknown".to_string(),
        }
    }
}

fn family_display(family: &crate::identity::CrawlerFamily) -> String {
    match family {
        crate::identity::CrawlerFamily::Google => "Google".to_string(),
        crate::identity::CrawlerFamily::Bing => "Bing".to_string(),
        crate::identity::CrawlerFamily::OpenAi => "OpenAI".to_string(),
        crate::identity::CrawlerFamily::Anthropic => "Anthropic".to_string(),
        crate::identity::CrawlerFamily::Perplexity => "Perplexity".to_string(),
        crate::identity::CrawlerFamily::Other(name) => name.clone(),
        crate::identity::CrawlerFamily::Unknown => "Unknown crawler".to_string(),
    }
}

fn verdict_id(verdict: &IdentityVerdict) -> &'static str {
    match verdict {
        IdentityVerdict::Verified => "verified",
        IdentityVerdict::Claimed => "claimed",
        IdentityVerdict::Spoofed => "spoofed",
        IdentityVerdict::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::ImportFormat;

    fn make_request(ua: &str, path: &str) -> ObservedRequest {
        ObservedRequest {
            source_id: "test.log".into(),
            record_number: 1,
            timestamp: None,
            source_ip: None,
            method: "GET".into(),
            host: "example.com".into(),
            path: path.into(),
            query_shape: None,
            raw_query: None,
            user_agent: Some(ua.into()),
            format: ImportFormat::NginxCombined,
        }
    }

    #[test]
    fn test_newly_blocked() {
        let old = crate::robots::RobotsTxt::parse("old", "User-Agent: *\nAllow: /\n").unwrap();
        let new =
            crate::robots::RobotsTxt::parse("new", "User-Agent: *\nDisallow: /admin/\n").unwrap();

        let old_matcher = RobotsMatcher::new(old);
        let new_matcher = RobotsMatcher::new(new);

        let requests = vec![make_request("Googlebot/2.1", "/admin/secret")];
        let identities = vec![crate::identity::classify_crawler("Googlebot/2.1")];

        let findings = evaluate(&requests, &old_matcher, &new_matcher, &identities, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "newly_blocked");
    }

    #[test]
    fn test_newly_allowed() {
        let old =
            crate::robots::RobotsTxt::parse("old", "User-Agent: *\nDisallow: /admin/\n").unwrap();
        let new = crate::robots::RobotsTxt::parse("new", "User-Agent: *\nAllow: /\n").unwrap();

        let old_matcher = RobotsMatcher::new(old);
        let new_matcher = RobotsMatcher::new(new);

        let requests = vec![make_request("Googlebot/2.1", "/admin/secret")];
        let identities = vec![crate::identity::classify_crawler("Googlebot/2.1")];

        let findings = evaluate(&requests, &old_matcher, &new_matcher, &identities, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "newly_allowed");
    }

    #[test]
    fn browser_style_user_agent_uses_the_crawler_group() {
        let old =
            crate::robots::RobotsTxt::parse("old", "User-Agent: Googlebot\nAllow: /\n").unwrap();
        let new =
            crate::robots::RobotsTxt::parse("new", "User-Agent: Googlebot\nDisallow: /admin/\n")
                .unwrap();
        let ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        let requests = vec![make_request(ua, "/admin/secret")];
        let identities = vec![crate::identity::classify_crawler(ua)];

        let findings = evaluate(
            &requests,
            &RobotsMatcher::new(old),
            &RobotsMatcher::new(new),
            &identities,
            None,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "newly_blocked");
    }

    #[test]
    fn policy_uses_raw_query_values_without_reporting_them() {
        let old = crate::robots::RobotsTxt::parse("old", "User-Agent: *\nAllow: /\n").unwrap();
        let new = crate::robots::RobotsTxt::parse(
            "new",
            "User-Agent: *\nDisallow: /search?token=secret$\n",
        )
        .unwrap();
        let mut secret = make_request("Googlebot/2.1", "/search");
        secret.query_shape = Some("token=<REDACTED>".into());
        secret.raw_query = Some("token=secret".into());
        let mut public = secret.clone();
        public.raw_query = Some("token=public".into());
        let identity = crate::identity::classify_crawler("Googlebot/2.1");

        let findings = evaluate(
            &[secret, public],
            &RobotsMatcher::new(old),
            &RobotsMatcher::new(new),
            &[identity.clone(), identity],
            None,
        );

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].request_count, 1);
        assert_eq!(findings[0].url, "/search?token=<REDACTED>");
        assert!(!format!("{:?}", findings[0]).contains("secret"));
    }

    #[test]
    fn policy_does_not_merge_different_identity_verdicts() {
        let old = crate::robots::RobotsTxt::parse("old", "User-Agent: *\nAllow: /\n").unwrap();
        let new =
            crate::robots::RobotsTxt::parse("new", "User-Agent: *\nDisallow: /admin\n").unwrap();
        let request = make_request("Googlebot/2.1", "/admin");
        let mut verified = crate::identity::classify_crawler("Googlebot/2.1");
        verified.verdict = IdentityVerdict::Verified;
        let mut spoofed = verified.clone();
        spoofed.verdict = IdentityVerdict::Spoofed;

        let findings = evaluate(
            &[request.clone(), request],
            &RobotsMatcher::new(old),
            &RobotsMatcher::new(new),
            &[verified, spoofed],
            None,
        );

        assert_eq!(findings.len(), 2);
        assert!(findings
            .iter()
            .any(|finding| finding.crawler.as_deref() == Some("Google (verified)")));
        assert!(findings
            .iter()
            .any(|finding| finding.crawler.as_deref() == Some("Google (spoofed)")));
    }
}
