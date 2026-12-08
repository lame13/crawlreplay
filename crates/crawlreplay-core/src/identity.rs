use std::net::IpAddr;

use ipnet::IpNet;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};

/// Known crawler families for classification.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CrawlerFamily {
    Google,
    Bing,
    OpenAi,
    Anthropic,
    Perplexity,
    Other(String),
    Unknown,
}

impl std::fmt::Display for CrawlerFamily {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Google => formatter.write_str("Google"),
            Self::Bing => formatter.write_str("Bing"),
            Self::OpenAi => formatter.write_str("OpenAI"),
            Self::Anthropic => formatter.write_str("Anthropic"),
            Self::Perplexity => formatter.write_str("Perplexity"),
            Self::Other(name) => formatter.write_str(name),
            Self::Unknown => formatter.write_str("Unknown crawler"),
        }
    }
}

/// The verdict of crawler identity verification.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IdentityVerdict {
    /// Authoritative evidence validates the source.
    Verified,
    /// User-Agent claims a known crawler but verification is unavailable.
    Claimed,
    /// Claim conflicts with authoritative verification evidence.
    Spoofed,
    /// No supported classification can be made.
    Unknown,
}

impl IdentityVerdict {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Claimed => "claimed",
            Self::Spoofed => "spoofed",
            Self::Unknown => "unknown",
        }
    }
}

/// Classified and optionally verified crawler identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CrawlerIdentity {
    pub family: CrawlerFamily,
    /// Product or purpose when evidence supports it.
    pub product: Option<String>,
    pub verdict: IdentityVerdict,
    /// Verification method description.
    pub verification_method: Option<String>,
    /// Timestamp of the evidence used for verification.
    pub evidence_timestamp: Option<String>,
    /// Version of the matching registry/range data.
    pub registry_version: Option<String>,
}

impl CrawlerIdentity {
    pub fn report_label(&self) -> String {
        match self.product.as_deref() {
            Some(product) if !product.is_empty() => {
                format!("{} — {} ({})", self.family, product, self.verdict.label())
            }
            _ => format!("{} ({})", self.family, self.verdict.label()),
        }
    }

    pub fn key_slug(&self) -> String {
        self.report_label()
            .chars()
            .map(|character| {
                if character.is_ascii_alphanumeric() {
                    character.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .split('-')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("-")
    }
}

/// Crawler UA pattern definition.
struct CrawlerPattern {
    family: CrawlerFamily,
    patterns: &'static [&'static str],
}

/// Known crawler patterns for classification.
const CRAWLER_PATTERNS: &[CrawlerPattern] = &[
    CrawlerPattern {
        family: CrawlerFamily::Google,
        patterns: &[
            "Googlebot-Image",
            "Googlebot-News",
            "Googlebot-Video",
            "Googlebot",
            "AdsBot-Google",
            "Mediapartners-Google",
        ],
    },
    CrawlerPattern {
        family: CrawlerFamily::Bing,
        patterns: &["bingbot", "BingPreview", "msnbot", "AdIdxBot"],
    },
    CrawlerPattern {
        family: CrawlerFamily::OpenAi,
        patterns: &["GPTBot", "ChatGPT-User", "OAI-SearchBot"],
    },
    CrawlerPattern {
        family: CrawlerFamily::Anthropic,
        patterns: &["anthropic-ai", "ClaudeBot", "Claude-Web"],
    },
    CrawlerPattern {
        family: CrawlerFamily::Perplexity,
        patterns: &["PerplexityBot", "Perplexity-User"],
    },
];

const GOOGLE_REGISTRY_VERSION: &str = "google-common-crawlers:2026-07-31T14:48:25Z";
const BING_REGISTRY_VERSION: &str = "bingbot:2024-01-03T10:00:00Z";

static GOOGLE_RANGES: Lazy<Vec<IpNet>> = Lazy::new(|| {
    parse_ranges(include_str!("../data/google-common-crawlers.txt"))
        .expect("bundled Google crawler ranges must be valid CIDRs")
});

static BING_RANGES: Lazy<Vec<IpNet>> = Lazy::new(|| {
    parse_ranges(include_str!("../data/bingbot.txt"))
        .expect("bundled Bing crawler ranges must be valid CIDRs")
});

/// Classify a crawler from its User-Agent string.
///
/// Returns a `CrawlerIdentity` with a `Claimed` verdict — verification requires
/// additional evidence (IP range, DNS).
pub fn classify_crawler(user_agent: &str) -> CrawlerIdentity {
    for pattern in CRAWLER_PATTERNS {
        for pat in pattern.patterns {
            if contains_product_token(user_agent, pat) {
                let product = identify_product(user_agent, pattern.family.clone());
                return CrawlerIdentity {
                    family: pattern.family.clone(),
                    product,
                    verdict: IdentityVerdict::Claimed,
                    verification_method: None,
                    evidence_timestamp: None,
                    registry_version: None,
                };
            }
        }
    }

    CrawlerIdentity {
        family: CrawlerFamily::Unknown,
        product: None,
        verdict: IdentityVerdict::Unknown,
        verification_method: None,
        evidence_timestamp: None,
        registry_version: None,
    }
}

/// Return the crawler product token used for robots.txt matching.
pub fn crawler_token_from_user_agent(user_agent: &str) -> String {
    for pattern in CRAWLER_PATTERNS {
        for token in pattern.patterns {
            if contains_product_token(user_agent, token) {
                return (*token).to_string();
            }
        }
    }

    user_agent
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ';'))
        .map(|part| part.split('/').next().unwrap_or(part).trim_matches(','))
        .find(|part| {
            let lower = part.to_lowercase();
            lower.contains("bot") || lower.contains("crawler") || lower.contains("spider")
        })
        .unwrap_or("")
        .to_string()
}

fn contains_product_token(user_agent: &str, product: &str) -> bool {
    let user_agent = user_agent.to_ascii_lowercase();
    let product = product.to_ascii_lowercase();
    user_agent.match_indices(&product).any(|(start, _)| {
        let end = start + product.len();
        let before_is_boundary =
            start == 0 || !user_agent.as_bytes()[start - 1].is_ascii_alphanumeric();
        let after_is_boundary =
            end == user_agent.len() || !user_agent.as_bytes()[end].is_ascii_alphanumeric();
        before_is_boundary && after_is_boundary
    })
}

/// Attempt to verify a crawler identity using IP range data.
///
/// Supports exact, bundled Google common-crawler and Bingbot CIDR snapshots.
/// Other crawlers remain at `Claimed` status.
pub fn verify_identity(claim: &CrawlerIdentity, source_ip: Option<&str>) -> CrawlerIdentity {
    let mut result = claim.clone();

    match &claim.family {
        CrawlerFamily::Google => {
            let supported_product = !matches!(
                claim.product.as_deref(),
                Some("Ads landing page quality" | "AdSense")
            );
            if supported_product {
                verify_with_ranges(
                    &mut result,
                    source_ip,
                    &GOOGLE_RANGES,
                    "Google common crawler CIDR snapshot",
                    GOOGLE_REGISTRY_VERSION,
                );
            }
        }
        CrawlerFamily::Bing => {
            if claim.product.as_deref() == Some("Bingbot") {
                verify_with_ranges(
                    &mut result,
                    source_ip,
                    &BING_RANGES,
                    "Bingbot CIDR snapshot",
                    BING_REGISTRY_VERSION,
                );
            }
        }
        // OpenAI, Anthropic, Perplexity — no IP ranges published for v0.1.
        CrawlerFamily::OpenAi | CrawlerFamily::Anthropic | CrawlerFamily::Perplexity => {
            // Remain Claimed.
        }
        CrawlerFamily::Other(_) | CrawlerFamily::Unknown => {
            // Cannot verify unknown families.
        }
    }

    result
}

/// Extract product/purpose from User-Agent when evidence supports it.
fn identify_product(user_agent: &str, family: CrawlerFamily) -> Option<String> {
    let user_agent = user_agent.to_ascii_lowercase();
    match family {
        CrawlerFamily::Google => {
            if user_agent.contains("googlebot-image") {
                Some("Image search".to_string())
            } else if user_agent.contains("googlebot-news") {
                Some("News search".to_string())
            } else if user_agent.contains("googlebot-video") {
                Some("Video search".to_string())
            } else if user_agent.contains("adsbot-google") {
                Some("Ads landing page quality".to_string())
            } else if user_agent.contains("mediapartners-google") {
                Some("AdSense".to_string())
            } else {
                Some("Web search".to_string())
            }
        }
        CrawlerFamily::OpenAi => {
            if user_agent.contains("gptbot") {
                Some("AI training".to_string())
            } else if user_agent.contains("chatgpt-user") {
                Some("ChatGPT browsing".to_string())
            } else if user_agent.contains("oai-searchbot") {
                Some("Search".to_string())
            } else {
                None
            }
        }
        CrawlerFamily::Bing => {
            if user_agent.contains("bingbot") {
                Some("Bingbot".to_string())
            } else if user_agent.contains("bingpreview") {
                Some("Bing Preview".to_string())
            } else if user_agent.contains("adidxbot") {
                Some("Microsoft Ads".to_string())
            } else {
                Some("Legacy Microsoft crawler".to_string())
            }
        }
        _ => None,
    }
}

fn parse_ranges(input: &str) -> Result<Vec<IpNet>, ipnet::AddrParseError> {
    input
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::parse)
        .collect()
}

fn verify_with_ranges(
    result: &mut CrawlerIdentity,
    source_ip: Option<&str>,
    ranges: &[IpNet],
    method: &str,
    registry_version: &str,
) {
    let Some(ip) = source_ip.and_then(|value| value.parse::<IpAddr>().ok()) else {
        return;
    };

    result.verdict = if ranges.iter().any(|range| range.contains(&ip)) {
        IdentityVerdict::Verified
    } else {
        IdentityVerdict::Spoofed
    };
    result.verification_method = Some(method.to_string());
    result.evidence_timestamp = registry_version
        .split_once(':')
        .map(|(_, value)| value.into());
    result.registry_version = Some(registry_version.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_googlebot() {
        let identity = classify_crawler(
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        );
        assert_eq!(identity.family, CrawlerFamily::Google);
        assert_eq!(identity.verdict, IdentityVerdict::Claimed);
        assert_eq!(identity.product, Some("Web search".to_string()));
    }

    #[test]
    fn test_classify_bingbot() {
        let identity = classify_crawler(
            "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
        );
        assert_eq!(identity.family, CrawlerFamily::Bing);
        assert_eq!(identity.verdict, IdentityVerdict::Claimed);
    }

    #[test]
    fn test_classify_gptbot() {
        let identity = classify_crawler("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.0; +https://openai.com/gptbot)");
        assert_eq!(identity.family, CrawlerFamily::OpenAi);
        assert_eq!(identity.product, Some("AI training".to_string()));
    }

    #[test]
    fn test_classify_claude() {
        let identity = classify_crawler("anthropic-ai/1.0");
        assert_eq!(identity.family, CrawlerFamily::Anthropic);
    }

    #[test]
    fn test_classify_perplexity() {
        let identity = classify_crawler("PerplexityBot/1.0");
        assert_eq!(identity.family, CrawlerFamily::Perplexity);
    }

    #[test]
    fn test_classify_unknown() {
        let identity = classify_crawler("MyCustomBot/1.0");
        assert_eq!(identity.family, CrawlerFamily::Unknown);
        assert_eq!(identity.verdict, IdentityVerdict::Unknown);
    }

    #[test]
    fn test_verify_google_valid() {
        let claim = classify_crawler("Googlebot/2.1");
        let verified = verify_identity(&claim, Some("66.249.64.1"));
        assert_eq!(verified.verdict, IdentityVerdict::Verified);
        assert_eq!(
            verified.registry_version.as_deref(),
            Some(GOOGLE_REGISTRY_VERSION)
        );
    }

    #[test]
    fn test_verify_google_spoofed() {
        let claim = classify_crawler("Googlebot/2.1");
        let verified = verify_identity(&claim, Some("1.2.3.4"));
        assert_eq!(verified.verdict, IdentityVerdict::Spoofed);
    }

    #[test]
    fn test_verify_no_ip_stays_claimed() {
        let claim = classify_crawler("Googlebot/2.1");
        let verified = verify_identity(&claim, None);
        assert_eq!(verified.verdict, IdentityVerdict::Claimed);
    }

    #[test]
    fn test_broad_google_prefix_is_not_accepted() {
        let claim = classify_crawler("Googlebot/2.1");
        let verified = verify_identity(&claim, Some("66.249.1.1"));
        assert_eq!(verified.verdict, IdentityVerdict::Spoofed);
    }

    #[test]
    fn test_extracts_robot_token_from_browser_style_user_agent() {
        let ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        assert_eq!(crawler_token_from_user_agent(ua), "Googlebot");
    }

    #[test]
    fn crawler_name_inside_another_product_is_not_a_claim() {
        let identity = classify_crawler("NotGooglebot/1.0");
        assert_eq!(identity.family, CrawlerFamily::Unknown);
        assert_eq!(
            crawler_token_from_user_agent("NotGooglebot/1.0"),
            "NotGooglebot"
        );
    }
}
