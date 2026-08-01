use crate::error::CoreError;
use crate::policy::WinningRule;

/// A parsed robots.txt file.
#[derive(Debug, Clone)]
pub struct RobotsTxt {
    groups: Vec<RobotGroup>,
    source: String,
}

#[derive(Debug, Clone)]
struct RobotGroup {
    user_agents: Vec<String>,
    rules: Vec<RobotRule>,
}

#[derive(Debug, Clone)]
struct RobotRule {
    directive: Directive,
    path: String,
    line_number: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Directive {
    Allow,
    Disallow,
}

/// Evaluates crawler requests against a parsed robots.txt.
#[derive(Debug)]
pub struct RobotsMatcher {
    robots: RobotsTxt,
}

impl RobotsTxt {
    /// Parse a robots.txt document from text.
    pub fn parse(source: impl Into<String>, text: &str) -> Result<Self, CoreError> {
        let source = source.into();
        let mut groups: Vec<RobotGroup> = Vec::new();
        let mut current_agents: Vec<String> = Vec::new();
        let mut current_rules: Vec<RobotRule> = Vec::new();

        for (idx, line) in text.lines().enumerate() {
            let line_num = idx + 1;
            let line = if idx == 0 {
                line.trim_start_matches('\u{feff}')
            } else {
                line
            };
            let line = strip_comment(line).trim().to_string();

            if line.is_empty() {
                // A blank line always ends the current group. A group without
                // rules has no effect and is discarded.
                if !current_agents.is_empty() && !current_rules.is_empty() {
                    groups.push(RobotGroup {
                        user_agents: current_agents.clone(),
                        rules: current_rules.clone(),
                    });
                }
                current_agents.clear();
                current_rules.clear();
                continue;
            }

            let (key, value) = parse_kv(&line).ok_or_else(|| CoreError::RobotsParse {
                line: line_num,
                reason: format!("cannot parse line: {line}"),
            })?;

            let key_lower = key.to_lowercase();
            match key_lower.as_str() {
                "user-agent" => {
                    // If we have accumulated rules, flush the previous group.
                    if !current_agents.is_empty() && !current_rules.is_empty() {
                        groups.push(RobotGroup {
                            user_agents: current_agents.clone(),
                            rules: current_rules.clone(),
                        });
                        current_rules.clear();
                        current_agents.clear();
                    }
                    current_agents.push(value.to_string());
                }
                "allow" => {
                    if !current_agents.is_empty() && !value.is_empty() {
                        current_rules.push(RobotRule {
                            directive: Directive::Allow,
                            path: value.to_string(),
                            line_number: line_num,
                        });
                    }
                }
                "disallow" => {
                    if !current_agents.is_empty() && !value.is_empty() {
                        current_rules.push(RobotRule {
                            directive: Directive::Disallow,
                            path: value.to_string(),
                            line_number: line_num,
                        });
                    }
                }
                "sitemap" | "crawl-delay" | "host" => {
                    // Recognized but not used for matching in v0.1.
                }
                _ => {
                    // Unknown directive — treat as diagnostic, not an error.
                }
            }
        }

        // Flush remaining group.
        if !current_agents.is_empty() && !current_rules.is_empty() {
            groups.push(RobotGroup {
                user_agents: current_agents,
                rules: current_rules,
            });
        }

        Ok(Self { groups, source })
    }

    /// Return diagnostics about the parse (invalid records, unsupported directives).
    pub fn diagnostics(&self) -> Vec<String> {
        // For v0.1, we don't track diagnostics during parse.
        // This could be extended to collect warnings.
        vec![]
    }
}

impl RobotsMatcher {
    pub fn new(robots: RobotsTxt) -> Self {
        Self { robots }
    }

    /// Evaluate whether a crawler is allowed to access a path.
    pub fn is_allowed(&self, crawler_token: &str, path: &str) -> (bool, Option<WinningRule>) {
        let groups = self.find_groups(crawler_token);

        if groups.is_empty() {
            (true, None)
        } else {
            self.evaluate_path(&groups, path)
        }
    }

    fn find_groups(&self, crawler_token: &str) -> Vec<&RobotGroup> {
        let token_lower = crawler_token.to_lowercase();
        let mut best_specificity: Option<usize> = None;
        let mut matching = Vec::new();

        for group in &self.robots.groups {
            let specificity = group
                .user_agents
                .iter()
                .filter_map(|user_agent| {
                    let user_agent = user_agent.to_lowercase();
                    if user_agent == "*" {
                        Some(0)
                    } else if !token_lower.is_empty() && token_lower.starts_with(&user_agent) {
                        Some(user_agent.len())
                    } else {
                        None
                    }
                })
                .max();

            let Some(specificity) = specificity else {
                continue;
            };

            match best_specificity {
                None => {
                    best_specificity = Some(specificity);
                    matching.push(group);
                }
                Some(best) if specificity > best => {
                    best_specificity = Some(specificity);
                    matching.clear();
                    matching.push(group);
                }
                Some(best) if specificity == best => matching.push(group),
                Some(_) => {}
            }
        }

        matching
    }

    fn evaluate_path(&self, groups: &[&RobotGroup], path: &str) -> (bool, Option<WinningRule>) {
        let mut best_allow: Option<&RobotRule> = None;
        let mut best_disallow: Option<&RobotRule> = None;
        let mut best_allow_len = 0usize;
        let mut best_disallow_len = 0usize;

        for group in groups {
            for rule in &group.rules {
                if !path_matches(&rule.path, path) {
                    continue;
                }

                let match_len = rule_specificity(&rule.path);
                match rule.directive {
                    Directive::Allow => {
                        if best_allow.is_none() || match_len > best_allow_len {
                            best_allow_len = match_len;
                            best_allow = Some(rule);
                        }
                    }
                    Directive::Disallow => {
                        if best_disallow.is_none() || match_len > best_disallow_len {
                            best_disallow_len = match_len;
                            best_disallow = Some(rule);
                        }
                    }
                }
            }
        }

        // Decide: longest match wins. Equal length => Allow wins.
        match (best_allow, best_disallow) {
            (None, None) => (true, None),
            (Some(allow), None) => (
                true,
                Some(WinningRule {
                    rule: format!("Allow: {}", allow.path),
                    source: self.robots.source.clone(),
                    line_number: allow.line_number as u64,
                    match_length: rule_specificity(&allow.path),
                }),
            ),
            (None, Some(disallow)) => (
                false,
                Some(WinningRule {
                    rule: format!("Disallow: {}", disallow.path),
                    source: self.robots.source.clone(),
                    line_number: disallow.line_number as u64,
                    match_length: rule_specificity(&disallow.path),
                }),
            ),
            (Some(allow), Some(disallow)) => {
                if rule_specificity(&allow.path) >= rule_specificity(&disallow.path) {
                    (
                        true,
                        Some(WinningRule {
                            rule: format!("Allow: {}", allow.path),
                            source: self.robots.source.clone(),
                            line_number: allow.line_number as u64,
                            match_length: rule_specificity(&allow.path),
                        }),
                    )
                } else {
                    (
                        false,
                        Some(WinningRule {
                            rule: format!("Disallow: {}", disallow.path),
                            source: self.robots.source.clone(),
                            line_number: disallow.line_number as u64,
                            match_length: rule_specificity(&disallow.path),
                        }),
                    )
                }
            }
        }
    }
}

/// Check if a robots.txt path pattern matches a request path.
///
/// A pattern matches if the request path starts with the pattern (prefix match),
/// or if the pattern contains wildcards.
fn path_matches(pattern: &str, path: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }

    // Handle end anchor ($)
    let (pattern_base, exact_end) = match pattern.strip_suffix('$') {
        Some(base) => (base, true),
        None => (pattern, false),
    };

    if pattern_base.contains('*') {
        let parts: Vec<&str> = pattern_base.split('*').collect();
        let first = parts.first().copied().unwrap_or("");
        if !path.starts_with(first) {
            return false;
        }

        let mut position = first.len();
        for part in parts.iter().skip(1).filter(|part| !part.is_empty()) {
            let Some(offset) = path[position..].find(part) else {
                return false;
            };
            position += offset + part.len();
        }

        return !exact_end || parts.last().is_some_and(|last| path.ends_with(last));
    }

    if exact_end {
        path == pattern_base
    } else {
        path.starts_with(pattern_base)
    }
}

fn rule_specificity(pattern: &str) -> usize {
    pattern
        .bytes()
        .filter(|byte| !matches!(byte, b'*' | b'$'))
        .count()
}

/// Strip comments. The robots exclusion protocol treats `#` as the beginning
/// of a comment even when it appears in a URL-like value.
fn strip_comment(line: &str) -> &str {
    line.split_once('#').map_or(line, |(before, _)| before)
}

/// Parse a "key: value" line.
fn parse_kv(line: &str) -> Option<(String, String)> {
    let colon_pos = line.find(':')?;
    let key = line[..colon_pos].trim().to_string();
    let value = line[colon_pos + 1..].trim().to_string();
    Some((key, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_allow_disallow() {
        let robots = RobotsTxt::parse(
            "test.txt",
            "User-Agent: *\nDisallow: /private/\nAllow: /private/public.html\n",
        )
        .unwrap();
        let matcher = RobotsMatcher::new(robots);

        let (allowed, rule) = matcher.is_allowed("Googlebot", "/public/page");
        assert!(allowed);
        assert!(rule.is_none());

        let (allowed, rule) = matcher.is_allowed("Googlebot", "/private/secret");
        assert!(!allowed);
        assert!(rule.is_some());

        let (allowed, rule) = matcher.is_allowed("Googlebot", "/private/public.html");
        assert!(allowed);
        assert!(rule.is_some());
    }

    #[test]
    fn test_specific_user_agent() {
        let robots = RobotsTxt::parse(
            "test.txt",
            "User-Agent: *\nAllow: /\n\nUser-Agent: Googlebot\nDisallow: /admin/\n",
        )
        .unwrap();
        let matcher = RobotsMatcher::new(robots);

        let (allowed, _) = matcher.is_allowed("Googlebot", "/admin/secret");
        assert!(!allowed);

        let (allowed, _) = matcher.is_allowed("Bingbot", "/admin/secret");
        assert!(allowed);
    }

    #[test]
    fn test_wildcard_path() {
        let robots = RobotsTxt::parse("test.txt", "User-Agent: *\nDisallow: /*.pdf$\n").unwrap();
        let matcher = RobotsMatcher::new(robots);

        let (allowed, _) = matcher.is_allowed("bot", "/docs/report.pdf");
        assert!(!allowed);

        let (allowed, _) = matcher.is_allowed("bot", "/docs/report.html");
        assert!(allowed);
    }

    #[test]
    fn test_empty_disallow_means_allow() {
        let robots = RobotsTxt::parse("test.txt", "User-Agent: *\nDisallow:\n").unwrap();
        let matcher = RobotsMatcher::new(robots);

        let (allowed, _) = matcher.is_allowed("bot", "/anything");
        assert!(allowed);
    }

    #[test]
    fn test_longest_match_wins() {
        let robots =
            RobotsTxt::parse("test.txt", "User-Agent: *\nDisallow: /a/\nAllow: /a/b/\n").unwrap();
        let matcher = RobotsMatcher::new(robots);

        let (allowed, _) = matcher.is_allowed("bot", "/a/secret");
        assert!(!allowed);

        let (allowed, _) = matcher.is_allowed("bot", "/a/b/page");
        assert!(allowed);
    }

    #[test]
    fn test_end_anchor_does_not_match_a_longer_path() {
        let robots = RobotsTxt::parse("test.txt", "User-Agent: *\nDisallow: /exact$\n").unwrap();
        let matcher = RobotsMatcher::new(robots);
        assert!(!matcher.is_allowed("bot", "/exact").0);
        assert!(matcher.is_allowed("bot", "/exact/more").0);
    }

    #[test]
    fn test_duplicate_groups_are_combined() {
        let robots = RobotsTxt::parse(
            "test.txt",
            "User-Agent: Googlebot\nDisallow: /one\n\nUser-Agent: Googlebot\nDisallow: /two\n",
        )
        .unwrap();
        let matcher = RobotsMatcher::new(robots);
        assert!(!matcher.is_allowed("Googlebot", "/one").0);
        assert!(!matcher.is_allowed("Googlebot", "/two").0);
    }

    #[test]
    fn test_unknown_token_uses_wildcard_group() {
        let robots = RobotsTxt::parse(
            "test.txt",
            "User-Agent: Googlebot\nDisallow: /google\n\nUser-Agent: *\nDisallow: /all\n",
        )
        .unwrap();
        let matcher = RobotsMatcher::new(robots);
        assert!(matcher.is_allowed("", "/google").0);
        assert!(!matcher.is_allowed("", "/all").0);
    }

    #[test]
    fn zero_specificity_wildcard_rule_still_applies() {
        let robots = RobotsTxt::parse("test.txt", "User-Agent: *\nDisallow: *\n").unwrap();
        let matcher = RobotsMatcher::new(robots);
        assert!(!matcher.is_allowed("bot", "/anything").0);
    }

    #[test]
    fn blank_line_ends_a_group_that_has_no_rules() {
        let robots = RobotsTxt::parse(
            "test.txt",
            "User-Agent: FirstBot\n\nUser-Agent: SecondBot\nDisallow: /private\n",
        )
        .unwrap();
        let matcher = RobotsMatcher::new(robots);
        assert!(matcher.is_allowed("FirstBot", "/private").0);
        assert!(!matcher.is_allowed("SecondBot", "/private").0);
    }

    #[test]
    fn utf8_bom_and_empty_allow_do_not_change_matching() {
        let robots =
            RobotsTxt::parse("test.txt", "\u{feff}User-Agent: *\nAllow:\nDisallow: *\n").unwrap();
        let matcher = RobotsMatcher::new(robots);
        assert!(!matcher.is_allowed("bot", "/anything").0);
    }
}
