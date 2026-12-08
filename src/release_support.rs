use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crawlreplay_core::{
    classify_crawler, verify_identity, CrawlerExposure, CrawlerIdentity, FetcherConfig,
    IdentityVerdict, LogFormat, ObservedRequest,
};
use crawlreplay_import::LogReader;
use regex::Regex;
use time::format_description::FormatItem;
use time::macros::format_description;
use time::OffsetDateTime;

use crate::error::AppError;

pub struct InputOptions {
    pub files: Vec<PathBuf>,
    pub drop_client_ip: bool,
    pub log_format: Option<LogFormat>,
    pub verified_only: bool,
    pub crawlers: Vec<String>,
    pub since: Option<String>,
    pub until: Option<String>,
}

pub struct ClassifiedRequest {
    pub request: ObservedRequest,
    pub identity: CrawlerIdentity,
}

#[derive(Debug, Clone)]
pub struct RequestGroup {
    pub request: ObservedRequest,
    pub request_count: u64,
    pub crawlers: Vec<CrawlerSample>,
    pub cohorts: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PathCohort {
    pub name: String,
    matcher: Regex,
}

#[derive(Debug, Clone)]
pub struct CrawlerSample {
    pub exposure: CrawlerExposure,
    pub source_ref: String,
}

struct GroupAccumulator {
    request: ObservedRequest,
    request_count: u64,
    crawlers: BTreeMap<String, CrawlerSample>,
}

const NGINX_TIME_FORMAT: &[FormatItem<'static>] = format_description!(
    "[day]/[month repr:short]/[year]:[hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]"
);

pub fn import_classified(options: &InputOptions) -> Result<Vec<ClassifiedRequest>, AppError> {
    let since = options
        .since
        .as_deref()
        .map(|value| parse_time_bound(value, "since"))
        .transpose()?;
    let until = options
        .until
        .as_deref()
        .map(|value| parse_time_bound(value, "until"))
        .transpose()?;
    if let (Some(since), Some(until)) = (since, until) {
        if since > until {
            return Err(AppError::InvalidArguments(
                "--since must not be later than --until".to_string(),
            ));
        }
    }

    let mut classified = Vec::new();
    for path in &options.files {
        let source_id = path.display().to_string();
        let reader = LogReader::new(&source_id);
        let mut parser =
            crawlreplay_import::LogParser::new(&source_id, false, options.log_format.clone());
        let mut process = |line: &str| {
            let Some(mut request) = parser.parse_line(line)? else {
                return Ok(());
            };
            if !matches!(request.method.as_str(), "GET" | "HEAD") {
                return Ok(());
            }

            if since.is_some() || until.is_some() {
                let timestamp = request.timestamp.as_deref().ok_or_else(|| {
                    crawlreplay_import::ImportError::MalformedRecord {
                        source_id: request.source_id.clone(),
                        line: request.record_number,
                        reason: "cannot apply time filters because the record has no timestamp"
                            .to_string(),
                    }
                })?;
                let timestamp = parse_timestamp(timestamp).ok_or_else(|| {
                    crawlreplay_import::ImportError::MalformedRecord {
                        source_id: request.source_id.clone(),
                        line: request.record_number,
                        reason: "cannot apply time filters because the timestamp is unsupported"
                            .to_string(),
                    }
                })?;
                if since.is_some_and(|bound| timestamp < bound)
                    || until.is_some_and(|bound| timestamp > bound)
                {
                    return Ok(());
                }
            }

            let claim = classify_crawler(request.user_agent.as_deref().unwrap_or(""));
            let identity = verify_identity(&claim, request.source_ip.as_deref());
            if options.verified_only && identity.verdict != IdentityVerdict::Verified {
                return Ok(());
            }
            if !options.crawlers.is_empty()
                && !options
                    .crawlers
                    .iter()
                    .any(|filter| crawler_matches(&identity, filter))
            {
                return Ok(());
            }
            if options.drop_client_ip {
                request.source_ip = None;
            }
            classified.push(ClassifiedRequest { request, identity });
            Ok(())
        };

        let result = if path == Path::new("-") {
            reader.read_stdin(&mut process)
        } else {
            reader.read_file(path, &mut process)
        };
        result.map_err(|error| {
            AppError::Import(format!("cannot import log '{}': {error}", path.display()))
        })?;
    }
    Ok(classified)
}

pub fn fetcher_config(
    concurrency: usize,
    timeout: u64,
    rate: f64,
) -> Result<FetcherConfig, AppError> {
    let min_interval = if rate == 0.0 {
        Duration::ZERO
    } else {
        Duration::try_from_secs_f64(1.0 / rate).map_err(|_| {
            AppError::InvalidArguments("requests per second is outside the supported range".into())
        })?
    };
    Ok(FetcherConfig {
        concurrency,
        request_timeout: Duration::from_secs(timeout),
        min_interval,
        ..FetcherConfig::default()
    })
}

pub fn group_requests(
    requests: Vec<ClassifiedRequest>,
    origin: &str,
    cohorts: &[PathCohort],
) -> Vec<RequestGroup> {
    let mut groups: BTreeMap<String, GroupAccumulator> = BTreeMap::new();
    for classified in requests {
        let key = format!("{}{}", origin, classified.request.normalized_path());
        let entry = groups.entry(key).or_insert_with(|| GroupAccumulator {
            request: classified.request.clone(),
            request_count: 0,
            crawlers: BTreeMap::new(),
        });
        entry.request_count += 1;
        let crawler = entry
            .crawlers
            .entry(classified.identity.key_slug())
            .or_insert_with(|| CrawlerSample {
                source_ref: format!(
                    "{}:{}",
                    classified.request.source_id, classified.request.record_number
                ),
                exposure: CrawlerExposure {
                    identity: classified.identity,
                    request_count: 0,
                },
            });
        crawler.exposure.request_count += 1;
        if entry.request.method == "HEAD" && classified.request.method == "GET" {
            entry.request = classified.request;
        }
    }

    groups
        .into_values()
        .map(|accumulator| {
            let mut crawlers: Vec<_> = accumulator.crawlers.into_values().collect();
            crawlers.sort_by_key(|sample| sample.exposure.report_key());
            RequestGroup {
                cohorts: matching_cohorts(&accumulator.request.path, cohorts),
                request: accumulator.request,
                request_count: accumulator.request_count,
                crawlers,
            }
        })
        .collect()
}

pub fn deterministic_sample(groups: &mut Vec<RequestGroup>, count: usize, seed: u64) {
    groups.sort_by(|left, right| {
        let left_key = left.request.normalized_path();
        let right_key = right.request.normalized_path();
        sample_score(&left_key, seed)
            .cmp(&sample_score(&right_key, seed))
            .then_with(|| left_key.cmp(&right_key))
    });
    groups.truncate(count);
}

pub fn parse_cli_cohorts(values: &[String]) -> Result<Vec<PathCohort>, AppError> {
    values
        .iter()
        .map(|value| {
            let (name, pattern) = value.split_once('=').ok_or_else(|| {
                AppError::InvalidArguments(
                    "--cohort must use NAME=PATTERN, for example products=/products/*".to_string(),
                )
            })?;
            PathCohort::new(name, pattern)
        })
        .collect()
}

pub fn validate_origin(value: &str, label: &str) -> Result<String, AppError> {
    let url = url::Url::parse(value).map_err(|_| {
        AppError::InvalidArguments(format!("{label} origin must be a valid HTTP(S) URL"))
    })?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(AppError::InvalidArguments(format!(
            "{label} origin must use HTTP or HTTPS and include a host"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AppError::InvalidArguments(format!(
            "{label} origin must not contain credentials"
        )));
    }
    if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
        return Err(AppError::InvalidArguments(format!(
            "{label} origin must not contain a path, query, or fragment"
        )));
    }
    Ok(url.origin().ascii_serialization())
}

pub fn join_origin_and_path(origin: &str, path: &str) -> String {
    format!("{}{}", origin.trim_end_matches('/'), path)
}

impl PathCohort {
    pub fn new(name: impl Into<String>, pattern: impl Into<String>) -> Result<Self, AppError> {
        let name = name.into();
        let pattern = pattern.into();
        if name.trim().is_empty() {
            return Err(AppError::InvalidArguments(
                "cohort name must not be empty".to_string(),
            ));
        }
        if name.chars().any(char::is_control) || pattern.chars().any(char::is_control) {
            return Err(AppError::InvalidArguments(
                "cohort names and patterns must not contain control characters".to_string(),
            ));
        }
        if !pattern.starts_with('/') {
            return Err(AppError::InvalidArguments(format!(
                "cohort '{}' pattern must start with /",
                name
            )));
        }
        let matcher = glob_to_regex(&pattern).map_err(|error| {
            AppError::InvalidArguments(format!("cohort '{}' pattern is invalid: {error}", name))
        })?;
        Ok(Self { name, matcher })
    }

    pub fn matches(&self, path: &str) -> bool {
        self.matcher.is_match(path)
    }
}

fn parse_time_bound(value: &str, label: &str) -> Result<OffsetDateTime, AppError> {
    parse_timestamp(value).ok_or_else(|| {
        AppError::InvalidArguments(format!(
            "--{label} must be RFC 3339 or Nginx log time, got an unsupported value"
        ))
    })
}

fn parse_timestamp(value: &str) -> Option<OffsetDateTime> {
    let value = value.trim();
    OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .ok()
        .or_else(|| OffsetDateTime::parse(value, NGINX_TIME_FORMAT).ok())
}

fn crawler_matches(identity: &CrawlerIdentity, filter: &str) -> bool {
    let filter = filter.to_ascii_lowercase();
    identity
        .family
        .to_string()
        .to_ascii_lowercase()
        .contains(&filter)
        || identity
            .product
            .as_deref()
            .is_some_and(|product| product.to_ascii_lowercase().contains(&filter))
        || identity.verdict.label().contains(&filter)
}

fn matching_cohorts(path: &str, cohorts: &[PathCohort]) -> Vec<String> {
    cohorts
        .iter()
        .filter(|cohort| cohort.matcher.is_match(path))
        .map(|cohort| cohort.name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn glob_to_regex(pattern: &str) -> Result<Regex, regex::Error> {
    let mut expression = String::from("^");
    let mut literal = String::new();
    for character in pattern.chars() {
        match character {
            '*' | '?' => {
                expression.push_str(&regex::escape(&literal));
                literal.clear();
                expression.push_str(if character == '*' { ".*" } else { "." });
            }
            _ => literal.push(character),
        }
    }
    expression.push_str(&regex::escape(&literal));
    expression.push('$');
    Regex::new(&expression)
}

fn sample_score(value: &str, seed: u64) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in seed.to_le_bytes().into_iter().chain(value.bytes()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crawlreplay_core::ImportFormat;

    fn classified(user_agent: &str, path: &str) -> ClassifiedRequest {
        ClassifiedRequest {
            request: ObservedRequest {
                source_id: "test.log".into(),
                record_number: 1,
                timestamp: None,
                source_ip: None,
                method: "GET".into(),
                host: "example.com".into(),
                path: path.into(),
                query_shape: None,
                raw_query: None,
                user_agent: Some(user_agent.into()),
                format: ImportFormat::NginxJson,
            },
            identity: classify_crawler(user_agent),
        }
    }

    #[test]
    fn groups_requests_by_url_and_crawler_identity() {
        let mut google_one = classified("Googlebot/2.1", "/products/one");
        google_one.request.method = "HEAD".into();
        google_one.identity.verdict = IdentityVerdict::Verified;
        let mut google_two = classified("Googlebot/2.1", "/products/one");
        google_two.identity.verdict = IdentityVerdict::Verified;
        let bing = classified("bingbot/2.0", "/products/one");

        let groups = group_requests(
            vec![google_one, google_two, bing],
            "https://example.com",
            &[],
        );
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].request.method, "GET");
        assert_eq!(groups[0].request_count, 3);
        assert_eq!(groups[0].crawlers.len(), 2);
    }

    #[test]
    fn request_rate_must_fit_a_timer_interval() {
        assert!(fetcher_config(1, 1, 1e-24).is_err());
        assert_eq!(
            fetcher_config(1, 1, 0.0).unwrap().min_interval,
            Duration::ZERO
        );
        assert_eq!(
            fetcher_config(1, 1, 0.01).unwrap().min_interval,
            Duration::from_secs(100)
        );
    }

    #[test]
    fn cohort_patterns_match_paths_without_queries() {
        let cohort = PathCohort::new("products", "/products/*").unwrap();
        assert_eq!(
            matching_cohorts("/products/widget", std::slice::from_ref(&cohort)),
            vec!["products"]
        );
        assert!(matching_cohorts("/blog/product", &[cohort]).is_empty());
    }

    #[test]
    fn parses_both_supported_timestamp_shapes() {
        assert!(parse_timestamp("2026-12-08T12:30:00+07:00").is_some());
        assert!(parse_timestamp("08/Dec/2026:12:30:00 +0700").is_some());
    }
}
