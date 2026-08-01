use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crawlreplay_core::{
    compare_observations, Config, ExitCode, Fetcher, FetcherConfig, Finding, FindingRule,
    LogFormat, ObservedRequest, OutputFormat,
};
use crawlreplay_import::LogReader;
use crawlreplay_report::{JsonReport, MarkdownReport, SarifReport, TerminalReport};
use tokio::task::JoinSet;

use crate::error::AppError;

pub struct ReleaseArgs {
    pub origin: String,
    pub baseline_origin: String,
    pub files: Vec<PathBuf>,
    pub format: OutputFormat,
    pub concurrency: usize,
    pub timeout: u64,
    pub drop_client_ip: bool,
    pub max_urls: Option<usize>,
    pub seed: u64,
    pub log_format: Option<LogFormat>,
    pub allow_private: bool,
    pub replay_query_values: bool,
    pub requests_per_second: f64,
    pub thresholds_path: Option<PathBuf>,
}

#[derive(Clone)]
struct ReplayTarget {
    request: ObservedRequest,
    request_count: u64,
    baseline_origin: String,
    baseline_url: String,
    candidate_url: String,
    public_url: String,
}

struct ReplayResult {
    findings: Vec<Finding>,
    compared: bool,
}

pub async fn execute(args: ReleaseArgs) -> Result<i32, AppError> {
    let candidate_origin = validate_origin(&args.origin, "candidate")?;
    let baseline_origin = validate_origin(&args.baseline_origin, "baseline")?;

    let requests = import_requests(&args)?;
    let mut unique: BTreeMap<String, (ObservedRequest, u64, String)> = BTreeMap::new();
    for request in requests {
        let key = format!("{}{}", baseline_origin, request.normalized_path());
        let entry = unique
            .entry(key)
            .or_insert((request, 0, baseline_origin.clone()));
        entry.1 += 1;
    }

    if unique.is_empty() {
        return Err(AppError::Import(
            "no replayable GET or HEAD requests were found in the input".to_string(),
        ));
    }

    let mut sampled: Vec<(ObservedRequest, u64, String)> = unique.into_values().collect();
    if let Some(max_urls) = args.max_urls {
        deterministic_sample(&mut sampled, max_urls, args.seed);
    }

    let targets: Vec<ReplayTarget> = sampled
        .into_iter()
        .map(|(request, request_count, baseline_origin)| {
            let fetch_path = request.fetch_path(args.replay_query_values);
            let baseline_url = join_origin_and_path(&baseline_origin, &fetch_path);
            let candidate_url = join_origin_and_path(&candidate_origin, &fetch_path);
            let public_url = join_origin_and_path(&baseline_origin, &request.normalized_path());
            ReplayTarget {
                request,
                request_count,
                baseline_origin,
                baseline_url,
                candidate_url,
                public_url,
            }
        })
        .collect();

    let mut baseline_origins: Vec<String> = targets
        .iter()
        .map(|target| target.baseline_origin.clone())
        .collect();
    baseline_origins.sort();
    baseline_origins.dedup();

    let min_interval = if args.requests_per_second > 0.0 {
        std::time::Duration::from_secs_f64(1.0 / args.requests_per_second)
    } else {
        std::time::Duration::ZERO
    };
    let common_config = FetcherConfig {
        concurrency: args.concurrency,
        connect_timeout: std::time::Duration::from_secs(5),
        request_timeout: std::time::Duration::from_secs(args.timeout),
        max_response_bytes: 5 * 1024 * 1024,
        max_redirects: 10,
        allowed_origins: vec![],
        allow_private: false,
        min_interval,
    };
    let baseline_fetcher = Arc::new(
        Fetcher::new(FetcherConfig {
            allowed_origins: baseline_origins,
            ..common_config.clone()
        })
        .map_err(|error| AppError::InvalidArguments(format!("baseline fetch policy: {error}")))?,
    );
    let candidate_fetcher = Arc::new(
        Fetcher::new(FetcherConfig {
            allowed_origins: vec![candidate_origin.clone()],
            allow_private: args.allow_private,
            ..common_config
        })
        .map_err(|error| AppError::InvalidArguments(format!("candidate fetch policy: {error}")))?,
    );

    let (mut findings, successful_comparisons) = run_replays(
        targets,
        args.concurrency,
        baseline_fetcher,
        candidate_fetcher,
        Arc::<str>::from(candidate_origin),
    )
    .await?;

    findings.sort_by(|left, right| left.sort_key.cmp(&right.sort_key));
    let mut config = Config::release(
        args.drop_client_ip,
        args.format.clone(),
        args.concurrency,
        args.timeout,
        args.max_urls,
        args.requests_per_second,
    );
    if let Some(path) = &args.thresholds_path {
        let text = std::fs::read_to_string(path).map_err(|error| {
            AppError::InvalidArguments(format!(
                "cannot read threshold file '{}': {error}",
                path.display()
            ))
        })?;
        config.thresholds = serde_json::from_str(&text).map_err(|error| {
            AppError::InvalidArguments(format!(
                "threshold file '{}' is invalid: {error}",
                path.display()
            ))
        })?;
    }
    crawlreplay_core::apply_severity_overrides(&mut findings, &config.thresholds)
        .map_err(AppError::InvalidArguments)?;
    let threshold_outcome = crawlreplay_core::evaluate_thresholds(&findings, &config.thresholds);

    let exit_code = if successful_comparisons == 0 {
        ExitCode::NetworkFailure
    } else if threshold_outcome.failed {
        ExitCode::ThresholdFailed
    } else {
        ExitCode::Ok
    };

    render_report(args.format, findings, exit_code)?;
    for reason in &threshold_outcome.reasons {
        eprintln!("threshold exceeded: {reason}");
    }
    if successful_comparisons == 0 {
        eprintln!("release replay failed: no baseline/candidate pair could be compared");
    }

    Ok(exit_code.as_i32())
}

fn import_requests(args: &ReleaseArgs) -> Result<Vec<ObservedRequest>, AppError> {
    let mut requests = Vec::new();
    for path in &args.files {
        let source_id = path.display().to_string();
        let reader = LogReader::new(&source_id);
        let mut parser =
            crawlreplay_import::LogParser::new(&source_id, true, args.log_format.clone());
        let mut process = |line: &str| {
            if let Some(request) = parser.parse_line(line)? {
                if matches!(request.method.as_str(), "GET" | "HEAD") {
                    requests.push(request);
                }
            }
            Ok(())
        };
        let read_result = if path == Path::new("-") {
            reader.read_stdin(&mut process)
        } else {
            reader.read_file(path, &mut process)
        };
        read_result.map_err(|error| {
            AppError::Import(format!("cannot import log '{}': {error}", path.display()))
        })?;
    }
    Ok(requests)
}

async fn run_replays(
    targets: Vec<ReplayTarget>,
    concurrency: usize,
    baseline_fetcher: Arc<Fetcher>,
    candidate_fetcher: Arc<Fetcher>,
    candidate_origin: Arc<str>,
) -> Result<(Vec<Finding>, usize), AppError> {
    let mut targets = targets.into_iter();
    let mut tasks = JoinSet::new();
    let mut findings = Vec::new();
    let mut successful_comparisons = 0usize;

    loop {
        while tasks.len() < concurrency {
            let Some(target) = targets.next() else {
                break;
            };
            let baseline_fetcher = Arc::clone(&baseline_fetcher);
            let candidate_fetcher = Arc::clone(&candidate_fetcher);
            let candidate_origin = Arc::clone(&candidate_origin);
            tasks.spawn(async move {
                replay_target(
                    target,
                    baseline_fetcher,
                    candidate_fetcher,
                    candidate_origin,
                )
                .await
            });
        }

        if tasks.is_empty() {
            break;
        }
        let result = tasks
            .join_next()
            .await
            .ok_or_else(|| AppError::Internal("replay task set closed unexpectedly".to_string()))?
            .map_err(|error| AppError::Internal(format!("replay task failed: {error}")))?;
        successful_comparisons += usize::from(result.compared);
        findings.extend(result.findings);
    }

    Ok((findings, successful_comparisons))
}

async fn replay_target(
    target: ReplayTarget,
    baseline_fetcher: Arc<Fetcher>,
    candidate_fetcher: Arc<Fetcher>,
    candidate_origin: Arc<str>,
) -> ReplayResult {
    let source_ref = format!(
        "{}:{}",
        target.request.source_id, target.request.record_number
    );
    let baseline = match baseline_fetcher
        .fetch(&target.baseline_url, &target.request.method)
        .await
    {
        Ok(observation) => observation,
        Err(error) => {
            return ReplayResult {
                findings: vec![fetch_failure_finding(
                    FindingRule::BaselineFailure,
                    &target.public_url,
                    target.request_count,
                    source_ref,
                    error.to_string(),
                )],
                compared: false,
            };
        }
    };

    let candidate = match candidate_fetcher
        .fetch(&target.candidate_url, &target.request.method)
        .await
    {
        Ok(observation) => observation,
        Err(error) => {
            return ReplayResult {
                findings: vec![fetch_failure_finding(
                    FindingRule::CandidateFailure,
                    &target.public_url,
                    target.request_count,
                    source_ref,
                    error.to_string(),
                )],
                compared: false,
            };
        }
    };

    let mut findings = compare_observations(
        &target.public_url,
        &baseline,
        &candidate,
        Some(&candidate_origin),
    );
    for finding in &mut findings {
        finding.request_count = target.request_count;
        finding.source_refs.push(source_ref.clone());
    }
    ReplayResult {
        findings,
        compared: true,
    }
}

fn fetch_failure_finding(
    rule: FindingRule,
    public_url: &str,
    request_count: u64,
    source_ref: String,
    error: String,
) -> Finding {
    let rule_id = rule.id();
    let subject = if rule == FindingRule::BaselineFailure {
        "Baseline"
    } else {
        "Candidate"
    };
    Finding {
        rule_id: rule_id.to_string(),
        fingerprint: format!("{rule_id}:{public_url}"),
        severity: rule.default_severity(),
        crawler: None,
        url: public_url.to_string(),
        before: None,
        after: Some(format!("fetch failed: {error}")),
        explanation: format!("{subject} fetch failed: {error}"),
        source_refs: vec![source_ref],
        sort_key: format!(
            "{:04}:{rule_id}:{public_url}",
            rule.default_severity() as u8
        ),
        request_count,
    }
}

fn render_report(
    format: OutputFormat,
    findings: Vec<Finding>,
    exit_code: ExitCode,
) -> Result<(), AppError> {
    let result = match format {
        OutputFormat::Terminal => {
            TerminalReport::new(findings, stdout_supports_color()).write(&mut std::io::stdout())
        }
        OutputFormat::Json => JsonReport::new(findings, exit_code).write(&mut std::io::stdout()),
        OutputFormat::Markdown => MarkdownReport::new(findings).write(&mut std::io::stdout()),
        OutputFormat::Sarif => SarifReport::new(findings).write(&mut std::io::stdout()),
    };
    result.map_err(|error| AppError::Internal(format!("cannot write report: {error}")))
}

fn validate_origin(value: &str, label: &str) -> Result<String, AppError> {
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

fn join_origin_and_path(origin: &str, path: &str) -> String {
    format!("{}{}", origin.trim_end_matches('/'), path)
}

fn deterministic_sample(items: &mut Vec<(ObservedRequest, u64, String)>, count: usize, seed: u64) {
    items.sort_by(|left, right| {
        let left_key = format!("{}{}", left.2, left.0.normalized_path());
        let right_key = format!("{}{}", right.2, right.0.normalized_path());
        sample_score(&left_key, seed)
            .cmp(&sample_score(&right_key, seed))
            .then_with(|| left_key.cmp(&right_key))
    });
    items.truncate(count);
}

fn sample_score(value: &str, seed: u64) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in seed.to_le_bytes().into_iter().chain(value.bytes()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn stdout_supports_color() -> bool {
    std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map_or(true, |term| term != "dumb")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crawlreplay_core::ImportFormat;

    fn request(path: &str) -> ObservedRequest {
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
            user_agent: None,
            format: ImportFormat::NginxJson,
        }
    }

    #[test]
    fn origin_rejects_paths_and_credentials() {
        assert!(validate_origin("https://example.com", "candidate").is_ok());
        assert!(validate_origin("https://example.com/path", "candidate").is_err());
        assert!(validate_origin("https://user@example.com", "candidate").is_err());
    }

    #[test]
    fn sampling_is_seeded_and_bounded() {
        let original: Vec<_> = (0..20)
            .map(|index| {
                (
                    request(&format!("/page/{index}")),
                    1,
                    "https://example.com".into(),
                )
            })
            .collect();
        let mut first = original.clone();
        let mut second = original;
        deterministic_sample(&mut first, 5, 1);
        deterministic_sample(&mut second, 5, 2);
        assert_eq!(first.len(), 5);
        assert_eq!(second.len(), 5);
        let first_paths: Vec<_> = first.iter().map(|item| item.0.path.as_str()).collect();
        let second_paths: Vec<_> = second.iter().map(|item| item.0.path.as_str()).collect();
        assert_ne!(first_paths, second_paths);
    }
}
