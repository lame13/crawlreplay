use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use crawlreplay_core::{
    compare_observations, ExitCode, Fetcher, FetcherConfig, Finding, FindingRule, OutputFormat,
    SnapshotEntry,
};
use tokio::task::JoinSet;

use crate::error::AppError;
use crate::release_support::{
    deterministic_sample, fetcher_config, group_requests, import_classified, join_origin_and_path,
    parse_cli_cohorts, validate_origin, ClassifiedRequest, CrawlerSample, InputOptions,
    RequestGroup,
};

pub struct ReleaseArgs {
    pub origin: String,
    pub baseline_origin: Option<String>,
    pub baseline_snapshot: Option<PathBuf>,
    pub format: OutputFormat,
    pub concurrency: usize,
    pub timeout: u64,
    pub max_urls: Option<usize>,
    pub seed: u64,
    pub allow_private: bool,
    pub replay_query_values: bool,
    pub requests_per_second: f64,
    pub thresholds_path: Option<PathBuf>,
    pub cohorts: Vec<String>,
}

pub struct ReleaseAnalysis {
    pub findings: Vec<Finding>,
    pub successful_comparisons: usize,
}

#[derive(Clone)]
struct ReplayTarget {
    method: String,
    crawlers: Vec<CrawlerSample>,
    cohorts: Vec<String>,
    baseline_url: String,
    candidate_url: String,
    public_url: String,
}

struct ReplayResult {
    findings: Vec<Finding>,
    compared: bool,
}

struct BaselineSource {
    origin: String,
    entries: Arc<BTreeMap<String, SnapshotEntry>>,
    fetcher: Option<Arc<Fetcher>>,
}

pub async fn analyze(
    args: &ReleaseArgs,
    classified: Vec<ClassifiedRequest>,
) -> Result<ReleaseAnalysis, AppError> {
    let candidate_origin = validate_origin(&args.origin, "candidate")?;
    let baseline = load_baseline(args)?;

    if classified.is_empty() {
        return Err(AppError::Import(
            "no replayable GET or HEAD requests matched the input filters".to_string(),
        ));
    }

    let cohorts = parse_cli_cohorts(&args.cohorts)?;
    let mut groups = group_requests(classified, &baseline.origin, &cohorts);
    if let Some(max_urls) = args.max_urls {
        deterministic_sample(&mut groups, max_urls, args.seed);
    }
    let targets = groups
        .into_iter()
        .map(|group| {
            target_from_group(
                group,
                &baseline.origin,
                &candidate_origin,
                args.replay_query_values,
            )
        })
        .collect::<Vec<_>>();

    let candidate_fetcher = Arc::new(
        Fetcher::new(FetcherConfig {
            allowed_origins: vec![candidate_origin.clone()],
            allow_private: args.allow_private,
            ..fetcher_config(args.concurrency, args.timeout, args.requests_per_second)?
        })
        .map_err(|error| AppError::InvalidArguments(format!("candidate fetch policy: {error}")))?,
    );

    let (mut findings, successful_comparisons) = run_replays(
        targets,
        args.concurrency,
        baseline.fetcher,
        baseline.entries,
        candidate_fetcher,
        Arc::<str>::from(candidate_origin),
    )
    .await?;
    findings.sort_by(|left, right| left.sort_key.cmp(&right.sort_key));

    Ok(ReleaseAnalysis {
        findings,
        successful_comparisons,
    })
}

pub async fn execute(args: ReleaseArgs, input: InputOptions) -> Result<i32, AppError> {
    let classified = import_classified(&input)?;
    let analysis = analyze(&args, classified).await?;
    let thresholds = crate::thresholds::load_thresholds(args.thresholds_path.as_deref())?;
    let mut findings = analysis.findings;
    let (outcome, threshold_exit) = crate::thresholds::finalize(&mut findings, &thresholds)?;
    let exit_code = if analysis.successful_comparisons == 0 {
        ExitCode::NetworkFailure
    } else {
        threshold_exit
    };
    if exit_code == ExitCode::NetworkFailure {
        findings.retain(|finding| {
            finding.rule_id == FindingRule::BaselineFailure.id()
                || finding.rule_id == FindingRule::CandidateFailure.id()
        });
    }
    crate::reporting::write_stdout(&args.format, findings, exit_code)?;
    for reason in &outcome.reasons {
        eprintln!("threshold exceeded: {reason}");
    }
    if exit_code == ExitCode::NetworkFailure {
        eprintln!("release replay failed: no baseline/candidate pair could be compared");
    }
    Ok(exit_code.as_i32())
}

fn load_baseline(args: &ReleaseArgs) -> Result<BaselineSource, AppError> {
    match (&args.baseline_origin, &args.baseline_snapshot) {
        (Some(origin), None) => {
            let origin = validate_origin(origin, "baseline")?;
            let fetcher = Arc::new(
                Fetcher::new(FetcherConfig {
                    allowed_origins: vec![origin.clone()],
                    allow_private: false,
                    ..fetcher_config(args.concurrency, args.timeout, args.requests_per_second)?
                })
                .map_err(|error| {
                    AppError::InvalidArguments(format!("baseline fetch policy: {error}"))
                })?,
            );
            Ok(BaselineSource {
                origin,
                entries: Arc::new(BTreeMap::new()),
                fetcher: Some(fetcher),
            })
        }
        (None, Some(path)) => {
            let pack = crate::snapshot_io::read_snapshot(path)?;
            let entries = crate::snapshot_io::snapshot_index(&pack)?;
            Ok(BaselineSource {
                origin: pack.origin,
                entries: Arc::new(entries),
                fetcher: None,
            })
        }
        (Some(_), Some(_)) => Err(AppError::InvalidArguments(
            "--baseline-origin and --baseline-snapshot cannot be used together".to_string(),
        )),
        (None, None) => Err(AppError::InvalidArguments(
            "release requires --baseline-origin or --baseline-snapshot".to_string(),
        )),
    }
}

fn target_from_group(
    group: RequestGroup,
    baseline_origin: &str,
    candidate_origin: &str,
    replay_query_values: bool,
) -> ReplayTarget {
    let fetch_path = group.request.fetch_path(replay_query_values);
    let public_path = group.request.normalized_path();
    ReplayTarget {
        method: group.request.method,
        crawlers: group.crawlers,
        cohorts: group.cohorts,
        baseline_url: join_origin_and_path(baseline_origin, &fetch_path),
        candidate_url: join_origin_and_path(candidate_origin, &fetch_path),
        public_url: join_origin_and_path(baseline_origin, &public_path),
    }
}

async fn run_replays(
    targets: Vec<ReplayTarget>,
    concurrency: usize,
    baseline_fetcher: Option<Arc<Fetcher>>,
    snapshot_entries: Arc<BTreeMap<String, SnapshotEntry>>,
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
            let baseline_fetcher = baseline_fetcher.clone();
            let snapshot_entries = Arc::clone(&snapshot_entries);
            let candidate_fetcher = Arc::clone(&candidate_fetcher);
            let candidate_origin = Arc::clone(&candidate_origin);
            tasks.spawn(async move {
                replay_target(
                    target,
                    baseline_fetcher,
                    snapshot_entries,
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
    baseline_fetcher: Option<Arc<Fetcher>>,
    snapshot_entries: Arc<BTreeMap<String, SnapshotEntry>>,
    candidate_fetcher: Arc<Fetcher>,
    candidate_origin: Arc<str>,
) -> ReplayResult {
    let baseline = if let Some(fetcher) = baseline_fetcher {
        match fetcher.fetch(&target.baseline_url, &target.method).await {
            Ok(observation) => observation,
            Err(error) => {
                return ReplayResult {
                    findings: attach_crawler_findings(
                        vec![fetch_failure_finding(
                            FindingRule::BaselineFailure,
                            &target.public_url,
                            error.to_string(),
                        )],
                        &target,
                    ),
                    compared: false,
                };
            }
        }
    } else {
        match snapshot_entries.get(&target.public_url) {
            Some(SnapshotEntry {
                observation: Some(observation),
                ..
            }) => observation.clone(),
            Some(SnapshotEntry {
                observation: None,
                error,
                ..
            }) => {
                return ReplayResult {
                    findings: attach_crawler_findings(
                        vec![fetch_failure_finding(
                            FindingRule::BaselineFailure,
                            &target.public_url,
                            error
                                .clone()
                                .unwrap_or_else(|| "snapshot has no observation".to_string()),
                        )],
                        &target,
                    ),
                    compared: false,
                };
            }
            None => {
                return ReplayResult {
                    findings: attach_crawler_findings(
                        vec![fetch_failure_finding(
                            FindingRule::BaselineFailure,
                            &target.public_url,
                            "URL is missing from the baseline snapshot".to_string(),
                        )],
                        &target,
                    ),
                    compared: false,
                };
            }
        }
    };

    let candidate = match candidate_fetcher
        .fetch(&target.candidate_url, &baseline.method)
        .await
    {
        Ok(observation) => observation,
        Err(error) => {
            return ReplayResult {
                findings: attach_crawler_findings(
                    vec![fetch_failure_finding(
                        FindingRule::CandidateFailure,
                        &target.public_url,
                        error.to_string(),
                    )],
                    &target,
                ),
                compared: false,
            };
        }
    };

    let findings = compare_observations(
        &target.public_url,
        &baseline,
        &candidate,
        Some(&candidate_origin),
    );
    ReplayResult {
        findings: attach_crawler_findings(findings, &target),
        compared: true,
    }
}

fn attach_crawler_findings(findings: Vec<Finding>, target: &ReplayTarget) -> Vec<Finding> {
    let mut output = Vec::new();
    for sample in &target.crawlers {
        let exposure = &sample.exposure;
        let label = exposure.identity.report_label();
        let slug = exposure.identity.key_slug();
        for finding in &findings {
            let mut finding = finding.clone();
            finding.crawler = Some(label.clone());
            finding.request_count = exposure.request_count;
            finding.cohorts = target.cohorts.clone();
            finding.fingerprint = format!("{}:{slug}", finding.fingerprint);
            finding.sort_key = format!("{}:{slug}", finding.sort_key);
            finding.source_refs.push(sample.source_ref.clone());
            output.push(finding);
        }
    }
    output.sort_by(|left, right| left.sort_key.cmp(&right.sort_key));
    output
}

fn fetch_failure_finding(rule: FindingRule, public_url: &str, error: String) -> Finding {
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
        source_refs: vec![],
        sort_key: format!(
            "{:04}:{rule_id}:{public_url}",
            rule.default_severity() as u8
        ),
        request_count: 1,
        cohorts: vec![],
    }
}
