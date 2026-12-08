use std::path::PathBuf;
use std::sync::Arc;

use crawlreplay_core::{ExitCode, Fetcher, FetcherConfig, LogFormat, SnapshotEntry, SnapshotPack};
use tokio::task::JoinSet;

use crate::error::AppError;
use crate::release_support::{
    deterministic_sample, group_requests, import_classified, join_origin_and_path, validate_origin,
    InputOptions, RequestGroup,
};

pub struct SnapshotArgs {
    pub origin: String,
    pub output: PathBuf,
    pub force: bool,
    pub files: Vec<PathBuf>,
    pub concurrency: usize,
    pub timeout: u64,
    pub drop_client_ip: bool,
    pub max_urls: Option<usize>,
    pub seed: u64,
    pub log_format: Option<LogFormat>,
    pub allow_private: bool,
    pub replay_query_values: bool,
    pub requests_per_second: f64,
    pub verified_only: bool,
    pub crawlers: Vec<String>,
    pub since: Option<String>,
    pub until: Option<String>,
}

pub async fn execute(args: SnapshotArgs) -> Result<i32, AppError> {
    if !args.force && args.output.exists() {
        return Err(AppError::InvalidArguments(format!(
            "baseline snapshot '{}' already exists; use --force to replace it",
            args.output.display()
        )));
    }
    if let Some(parent) = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        if !parent.is_dir() {
            return Err(AppError::InvalidArguments(format!(
                "snapshot directory '{}' does not exist",
                parent.display()
            )));
        }
    }
    let origin = validate_origin(&args.origin, "baseline")?;
    let classified = import_classified(&InputOptions {
        files: &args.files,
        drop_client_ip: args.drop_client_ip,
        log_format: &args.log_format,
        verified_only: args.verified_only,
        crawlers: &args.crawlers,
        since: args.since.as_deref(),
        until: args.until.as_deref(),
    })?;
    if classified.is_empty() {
        return Err(AppError::Import(
            "no replayable GET or HEAD requests matched the input filters".to_string(),
        ));
    }

    let mut groups = group_requests(classified, &origin, &[]);
    if let Some(max_urls) = args.max_urls {
        deterministic_sample(&mut groups, max_urls, args.seed);
    }
    let fetcher = Arc::new(
        Fetcher::new(FetcherConfig {
            allowed_origins: vec![origin.clone()],
            allow_private: args.allow_private,
            ..fetcher_config(&args)?
        })
        .map_err(|error| AppError::InvalidArguments(format!("baseline fetch policy: {error}")))?,
    );
    let (entries, successes) = fetch_entries(
        groups,
        args.concurrency,
        fetcher,
        Arc::<str>::from(origin.clone()),
        args.replay_query_values,
    )
    .await?;
    let pack = SnapshotPack::new(origin, entries);
    crate::snapshot_io::write_snapshot(&args.output, &pack, args.force)?;
    eprintln!(
        "wrote {} snapshot entries to {} ({} successful fetches)",
        pack.entries.len(),
        args.output.display(),
        successes
    );
    if successes == 0 {
        Ok(ExitCode::NetworkFailure.as_i32())
    } else {
        Ok(ExitCode::Ok.as_i32())
    }
}

fn fetcher_config(args: &SnapshotArgs) -> Result<FetcherConfig, AppError> {
    let min_interval = if args.requests_per_second == 0.0 {
        std::time::Duration::ZERO
    } else {
        let seconds = 1.0 / args.requests_per_second;
        if !seconds.is_finite() {
            return Err(AppError::InvalidArguments(
                "--requests-per-second is invalid".to_string(),
            ));
        }
        std::time::Duration::from_secs_f64(seconds)
    };
    Ok(FetcherConfig {
        concurrency: args.concurrency,
        connect_timeout: std::time::Duration::from_secs(5),
        request_timeout: std::time::Duration::from_secs(args.timeout),
        max_response_bytes: 5 * 1024 * 1024,
        max_redirects: 10,
        allowed_origins: vec![],
        allow_private: false,
        min_interval,
    })
}

async fn fetch_entries(
    groups: Vec<RequestGroup>,
    concurrency: usize,
    fetcher: Arc<Fetcher>,
    origin: Arc<str>,
    replay_query_values: bool,
) -> Result<(Vec<SnapshotEntry>, usize), AppError> {
    let mut groups = groups.into_iter();
    let mut tasks = JoinSet::new();
    let mut entries = Vec::new();
    let mut successes = 0usize;

    loop {
        while tasks.len() < concurrency {
            let Some(group) = groups.next() else {
                break;
            };
            let fetcher = Arc::clone(&fetcher);
            let origin = Arc::clone(&origin);
            tasks.spawn(async move {
                let fetch_path = group.request.fetch_path(replay_query_values);
                let fetch_url = join_origin_and_path(&origin, &fetch_path);
                let public_url = join_origin_and_path(&origin, &group.request.normalized_path());
                let result = fetcher.fetch(&fetch_url, &group.request.method).await;
                let (observation, error) = match result {
                    Ok(observation) => (Some(observation), None),
                    Err(error) => (None, Some(error.to_string())),
                };
                SnapshotEntry {
                    public_url,
                    request_count: group.request_count,
                    crawlers: group.crawlers,
                    observation,
                    error,
                }
            });
        }
        if tasks.is_empty() {
            break;
        }
        let entry = tasks
            .join_next()
            .await
            .ok_or_else(|| AppError::Internal("snapshot task set closed unexpectedly".to_string()))?
            .map_err(|error| AppError::Internal(format!("snapshot task failed: {error}")))?;
        if entry.observation.is_some() {
            successes += 1;
        }
        entries.push(entry);
    }

    entries.sort_by(|left, right| left.public_url.cmp(&right.public_url));
    Ok((entries, successes))
}
