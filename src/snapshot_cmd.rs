use std::path::PathBuf;
use std::sync::Arc;

use crawlreplay_core::{ExitCode, Fetcher, FetcherConfig, SnapshotEntry, SnapshotPack};
use tokio::task::JoinSet;

use crate::error::AppError;
use crate::release_support::{
    deterministic_sample, fetcher_config, group_requests, import_classified, join_origin_and_path,
    validate_origin, InputOptions, RequestGroup,
};

pub struct SnapshotArgs {
    pub origin: String,
    pub output: PathBuf,
    pub force: bool,
    pub concurrency: usize,
    pub timeout: u64,
    pub max_urls: Option<usize>,
    pub seed: u64,
    pub allow_private: bool,
    pub replay_query_values: bool,
    pub requests_per_second: f64,
}

pub async fn execute(args: SnapshotArgs, input: InputOptions) -> Result<i32, AppError> {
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
    let classified = import_classified(&input)?;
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
            ..fetcher_config(args.concurrency, args.timeout, args.requests_per_second)?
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
                    crawlers: group
                        .crawlers
                        .into_iter()
                        .map(|sample| sample.exposure)
                        .collect(),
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
