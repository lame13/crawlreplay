use std::path::{Path, PathBuf};

use crawlreplay_core::{ExitCode, Finding, OutputFormat};

use crate::error::AppError;
use crate::manifest::{load_manifest, ResolvedManifest};
use crate::policy_cmd::{self, PolicyArgs};
use crate::release_cmd::{self, ReleaseArgs};

pub async fn execute(manifest_path: PathBuf) -> Result<i32, AppError> {
    let manifest = load_manifest(&manifest_path)?;
    if manifest.policy.is_none()
        && (manifest.targets.candidate_origin.is_none()
            || (manifest.targets.baseline_origin.is_none()
                && manifest.targets.baseline_snapshot.is_none()))
    {
        return Err(AppError::InvalidArguments(
            "manifest must configure a policy check or a release check with candidate and baseline"
                .to_string(),
        ));
    }

    let mut findings = Vec::new();
    if let Some((old, new)) = &manifest.policy {
        let analysis = policy_cmd::analyze(&PolicyArgs {
            old: old.clone(),
            new: new.clone(),
            files: manifest.logs.clone(),
            format: OutputFormat::Terminal,
            drop_client_ip: manifest.drop_client_ip,
            verified_only: manifest.verified_only,
            log_format: manifest.log_format.clone(),
            thresholds_path: None,
            crawlers: manifest.crawlers.clone(),
            since: manifest.since.clone(),
            until: manifest.until.clone(),
            cohorts: manifest.cohorts.clone(),
        })
        .await?;
        findings.extend(analysis.findings);
    }

    let mut release_attempted = false;
    let mut release_succeeded = false;
    if let Some(candidate_origin) = &manifest.targets.candidate_origin {
        release_attempted = true;
        let analysis = release_cmd::analyze(&ReleaseArgs {
            origin: candidate_origin.clone(),
            baseline_origin: manifest.targets.baseline_origin.clone(),
            baseline_snapshot: manifest.targets.baseline_snapshot.clone(),
            files: manifest.logs.clone(),
            format: OutputFormat::Terminal,
            concurrency: manifest.replay.concurrency,
            timeout: manifest.replay.timeout,
            drop_client_ip: manifest.drop_client_ip,
            max_urls: manifest.replay.max_urls,
            seed: manifest.replay.seed,
            log_format: manifest.log_format.clone(),
            allow_private: manifest.replay.allow_private,
            replay_query_values: manifest.replay.replay_query_values,
            requests_per_second: manifest.replay.requests_per_second,
            thresholds_path: None,
            verified_only: manifest.verified_only,
            crawlers: manifest.crawlers.clone(),
            since: manifest.since.clone(),
            until: manifest.until.clone(),
            cohorts: manifest.cohorts.clone(),
        })
        .await?;
        release_succeeded = analysis.successful_comparisons > 0;
        findings.extend(analysis.findings);
    }

    findings.sort_by(|left, right| left.sort_key.cmp(&right.sort_key));
    let (outcome, threshold_exit) =
        crate::thresholds::finalize(&mut findings, &manifest.thresholds)?;
    let exit_code = if release_attempted && !release_succeeded {
        ExitCode::NetworkFailure
    } else {
        threshold_exit
    };
    render(&manifest, findings, exit_code)?;
    for reason in &outcome.reasons {
        eprintln!("threshold exceeded: {reason}");
    }
    if exit_code == ExitCode::NetworkFailure {
        eprintln!("release replay failed: no baseline/candidate pair could be compared");
    }
    Ok(exit_code.as_i32())
}

fn render(
    manifest: &ResolvedManifest,
    findings: Vec<Finding>,
    exit_code: ExitCode,
) -> Result<(), AppError> {
    if manifest.formats.len() == 1 && manifest.report_directory.is_none() {
        return crate::reporting::write_stdout(&manifest.formats[0], findings, exit_code);
    }
    let directory = manifest.report_directory.as_deref().ok_or_else(|| {
        AppError::InvalidArguments(
            "manifest reports.directory is required for multiple output formats".to_string(),
        )
    })?;
    std::fs::create_dir_all(directory).map_err(|error| {
        AppError::InvalidArguments(format!(
            "cannot create report directory '{}': {error}",
            directory.display()
        ))
    })?;
    for format in &manifest.formats {
        let path = report_path(directory, format, manifest.formats.len());
        let file = std::fs::File::create(&path).map_err(|error| {
            AppError::Internal(format!(
                "cannot create report '{}': {error}",
                path.display()
            ))
        })?;
        crate::reporting::write_report(format, findings.clone(), exit_code, file, false)?;
        eprintln!("wrote {}", path.display());
    }
    Ok(())
}

fn report_path(directory: &Path, format: &OutputFormat, total: usize) -> PathBuf {
    let suffix = if total == 1 {
        String::new()
    } else {
        format!("-{}", crate::reporting::format_name(format))
    };
    directory.join(format!(
        "crawlreplay-report{suffix}.{}",
        crate::reporting::extension(format)
    ))
}
