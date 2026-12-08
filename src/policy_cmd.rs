use std::path::PathBuf;

use crawlreplay_core::{
    evaluate, Finding, IdentityVerdict, LogFormat, OutputFormat, RobotsMatcher, RobotsTxt,
};

use crate::error::AppError;
use crate::release_support::{import_classified, parse_cli_cohorts, InputOptions, PathCohort};

pub struct PolicyArgs {
    pub old: PathBuf,
    pub new: PathBuf,
    pub files: Vec<PathBuf>,
    pub format: OutputFormat,
    pub drop_client_ip: bool,
    pub verified_only: bool,
    pub log_format: Option<LogFormat>,
    pub thresholds_path: Option<PathBuf>,
    pub crawlers: Vec<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub cohorts: Vec<String>,
}

pub struct PolicyAnalysis {
    pub findings: Vec<Finding>,
}

pub async fn analyze(args: &PolicyArgs) -> Result<PolicyAnalysis, AppError> {
    let old_text = std::fs::read_to_string(&args.old).map_err(|error| {
        AppError::InvalidArguments(format!(
            "cannot read the old robots file '{}': {error}",
            args.old.display()
        ))
    })?;
    let new_text = std::fs::read_to_string(&args.new).map_err(|error| {
        AppError::InvalidArguments(format!(
            "cannot read the new robots file '{}': {error}",
            args.new.display()
        ))
    })?;

    let old_robots = RobotsTxt::parse(args.old.display().to_string(), &old_text)
        .map_err(|error| AppError::InvalidArguments(format!("old robots file: {error}")))?;
    let new_robots = RobotsTxt::parse(args.new.display().to_string(), &new_text)
        .map_err(|error| AppError::InvalidArguments(format!("new robots file: {error}")))?;

    let classified = import_classified(&InputOptions {
        files: &args.files,
        drop_client_ip: args.drop_client_ip,
        log_format: &args.log_format,
        verified_only: args.verified_only,
        crawlers: &args.crawlers,
        since: args.since.as_deref(),
        until: args.until.as_deref(),
    })?;
    let requests: Vec<_> = classified
        .iter()
        .map(|classified| classified.request.clone())
        .collect();
    let identities: Vec<_> = classified
        .into_iter()
        .map(|classified| classified.identity)
        .collect();
    let filter_identity = args.verified_only.then_some(IdentityVerdict::Verified);
    let cohorts = parse_cli_cohorts(&args.cohorts)?;
    let mut findings = evaluate(
        &requests,
        &RobotsMatcher::new(old_robots),
        &RobotsMatcher::new(new_robots),
        &identities,
        filter_identity,
    );
    attach_cohorts(&mut findings, &cohorts);
    Ok(PolicyAnalysis { findings })
}

pub async fn execute(args: PolicyArgs) -> Result<i32, AppError> {
    let analysis = analyze(&args).await?;
    let thresholds = crate::thresholds::load_thresholds(args.thresholds_path.as_deref())?;
    let mut findings = analysis.findings;
    let (outcome, exit_code) = crate::thresholds::finalize(&mut findings, &thresholds)?;
    crate::reporting::write_stdout(&args.format, findings, exit_code)?;
    for reason in &outcome.reasons {
        eprintln!("threshold reached: {reason}");
    }
    Ok(exit_code.as_i32())
}

fn attach_cohorts(findings: &mut [Finding], cohorts: &[PathCohort]) {
    for finding in findings {
        let path = finding
            .url
            .split_once('?')
            .map_or(finding.url.as_str(), |(path, _)| path);
        finding.cohorts = cohorts
            .iter()
            .filter(|cohort| cohort.matches(path))
            .map(|cohort| cohort.name.clone())
            .collect();
        finding.cohorts.sort();
        finding.cohorts.dedup();
    }
}
