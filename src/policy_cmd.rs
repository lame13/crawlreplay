use std::path::PathBuf;

use crawlreplay_core::{evaluate, Finding, OutputFormat, RobotsMatcher, RobotsTxt};

use crate::error::AppError;
use crate::release_support::{
    import_classified, parse_cli_cohorts, ClassifiedRequest, InputOptions, PathCohort,
};

pub struct PolicyArgs {
    pub old: PathBuf,
    pub new: PathBuf,
    pub format: OutputFormat,
    pub thresholds_path: Option<PathBuf>,
    pub cohorts: Vec<String>,
}

pub struct PolicyAnalysis {
    pub findings: Vec<Finding>,
}

pub fn analyze(
    args: &PolicyArgs,
    classified: &[ClassifiedRequest],
) -> Result<PolicyAnalysis, AppError> {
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

    let requests: Vec<_> = classified
        .iter()
        .map(|classified| classified.request.clone())
        .collect();
    let identities: Vec<_> = classified
        .iter()
        .map(|classified| classified.identity.clone())
        .collect();
    let cohorts = parse_cli_cohorts(&args.cohorts)?;
    let mut findings = evaluate(
        &requests,
        &RobotsMatcher::new(old_robots),
        &RobotsMatcher::new(new_robots),
        &identities,
        None,
    );
    attach_cohorts(&mut findings, &cohorts);
    Ok(PolicyAnalysis { findings })
}

pub async fn execute(args: PolicyArgs, input: InputOptions) -> Result<i32, AppError> {
    let classified = import_classified(&input)?;
    let analysis = analyze(&args, &classified)?;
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
