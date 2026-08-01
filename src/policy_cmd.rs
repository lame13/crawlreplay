use std::io::IsTerminal;
use std::path::Path;
use std::path::PathBuf;

use crawlreplay_core::{
    classify_crawler, evaluate, verify_identity, Config, ExitCode, IdentityVerdict, LogFormat,
    OutputFormat, RobotsMatcher, RobotsTxt,
};
use crawlreplay_import::LogReader;
use crawlreplay_report::{JsonReport, MarkdownReport, SarifReport, TerminalReport};

use crate::error::AppError;

pub struct PolicyArgs {
    pub old: PathBuf,
    pub new: PathBuf,
    pub files: Vec<PathBuf>,
    pub format: OutputFormat,
    pub drop_client_ip: bool,
    pub verified_only: bool,
    pub log_format: Option<LogFormat>,
    pub thresholds_path: Option<PathBuf>,
}

pub async fn execute(args: PolicyArgs) -> Result<i32, AppError> {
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

    let old_matcher = RobotsMatcher::new(old_robots);
    let new_matcher = RobotsMatcher::new(new_robots);

    // Import log records.
    let mut requests = Vec::new();
    let mut identities = Vec::new();

    for path in &args.files {
        let source_id = path.display().to_string();
        let reader = LogReader::new(&source_id);
        // The address is retained only long enough to evaluate crawler identity.
        let mut parser =
            crawlreplay_import::LogParser::new(&source_id, false, args.log_format.clone());
        let mut process = |line: &str| {
            let req = parser.parse_line(line)?;
            if let Some(mut r) = req {
                if r.method == "GET" || r.method == "HEAD" {
                    let claim = classify_crawler(r.user_agent.as_deref().unwrap_or(""));
                    identities.push(verify_identity(&claim, r.source_ip.as_deref()));
                    if args.drop_client_ip {
                        r.source_ip = None;
                    }
                    requests.push(r);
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

    // Filter by identity if requested.
    let filter_identity = if args.verified_only {
        Some(IdentityVerdict::Verified)
    } else {
        None
    };

    // Evaluate policy transitions.
    let mut findings = evaluate(
        &requests,
        &old_matcher,
        &new_matcher,
        &identities,
        filter_identity,
    );

    // Load threshold config (file or default).
    let mut config = Config::policy(args.drop_client_ip, args.format.clone());
    if let Some(ref path) = args.thresholds_path {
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

    // Render output.
    let exit_code = if threshold_outcome.failed {
        ExitCode::ThresholdFailed
    } else {
        ExitCode::Ok
    };

    match args.format {
        OutputFormat::Terminal => {
            let is_terminal = atty_is_terminal();
            let report = TerminalReport::new(findings, is_terminal);
            report
                .write(&mut std::io::stdout())
                .map_err(|error| AppError::Internal(format!("cannot write report: {error}")))?;
        }
        OutputFormat::Json => {
            let report = JsonReport::new(findings, exit_code);
            report
                .write(&mut std::io::stdout())
                .map_err(|error| AppError::Internal(format!("cannot write report: {error}")))?;
        }
        OutputFormat::Markdown => {
            let report = MarkdownReport::new(findings);
            report
                .write(&mut std::io::stdout())
                .map_err(|error| AppError::Internal(format!("cannot write report: {error}")))?;
        }
        OutputFormat::Sarif => {
            let report = SarifReport::new(findings);
            report
                .write(&mut std::io::stdout())
                .map_err(|error| AppError::Internal(format!("cannot write report: {error}")))?;
        }
    }

    if threshold_outcome.failed {
        for reason in &threshold_outcome.reasons {
            eprintln!("threshold reached: {reason}");
        }
    }

    Ok(exit_code.as_i32())
}

fn atty_is_terminal() -> bool {
    std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map_or(true, |term| term != "dumb")
}
