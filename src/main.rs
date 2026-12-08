use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand};

mod check_cmd;
mod error;
mod manifest;
mod policy_cmd;
mod release_cmd;
mod release_support;
mod reporting;
mod snapshot_cmd;
mod snapshot_io;
mod thresholds;

use error::AppError;

/// Replay and verify crawler policy and release behavior from server logs.
#[derive(Parser)]
#[command(name = "crawlreplay", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Evaluate crawler requests against robots.txt policies.
    Policy {
        /// Path to the old robots.txt file.
        #[arg(long)]
        old: PathBuf,
        /// Path to the new robots.txt file.
        #[arg(long)]
        new: PathBuf,
        /// Log files to process.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Output format: terminal, json, markdown, sarif, html.
        #[arg(long, default_value = "terminal")]
        format: OutputFormatArg,
        /// Discard client IP addresses after crawler verification.
        #[arg(
            long,
            default_value_t = true,
            default_missing_value = "true",
            num_args = 0..=1,
            require_equals = true,
            action = clap::ArgAction::Set
        )]
        drop_client_ip: bool,
        /// Only include verified crawler traffic.
        #[arg(long)]
        verified_only: bool,
        /// Auto-detect log format (default), or force a specific format.
        #[arg(long)]
        log_format: Option<LogFormatArg>,
        /// Path to a JSON threshold configuration file.
        #[arg(long)]
        thresholds: Option<PathBuf>,
        /// Crawler family, product, or verdict filter.
        #[arg(long, value_delimiter = ',')]
        crawler: Vec<String>,
        /// Include requests at or after this RFC 3339 or Nginx log timestamp.
        #[arg(long)]
        since: Option<String>,
        /// Include requests at or before this RFC 3339 or Nginx log timestamp.
        #[arg(long)]
        until: Option<String>,
        /// Path cohort as NAME=PATTERN. Repeat for multiple cohorts.
        #[arg(long, value_name = "NAME=PATTERN")]
        cohort: Vec<String>,
    },
    /// Fetch URLs and compare release behavior before and after.
    Release {
        /// Candidate deployment origin, such as https://staging.example.com.
        #[arg(long)]
        origin: String,
        /// Public baseline origin to compare against.
        #[arg(
            long,
            required_unless_present = "baseline_snapshot",
            conflicts_with = "baseline_snapshot"
        )]
        baseline_origin: Option<String>,
        /// Read baseline observations from a snapshot created by `snapshot create`.
        #[arg(
            long,
            required_unless_present = "baseline_origin",
            conflicts_with = "baseline_origin"
        )]
        baseline_snapshot: Option<PathBuf>,
        /// Log files to process.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Output format: terminal, json, markdown, sarif, html.
        #[arg(long, default_value = "terminal")]
        format: OutputFormatArg,
        /// Maximum concurrent requests.
        #[arg(long, default_value = "10", value_parser = parse_positive_usize)]
        concurrency: usize,
        /// Request timeout in seconds.
        #[arg(long, default_value = "30", value_parser = parse_positive_u64)]
        timeout: u64,
        /// Discard client IP addresses after crawler verification.
        #[arg(
            long,
            default_value_t = true,
            default_missing_value = "true",
            num_args = 0..=1,
            require_equals = true,
            action = clap::ArgAction::Set
        )]
        drop_client_ip: bool,
        /// Maximum number of unique URLs to sample.
        #[arg(long, value_parser = parse_positive_usize)]
        max_urls: Option<usize>,
        /// Deterministic sampling seed.
        #[arg(long, default_value = "42")]
        seed: u64,
        /// Auto-detect log format (default), or force a specific format.
        #[arg(long)]
        log_format: Option<LogFormatArg>,
        /// Allow private network targets (for local testing).
        #[arg(long)]
        allow_private: bool,
        /// Replay original query values. May send secrets or personal data to the candidate.
        #[arg(long)]
        replay_query_values: bool,
        /// Maximum requests per second (rate limit).
        #[arg(long, default_value = "10.0", value_parser = parse_nonnegative_rate)]
        requests_per_second: f64,
        /// Path to a JSON threshold configuration file.
        #[arg(long)]
        thresholds: Option<PathBuf>,
        /// Only include verified crawler traffic.
        #[arg(long)]
        verified_only: bool,
        /// Crawler family, product, or verdict filter.
        #[arg(long, value_delimiter = ',')]
        crawler: Vec<String>,
        /// Include requests at or after this RFC 3339 or Nginx log timestamp.
        #[arg(long)]
        since: Option<String>,
        /// Include requests at or before this RFC 3339 or Nginx log timestamp.
        #[arg(long)]
        until: Option<String>,
        /// Path cohort as NAME=PATTERN. Repeat for multiple cohorts.
        #[arg(long, value_name = "NAME=PATTERN")]
        cohort: Vec<String>,
    },
    /// Create or use reusable baseline snapshots.
    Snapshot {
        #[command(subcommand)]
        command: SnapshotCommand,
    },
    /// Run policy and release checks from one crawlreplay.toml manifest.
    Check {
        /// Path to crawlreplay.toml.
        manifest: PathBuf,
    },
}

#[derive(Subcommand)]
enum SnapshotCommand {
    /// Capture privacy-safe baseline observations from logged URLs.
    Create {
        /// Baseline origin to fetch.
        #[arg(long)]
        origin: String,
        /// Destination .json.gz snapshot path.
        #[arg(long, short)]
        output: PathBuf,
        /// Replace an existing snapshot.
        #[arg(long)]
        force: bool,
        /// Log files to process.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Maximum concurrent requests.
        #[arg(long, default_value = "10", value_parser = parse_positive_usize)]
        concurrency: usize,
        /// Request timeout in seconds.
        #[arg(long, default_value = "30", value_parser = parse_positive_u64)]
        timeout: u64,
        /// Discard client IP addresses after crawler verification.
        #[arg(
            long,
            default_value_t = true,
            default_missing_value = "true",
            num_args = 0..=1,
            require_equals = true,
            action = clap::ArgAction::Set
        )]
        drop_client_ip: bool,
        /// Maximum number of unique URLs to sample.
        #[arg(long, value_parser = parse_positive_usize)]
        max_urls: Option<usize>,
        /// Deterministic sampling seed.
        #[arg(long, default_value = "42")]
        seed: u64,
        /// Auto-detect log format (default), or force a specific format.
        #[arg(long)]
        log_format: Option<LogFormatArg>,
        /// Allow private network targets (for local testing).
        #[arg(long)]
        allow_private: bool,
        /// Fetch original query values. May send secrets or personal data.
        #[arg(long)]
        replay_query_values: bool,
        /// Maximum requests per second.
        #[arg(long, default_value = "10.0", value_parser = parse_nonnegative_rate)]
        requests_per_second: f64,
        /// Only include verified crawler traffic.
        #[arg(long)]
        verified_only: bool,
        /// Crawler family, product, or verdict filter.
        #[arg(long, value_delimiter = ',')]
        crawler: Vec<String>,
        /// Include requests at or after this RFC 3339 or Nginx log timestamp.
        #[arg(long)]
        since: Option<String>,
        /// Include requests at or before this RFC 3339 or Nginx log timestamp.
        #[arg(long)]
        until: Option<String>,
    },
}

#[derive(Clone, Debug, clap::ValueEnum)]
enum OutputFormatArg {
    Terminal,
    Json,
    Markdown,
    Sarif,
    Html,
}

#[derive(Clone, Debug, clap::ValueEnum)]
enum LogFormatArg {
    NginxCombined,
    NginxJson,
    Cloudflare,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let exit_code = match run(cli).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            error.exit_code().as_i32()
        }
    };
    process::exit(exit_code);
}

async fn run(cli: Cli) -> Result<i32, AppError> {
    match cli.command {
        Command::Policy {
            old,
            new,
            files,
            format,
            drop_client_ip,
            verified_only,
            log_format,
            thresholds,
            crawler,
            since,
            until,
            cohort,
        } => {
            policy_cmd::execute(
                policy_cmd::PolicyArgs {
                    old,
                    new,
                    format: map_format(format),
                    thresholds_path: thresholds,
                    cohorts: cohort,
                },
                release_support::InputOptions {
                    files,
                    drop_client_ip,
                    verified_only,
                    log_format: log_format.map(map_log_format),
                    crawlers: crawler,
                    since,
                    until,
                },
            )
            .await
        }
        Command::Release {
            origin,
            baseline_origin,
            baseline_snapshot,
            files,
            format,
            concurrency,
            timeout,
            drop_client_ip,
            max_urls,
            seed,
            log_format,
            allow_private,
            replay_query_values,
            requests_per_second,
            thresholds,
            verified_only,
            crawler,
            since,
            until,
            cohort,
        } => {
            release_cmd::execute(
                release_cmd::ReleaseArgs {
                    origin,
                    baseline_origin,
                    baseline_snapshot,
                    format: map_format(format),
                    concurrency,
                    timeout,
                    max_urls,
                    seed,
                    allow_private,
                    replay_query_values,
                    requests_per_second,
                    thresholds_path: thresholds,
                    cohorts: cohort,
                },
                release_support::InputOptions {
                    files,
                    drop_client_ip,
                    verified_only,
                    log_format: log_format.map(map_log_format),
                    crawlers: crawler,
                    since,
                    until,
                },
            )
            .await
        }
        Command::Snapshot { command } => match command {
            SnapshotCommand::Create {
                origin,
                output,
                force,
                files,
                concurrency,
                timeout,
                drop_client_ip,
                max_urls,
                seed,
                log_format,
                allow_private,
                replay_query_values,
                requests_per_second,
                verified_only,
                crawler,
                since,
                until,
            } => {
                snapshot_cmd::execute(
                    snapshot_cmd::SnapshotArgs {
                        origin,
                        output,
                        force,
                        concurrency,
                        timeout,
                        max_urls,
                        seed,
                        allow_private,
                        replay_query_values,
                        requests_per_second,
                    },
                    release_support::InputOptions {
                        files,
                        drop_client_ip,
                        verified_only,
                        log_format: log_format.map(map_log_format),
                        crawlers: crawler,
                        since,
                        until,
                    },
                )
                .await
            }
        },
        Command::Check { manifest } => check_cmd::execute(manifest).await,
    }
}

fn parse_positive_usize(value: &str) -> Result<usize, String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|_| "expected a positive whole number".to_string())?;
    if parsed == 0 {
        Err("value must be at least 1".to_string())
    } else {
        Ok(parsed)
    }
}

fn parse_positive_u64(value: &str) -> Result<u64, String> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| "expected a positive whole number".to_string())?;
    if parsed == 0 {
        Err("value must be at least 1".to_string())
    } else {
        Ok(parsed)
    }
}

fn parse_nonnegative_rate(value: &str) -> Result<f64, String> {
    let parsed = value
        .parse::<f64>()
        .map_err(|_| "expected a non-negative number".to_string())?;
    if parsed.is_finite() && parsed >= 0.0 {
        Ok(parsed)
    } else {
        Err("value must be finite and non-negative".to_string())
    }
}

fn map_format(format: OutputFormatArg) -> crawlreplay_core::OutputFormat {
    match format {
        OutputFormatArg::Terminal => crawlreplay_core::OutputFormat::Terminal,
        OutputFormatArg::Json => crawlreplay_core::OutputFormat::Json,
        OutputFormatArg::Markdown => crawlreplay_core::OutputFormat::Markdown,
        OutputFormatArg::Sarif => crawlreplay_core::OutputFormat::Sarif,
        OutputFormatArg::Html => crawlreplay_core::OutputFormat::Html,
    }
}

fn map_log_format(format: LogFormatArg) -> crawlreplay_core::LogFormat {
    match format {
        LogFormatArg::NginxCombined => crawlreplay_core::LogFormat::NginxCombined,
        LogFormatArg::NginxJson => crawlreplay_core::LogFormat::NginxJson,
        LogFormatArg::Cloudflare => crawlreplay_core::LogFormat::Cloudflare,
    }
}
