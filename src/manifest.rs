use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crawlreplay_core::{LogFormat, OutputFormat, ThresholdConfig};
use serde::Deserialize;

use crate::error::AppError;
use crate::release_support::InputOptions;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckManifest {
    pub version: Option<u32>,
    #[serde(default)]
    pub targets: Targets,
    pub input: InputSpec,
    #[serde(default)]
    pub replay: ReplaySpec,
    pub policy: Option<PolicySpec>,
    #[serde(default)]
    pub reports: ReportsSpec,
    #[serde(default)]
    pub thresholds: ThresholdConfig,
    #[serde(default)]
    pub cohorts: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Targets {
    pub baseline_origin: Option<String>,
    pub candidate_origin: Option<String>,
    pub baseline_snapshot: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputSpec {
    pub logs: Vec<PathBuf>,
    pub log_format: Option<ManifestLogFormat>,
    pub verified_only: Option<bool>,
    pub drop_client_ip: Option<bool>,
    pub crawlers: Option<Vec<String>>,
    pub since: Option<String>,
    pub until: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReplaySpec {
    pub concurrency: usize,
    pub timeout: u64,
    pub max_urls: Option<usize>,
    pub seed: u64,
    pub requests_per_second: f64,
    pub allow_private: bool,
    pub replay_query_values: bool,
}

impl Default for ReplaySpec {
    fn default() -> Self {
        Self {
            concurrency: 10,
            timeout: 30,
            max_urls: None,
            seed: 42,
            requests_per_second: 10.0,
            allow_private: false,
            replay_query_values: false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpec {
    pub old: PathBuf,
    pub new: PathBuf,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReportsSpec {
    pub formats: Option<Vec<ReportFormat>>,
    pub directory: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManifestLogFormat {
    NginxCombined,
    NginxJson,
    Cloudflare,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportFormat {
    Terminal,
    Json,
    Markdown,
    Sarif,
    Html,
}

pub struct ResolvedManifest {
    pub targets: Targets,
    pub input: InputOptions,
    pub replay: ReplaySpec,
    pub policy: Option<(PathBuf, PathBuf)>,
    pub formats: Vec<OutputFormat>,
    pub report_directory: Option<PathBuf>,
    pub thresholds: ThresholdConfig,
    pub cohorts: Vec<String>,
}

pub fn load_manifest(path: &Path) -> Result<ResolvedManifest, AppError> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        AppError::InvalidArguments(format!(
            "cannot read manifest '{}': {error}",
            path.display()
        ))
    })?;
    let manifest: CheckManifest = toml::from_str(&text).map_err(|error| {
        AppError::InvalidArguments(format!("manifest '{}' is invalid: {error}", path.display()))
    })?;
    if manifest.version.unwrap_or(1) != 1 {
        return Err(AppError::InvalidArguments(
            "manifest version must be 1".to_string(),
        ));
    }
    if manifest.input.logs.is_empty() {
        return Err(AppError::InvalidArguments(
            "manifest input.logs must contain at least one path".to_string(),
        ));
    }
    if manifest.replay.concurrency == 0 {
        return Err(AppError::InvalidArguments(
            "manifest replay.concurrency must be at least 1".to_string(),
        ));
    }
    if manifest.replay.timeout == 0 {
        return Err(AppError::InvalidArguments(
            "manifest replay.timeout must be at least 1".to_string(),
        ));
    }
    if !manifest.replay.requests_per_second.is_finite() || manifest.replay.requests_per_second < 0.0
    {
        return Err(AppError::InvalidArguments(
            "manifest replay.requests_per_second must be finite and non-negative".to_string(),
        ));
    }

    if manifest.replay.max_urls == Some(0) {
        return Err(AppError::InvalidArguments(
            "manifest replay.max_urls must be at least 1".into(),
        ));
    }
    match (
        &manifest.targets.candidate_origin,
        &manifest.targets.baseline_origin,
        &manifest.targets.baseline_snapshot,
    ) {
        (None, None, None) if manifest.policy.is_some() => {}
        (Some(_), Some(_), None) | (Some(_), None, Some(_)) => {}
        _ => {
            return Err(AppError::InvalidArguments(
                "a release check needs candidate_origin and one of baseline_origin or baseline_snapshot; for policy alone, omit targets".into(),
            ));
        }
    }

    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let logs = manifest
        .input
        .logs
        .iter()
        .map(|log| resolve_path(base, log))
        .collect();
    let policy = manifest.policy.map(|policy| {
        (
            resolve_path(base, &policy.old),
            resolve_path(base, &policy.new),
        )
    });
    let target_snapshot = manifest
        .targets
        .baseline_snapshot
        .as_ref()
        .map(|snapshot| resolve_path(base, snapshot));
    let targets = Targets {
        baseline_origin: manifest.targets.baseline_origin,
        candidate_origin: manifest.targets.candidate_origin,
        baseline_snapshot: target_snapshot,
    };
    let formats = manifest
        .reports
        .formats
        .unwrap_or_else(|| vec![ReportFormat::Terminal])
        .into_iter()
        .map(map_output_format)
        .collect::<Vec<_>>();
    if formats.is_empty() {
        return Err(AppError::InvalidArguments(
            "manifest reports.formats must not be empty".to_string(),
        ));
    }
    if formats.len() > 1 && manifest.reports.directory.is_none() {
        return Err(AppError::InvalidArguments(
            "manifest reports.directory is required when multiple formats are requested"
                .to_string(),
        ));
    }
    let cohorts = manifest
        .cohorts
        .into_iter()
        .map(|(name, pattern)| format!("{name}={pattern}"))
        .collect();

    Ok(ResolvedManifest {
        targets,
        input: InputOptions {
            files: logs,
            log_format: manifest.input.log_format.map(map_log_format),
            verified_only: manifest.input.verified_only.unwrap_or(false),
            drop_client_ip: manifest.input.drop_client_ip.unwrap_or(true),
            crawlers: manifest.input.crawlers.unwrap_or_default(),
            since: manifest.input.since,
            until: manifest.input.until,
        },
        replay: manifest.replay,
        policy,
        formats,
        report_directory: manifest
            .reports
            .directory
            .as_ref()
            .map(|directory| resolve_path(base, directory)),
        thresholds: manifest.thresholds,
        cohorts,
    })
}

fn resolve_path(base: &Path, path: &Path) -> PathBuf {
    if path == Path::new("-") || path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn map_log_format(format: ManifestLogFormat) -> LogFormat {
    match format {
        ManifestLogFormat::NginxCombined => LogFormat::NginxCombined,
        ManifestLogFormat::NginxJson => LogFormat::NginxJson,
        ManifestLogFormat::Cloudflare => LogFormat::Cloudflare,
    }
}

fn map_output_format(format: ReportFormat) -> OutputFormat {
    match format {
        ReportFormat::Terminal => OutputFormat::Terminal,
        ReportFormat::Json => OutputFormat::Json,
        ReportFormat::Markdown => OutputFormat::Markdown,
        ReportFormat::Sarif => OutputFormat::Sarif,
        ReportFormat::Html => OutputFormat::Html,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_incomplete_release_settings_even_with_a_policy() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("crawlreplay.toml");
        for setting in [
            "[targets]\nbaseline_origin = 'https://example.com'",
            "[targets]\ncandidate_origin = 'https://example.com'",
            "[replay]\nmax_urls = 0",
        ] {
            std::fs::write(
                &path,
                format!(
                    "[input]\nlogs = ['-']\n[policy]\nold = 'old.txt'\nnew = 'new.txt'\n{setting}"
                ),
            )
            .unwrap();
            assert!(matches!(
                load_manifest(&path),
                Err(AppError::InvalidArguments(_))
            ));
        }
    }

    #[test]
    fn manifest_paths_are_relative_to_the_manifest() {
        let base = Path::new("/tmp/site");
        assert_eq!(
            resolve_path(base, Path::new("logs/access.log")),
            PathBuf::from("/tmp/site/logs/access.log")
        );
        assert_eq!(resolve_path(base, Path::new("-")), PathBuf::from("-"));
    }
}
