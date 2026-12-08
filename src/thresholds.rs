use std::path::Path;

use crawlreplay_core::{
    apply_severity_overrides, evaluate_thresholds, ExitCode, Finding, ThresholdConfig,
    ThresholdOutcome,
};

use crate::error::AppError;

pub fn load_thresholds(path: Option<&Path>) -> Result<ThresholdConfig, AppError> {
    let Some(path) = path else {
        return Ok(ThresholdConfig::default());
    };
    let text = std::fs::read_to_string(path).map_err(|error| {
        AppError::InvalidArguments(format!(
            "cannot read threshold file '{}': {error}",
            path.display()
        ))
    })?;
    serde_json::from_str(&text).map_err(|error| {
        AppError::InvalidArguments(format!(
            "threshold file '{}' is invalid: {error}",
            path.display()
        ))
    })
}

pub fn finalize(
    findings: &mut [Finding],
    config: &ThresholdConfig,
) -> Result<(ThresholdOutcome, ExitCode), AppError> {
    apply_severity_overrides(findings, config).map_err(AppError::InvalidArguments)?;
    let outcome = evaluate_thresholds(findings, config);
    let exit_code = if outcome.failed {
        ExitCode::ThresholdFailed
    } else {
        ExitCode::Ok
    };
    Ok((outcome, exit_code))
}
