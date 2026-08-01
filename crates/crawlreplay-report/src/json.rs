use std::io::Write;

use crawlreplay_core::{ExitCode, Finding};
use serde::Serialize;

use crate::error::ReportError;

/// Top-level JSON report structure.
#[derive(Debug, Serialize)]
pub struct JsonReport {
    pub schema_version: String,
    pub tool_version: String,
    pub summary: JsonSummary,
    pub findings: Vec<Finding>,
    pub exit_decision: String,
}

#[derive(Debug, Serialize)]
pub struct JsonSummary {
    pub total_findings: usize,
    pub by_severity: SeverityCounts,
    pub by_rule: std::collections::BTreeMap<String, usize>,
}

#[derive(Debug, Serialize)]
pub struct SeverityCounts {
    pub info: usize,
    pub warning: usize,
    pub error: usize,
    pub critical: usize,
}

impl JsonReport {
    pub fn new(findings: Vec<Finding>, exit_code: ExitCode) -> Self {
        let mut by_rule: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut by_severity = SeverityCounts {
            info: 0,
            warning: 0,
            error: 0,
            critical: 0,
        };

        for f in &findings {
            *by_rule.entry(f.rule_id.clone()).or_insert(0) += 1;
            match f.severity {
                crawlreplay_core::Severity::Info => by_severity.info += 1,
                crawlreplay_core::Severity::Warning => by_severity.warning += 1,
                crawlreplay_core::Severity::Error => by_severity.error += 1,
                crawlreplay_core::Severity::Critical => by_severity.critical += 1,
            }
        }

        let exit_decision = match exit_code {
            ExitCode::ThresholdFailed => "threshold_exceeded",
            ExitCode::NetworkFailure => "network_failure",
            _ if findings.is_empty() => "no_findings",
            _ => "pass",
        };

        Self {
            schema_version: "1.0.0".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            summary: JsonSummary {
                total_findings: findings.len(),
                by_severity,
                by_rule,
            },
            findings,
            exit_decision: exit_decision.to_string(),
        }
    }

    /// Write the JSON report to the given writer.
    pub fn write(&self, mut writer: impl Write) -> Result<(), ReportError> {
        serde_json::to_writer_pretty(&mut writer, self)?;
        writeln!(writer)?;
        Ok(())
    }
}
