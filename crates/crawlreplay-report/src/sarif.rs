use std::io::Write;

use crawlreplay_core::{Finding, Severity};
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use serde::Serialize;

use crate::error::ReportError;

// Keep URI delimiters and existing percent escapes. Escape display text such
// as the angle brackets in a redacted query before using it as a location.
const URI_ESCAPES: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// SARIF 2.1.0 report for GitHub code scanning.
pub struct SarifReport {
    findings: Vec<Finding>,
}

#[derive(Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: String,
    version: String,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
struct SarifDriver {
    name: String,
    version: String,
    #[serde(rename = "semanticVersion")]
    semantic_version: String,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: String,
    name: String,
    short_description: SarifMessage,
    #[serde(rename = "defaultConfiguration")]
    default_configuration: SarifConfiguration,
}

#[derive(Serialize)]
struct SarifConfiguration {
    level: String,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    rule_index: usize,
    level: String,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    #[serde(rename = "partialFingerprints")]
    partial_fingerprints: SarifFingerprints,
    properties: SarifProperties,
}

#[derive(Serialize)]
struct SarifProperties {
    crawler: Option<String>,
    cohorts: Vec<String>,
}

#[derive(Serialize)]
struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: SarifArtifactLocation,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
struct SarifFingerprints {
    #[serde(rename = "primaryLocationLineHash")]
    primary_location_line_hash: String,
}

impl SarifReport {
    pub fn new(findings: Vec<Finding>) -> Self {
        Self { findings }
    }

    /// Write the SARIF report to the given writer.
    pub fn write(&self, writer: impl Write) -> Result<(), ReportError> {
        // Collect unique rule IDs and build rule index.
        let mut rule_ids: Vec<String> = self.findings.iter().map(|f| f.rule_id.clone()).collect();
        rule_ids.sort();
        rule_ids.dedup();

        let rules: Vec<SarifRule> = rule_ids
            .iter()
            .map(|id| {
                let severity = self
                    .findings
                    .iter()
                    .filter(|finding| &finding.rule_id == id)
                    .map(|finding| finding.severity)
                    .max()
                    .unwrap_or(Severity::Warning);
                SarifRule {
                    id: id.clone(),
                    name: id.clone(),
                    short_description: SarifMessage {
                        text: format!("crawlreplay finding: {id}"),
                    },
                    default_configuration: SarifConfiguration {
                        level: sarif_level(severity),
                    },
                }
            })
            .collect();

        let results: Vec<SarifResult> = self
            .findings
            .iter()
            .map(|f| {
                let rule_index = rule_ids.iter().position(|r| r == &f.rule_id).unwrap_or(0);
                SarifResult {
                    rule_id: f.rule_id.clone(),
                    rule_index,
                    level: sarif_level(f.severity),
                    message: SarifMessage {
                        text: f.explanation.clone(),
                    },
                    locations: vec![SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation {
                                uri: utf8_percent_encode(&f.url, URI_ESCAPES).to_string(),
                            },
                        },
                    }],
                    partial_fingerprints: SarifFingerprints {
                        primary_location_line_hash: f.fingerprint.clone(),
                    },
                    properties: SarifProperties {
                        crawler: f.crawler.clone(),
                        cohorts: f.cohorts.clone(),
                    },
                }
            })
            .collect();

        let log = SarifLog {
            schema:
                "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"
                    .to_string(),
            version: "2.1.0".to_string(),
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: "crawlreplay".to_string(),
                        version: env!("CARGO_PKG_VERSION").to_string(),
                        semantic_version: env!("CARGO_PKG_VERSION").to_string(),
                        rules,
                    },
                },
                results,
            }],
        };

        let mut writer = writer;
        serde_json::to_writer_pretty(&mut writer, &log)?;
        writeln!(writer)?;
        Ok(())
    }
}

fn sarif_level(severity: Severity) -> String {
    match severity {
        Severity::Info => "note".to_string(),
        Severity::Warning => "warning".to_string(),
        Severity::Error => "error".to_string(),
        Severity::Critical => "error".to_string(),
    }
}
