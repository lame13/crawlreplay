use std::io::Write;

use crawlreplay_core::{Finding, Severity};

use crate::error::ReportError;
use crate::sanitize::{human_rule_name, terminal_text};

/// Terminal (human-readable) report output.
pub struct TerminalReport {
    findings: Vec<Finding>,
    color: bool,
}

impl TerminalReport {
    pub fn new(findings: Vec<Finding>, color: bool) -> Self {
        Self { findings, color }
    }

    /// Write the terminal report to the given writer.
    pub fn write(&self, writer: &mut impl Write) -> Result<(), ReportError> {
        if self.findings.is_empty() {
            writeln!(
                writer,
                "No reportable policy or release changes were found."
            )?;
            return Ok(());
        }

        // Group by rule_id for summary.
        let mut by_rule: std::collections::BTreeMap<String, Vec<&Finding>> =
            std::collections::BTreeMap::new();
        for f in &self.findings {
            by_rule.entry(f.rule_id.clone()).or_default().push(f);
        }

        // Summary counts.
        let total = self.findings.len();
        let errors = self
            .findings
            .iter()
            .filter(|f| f.severity >= Severity::Error)
            .count();
        let warnings = self
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Warning)
            .count();

        writeln!(writer, "crawlreplay — {}", count_label(total, "finding"))?;
        writeln!(
            writer,
            "{} and {}\n",
            count_label(errors, "error"),
            count_label(warnings, "warning")
        )?;

        // Grouped findings.
        for (rule_id, group) in &by_rule {
            let total_requests = crawlreplay_core::rule_request_count(group);
            let unique_urls = group
                .iter()
                .map(|finding| finding.url.as_str())
                .collect::<std::collections::BTreeSet<_>>()
                .len();

            let header = format!(
                "{} ({}; {})",
                human_rule_name(rule_id),
                count_label(unique_urls, "unique URL"),
                count_label(total_requests, "request")
            );

            if self.color {
                writeln!(writer, "\x1b[1m{header}\x1b[0m")?;
            } else {
                writeln!(writer, "{header}")?;
            }

            // Show top affected paths.
            let mut sorted = group.clone();
            sorted.sort_by_key(|finding| std::cmp::Reverse(finding.request_count));
            for finding in sorted.iter().take(10) {
                let severity_str = self.severity_label(finding.severity);
                let cohorts = if finding.cohorts.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", terminal_text(&finding.cohorts.join(", ")))
                };
                writeln!(
                    writer,
                    "  {severity_str}  {}  {}{cohorts}  {}",
                    terminal_text(finding.crawler.as_deref().unwrap_or("no crawler cohort")),
                    terminal_text(&finding.url),
                    terminal_text(&finding.explanation)
                )?;
            }

            if sorted.len() > 10 {
                writeln!(writer, "  ... and {} more", sorted.len() - 10)?;
            }

            writeln!(writer)?;
        }

        Ok(())
    }

    fn severity_label(&self, severity: Severity) -> &'static str {
        if self.color {
            match severity {
                Severity::Info => "\x1b[34mINFO \x1b[0m",
                Severity::Warning => "\x1b[33mWARN \x1b[0m",
                Severity::Error => "\x1b[31mERROR\x1b[0m",
                Severity::Critical => "\x1b[1;31mCRIT \x1b[0m",
            }
        } else {
            match severity {
                Severity::Info => "INFO ",
                Severity::Warning => "WARN ",
                Severity::Error => "ERROR",
                Severity::Critical => "CRIT ",
            }
        }
    }
}

fn count_label<T>(count: T, singular: &str) -> String
where
    T: std::fmt::Display + PartialEq + From<u8>,
{
    let suffix = if count == T::from(1) { "" } else { "s" };
    format!("{count} {singular}{suffix}")
}
