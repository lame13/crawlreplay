use std::io::Write;

use crawlreplay_core::{Finding, Severity};

use crate::error::ReportError;
use crate::sanitize::{human_rule_name, markdown_text, truncate_chars};

/// Markdown report for CI job summaries.
pub struct MarkdownReport {
    findings: Vec<Finding>,
}

impl MarkdownReport {
    pub fn new(findings: Vec<Finding>) -> Self {
        Self { findings }
    }

    /// Write the Markdown report to the given writer.
    pub fn write(&self, writer: &mut impl Write) -> Result<(), ReportError> {
        writeln!(writer, "# crawlreplay report")?;
        writeln!(writer)?;

        if self.findings.is_empty() {
            writeln!(
                writer,
                "No reportable policy or release changes were found."
            )?;
            return Ok(());
        }

        // Summary table.
        let total = self.findings.len();
        let critical = self
            .findings
            .iter()
            .filter(|finding| finding.severity == Severity::Critical)
            .count();
        let errors = self
            .findings
            .iter()
            .filter(|finding| finding.severity == Severity::Error)
            .count();
        let warnings = self
            .findings
            .iter()
            .filter(|finding| finding.severity == Severity::Warning)
            .count();
        let info = self
            .findings
            .iter()
            .filter(|finding| finding.severity == Severity::Info)
            .count();

        writeln!(writer, "## Summary")?;
        writeln!(writer)?;
        writeln!(writer, "| Severity | Count |")?;
        writeln!(writer, "| --- | --- |")?;
        if critical > 0 {
            writeln!(writer, "| 🔴 Critical | {critical} |")?;
        }
        if errors > 0 {
            writeln!(writer, "| ❌ Error | {errors} |")?;
        }
        if warnings > 0 {
            writeln!(writer, "| ⚠️ Warning | {warnings} |")?;
        }
        if info > 0 {
            writeln!(writer, "| ℹ️ Info | {info} |")?;
        }
        writeln!(writer, "| **Total** | **{total}** |")?;
        writeln!(writer)?;

        // Group by rule.
        let mut by_rule: std::collections::BTreeMap<String, Vec<&Finding>> =
            std::collections::BTreeMap::new();
        for f in &self.findings {
            by_rule.entry(f.rule_id.clone()).or_default().push(f);
        }

        for (rule_id, group) in &by_rule {
            writeln!(writer, "## {}", human_rule_name(rule_id))?;
            writeln!(writer)?;

            // Bounded table — show top 20.
            writeln!(
                writer,
                "| Severity | Crawler | Cohort | URL | Explanation | Requests |"
            )?;
            writeln!(writer, "| --- | --- | --- | --- | --- | --- |")?;

            let mut sorted = group.clone();
            sorted.sort_by_key(|finding| std::cmp::Reverse(finding.request_count));

            for finding in sorted.iter().take(20) {
                let sev = match finding.severity {
                    Severity::Critical => "🔴",
                    Severity::Error => "❌",
                    Severity::Warning => "⚠️",
                    Severity::Info => "ℹ️",
                };
                let url = markdown_text(&truncate_chars(&finding.url, 60));
                let explanation = markdown_text(&finding.explanation);
                let crawler = finding
                    .crawler
                    .as_deref()
                    .map(markdown_text)
                    .unwrap_or_else(|| "—".to_string());
                let cohorts = if finding.cohorts.is_empty() {
                    "—".to_string()
                } else {
                    markdown_text(&finding.cohorts.join(", "))
                };
                writeln!(
                    writer,
                    "| {sev} | {crawler} | {cohorts} | {url} | {explanation} | {} |",
                    finding.request_count
                )?;
            }

            if sorted.len() > 20 {
                writeln!(writer)?;
                writeln!(
                    writer,
                    "<details><summary>{} more findings…</summary>",
                    sorted.len() - 20
                )?;
                writeln!(writer)?;
                for finding in sorted.iter().skip(20) {
                    writeln!(
                        writer,
                        "- {} — {}",
                        markdown_text(&finding.url),
                        markdown_text(&finding.explanation)
                    )?;
                }
                writeln!(writer)?;
                writeln!(writer, "</details>")?;
            }

            writeln!(writer)?;
        }

        Ok(())
    }
}
