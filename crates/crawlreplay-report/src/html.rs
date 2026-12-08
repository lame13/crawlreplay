use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use crawlreplay_core::{ExitCode, Finding, Severity};

use crate::error::ReportError;
use crate::sanitize::{html_text, human_rule_name};

/// Self-contained, privacy-safe HTML report.
pub struct HtmlReport {
    findings: Vec<Finding>,
    exit_code: ExitCode,
}

impl HtmlReport {
    pub fn new(findings: Vec<Finding>, exit_code: ExitCode) -> Self {
        Self {
            findings,
            exit_code,
        }
    }

    pub fn write(&self, mut writer: impl Write) -> Result<(), ReportError> {
        let unique_urls = self
            .findings
            .iter()
            .map(|finding| finding.url.as_str())
            .collect::<BTreeSet<_>>()
            .len();
        let weighted_requests: u64 = self
            .findings
            .iter()
            .map(|finding| finding.request_count)
            .sum();

        writeln!(
            writer,
            r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>crawlreplay report</title>
<style>
:root {{ color-scheme: light dark; --bg:#f7f7f5; --panel:#fff; --ink:#1d211f; --muted:#626b66; --line:#d9dedb; --accent:#186a4b; --error:#a52a2a; --warn:#8a5a00; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#141715; --panel:#1c211e; --ink:#eef2ef; --muted:#abb5af; --line:#364039; --accent:#77d3a8; --error:#ff8b8b; --warn:#f2c66d; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--ink); font:14px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif; }}
main {{ max-width:1400px; margin:0 auto; padding:32px 20px 64px; }}
h1,h2 {{ margin:0 0 12px; line-height:1.2; }}
h1 {{ font-size:clamp(28px,5vw,48px); letter-spacing:-.04em; }}
h2 {{ margin-top:32px; font-size:21px; }}
p {{ color:var(--muted); }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin:24px 0; }}
.card,.panel {{ background:var(--panel); border:1px solid var(--line); border-radius:12px; }}
.card {{ padding:16px; }}
.card strong {{ display:block; font-size:28px; }}
.card span {{ color:var(--muted); }}
.panel {{ padding:16px; overflow:auto; }}
.filters {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; }}
label {{ display:grid; gap:5px; color:var(--muted); font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:.04em; }}
input,select {{ width:100%; padding:9px 10px; border:1px solid var(--line); border-radius:8px; background:var(--bg); color:var(--ink); }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th,td {{ padding:9px 10px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }}
th {{ position:sticky; top:0; background:var(--panel); }}
.severity {{ font-weight:800; white-space:nowrap; }}
.Critical,.Error {{ color:var(--error); }}
.Warning {{ color:var(--warn); }}
.muted {{ color:var(--muted); }}
details summary {{ cursor:pointer; color:var(--accent); }}
code {{ overflow-wrap:anywhere; }}
.empty {{ padding:20px; color:var(--muted); }}
@media (max-width:760px) {{ th:nth-child(3),td:nth-child(3),th:nth-child(6),td:nth-child(6) {{ display:none; }} main {{ padding:20px 10px 48px; }} }}
</style>
</head>
<body>
<main>
<header>
<p class="muted">crawlreplay {tool_version}</p>
<h1>Crawler release impact</h1>
<p>Offline report generated from redacted crawler traffic and release evidence. This file makes no network requests.</p>
</header>
<section class="cards" aria-label="Summary">
<div class="card"><span>Decision</span><strong>{decision}</strong></div>
<div class="card"><span>Findings</span><strong>{finding_count}</strong></div>
<div class="card"><span>Unique URLs</span><strong>{unique_urls}</strong></div>
<div class="card"><span>Requests across findings</span><strong>{weighted_requests}</strong></div>
</section>"#,
            tool_version = html_text(env!("CARGO_PKG_VERSION")),
            decision = html_text(self.decision_label()),
            finding_count = self.findings.len(),
        )?;

        self.write_matrix(&mut writer)?;
        self.write_findings(&mut writer)?;
        writeln!(
            writer,
            r#"</main>
<script>
const controls = ['rule','severity','crawler','cohort','query'];
function applyFilters() {{
  const values = Object.fromEntries(controls.map(id => [id, document.getElementById(id).value]));
  for (const row of document.querySelectorAll('#findings tbody tr')) {{
    const text = row.textContent.toLowerCase();
    const visible = (!values.rule || values.rule === row.dataset.rule)
      && (!values.severity || values.severity === row.dataset.severity)
      && (!values.crawler || row.dataset.crawler.includes(values.crawler.toLowerCase()))
      && (!values.cohort || JSON.parse(row.dataset.cohort).includes(values.cohort))
      && (!values.query || text.includes(values.query.toLowerCase()));
    row.hidden = !visible;
  }}
}}
for (const id of controls) document.getElementById(id).addEventListener('input', applyFilters);
</script>
</body>
</html>
"#
        )?;
        Ok(())
    }

    fn write_matrix(&self, writer: &mut impl Write) -> Result<(), ReportError> {
        if self.findings.is_empty() {
            writeln!(
                writer,
                r#"<section><h2>Impact matrix</h2><div class="panel empty">No reportable changes were found.</div></section>"#
            )?;
            return Ok(());
        }

        let crawlers: BTreeSet<&str> = self
            .findings
            .iter()
            .map(|finding| finding.crawler.as_deref().unwrap_or("No crawler cohort"))
            .collect();
        let mut matrix: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
        for finding in &self.findings {
            let crawler = finding.crawler.as_deref().unwrap_or("No crawler cohort");
            *matrix
                .entry(finding.rule_id.as_str())
                .or_default()
                .entry(crawler)
                .or_default() += 1;
        }

        writeln!(
            writer,
            "<section><h2>Impact matrix</h2><div class=\"panel\"><table><thead><tr><th>Rule</th>"
        )?;
        for crawler in &crawlers {
            write!(writer, "<th>{}</th>", html_text(crawler))?;
        }
        writeln!(writer, "</tr></thead><tbody>")?;
        for (rule, counts) in matrix {
            write!(writer, "<tr><th>{}</th>", html_text(&human_rule_name(rule)))?;
            for crawler in &crawlers {
                write!(
                    writer,
                    "<td>{}</td>",
                    counts.get(crawler).copied().unwrap_or(0)
                )?;
            }
            writeln!(writer, "</tr>")?;
        }
        writeln!(writer, "</tbody></table></div></section>")?;
        Ok(())
    }

    fn write_findings(&self, writer: &mut impl Write) -> Result<(), ReportError> {
        let rules: BTreeSet<&str> = self
            .findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();
        let cohorts: BTreeSet<&str> = self
            .findings
            .iter()
            .flat_map(|finding| finding.cohorts.iter().map(String::as_str))
            .collect();

        writeln!(
            writer,
            r#"<section><h2>Findings</h2><div class="panel filters">
<label>Search<input id="query" type="search" placeholder="URL or explanation"></label>
<label>Rule<select id="rule"><option value="">All rules</option>"#
        )?;
        for rule in rules {
            writeln!(
                writer,
                "<option value=\"{}\">{}</option>",
                html_text(rule),
                html_text(&human_rule_name(rule))
            )?;
        }
        writeln!(
            writer,
            r#"</select></label>
<label>Severity<select id="severity"><option value="">All severities</option><option value="Critical">Critical</option><option value="Error">Error</option><option value="Warning">Warning</option><option value="Info">Info</option></select></label>
<label>Crawler<input id="crawler" type="search" placeholder="Google, Bing, verified…"></label>
<label>Cohort<select id="cohort"><option value="">All cohorts</option>"#
        )?;
        for cohort in cohorts {
            writeln!(
                writer,
                "<option value=\"{}\">{}</option>",
                html_text(cohort),
                html_text(cohort)
            )?;
        }
        writeln!(
            writer,
            r#"</select></label>
</div></section>
<section class="panel" id="findings">
<table>
<thead><tr><th>Severity</th><th>Rule</th><th>Crawler</th><th>URL / evidence</th><th>Cohorts</th><th>Requests</th></tr></thead>
<tbody>"#
        )?;

        for finding in &self.findings {
            let severity = severity_label(finding.severity);
            let crawler = finding.crawler.as_deref().unwrap_or("No crawler cohort");
            let cohorts = if finding.cohorts.is_empty() {
                "—".to_string()
            } else {
                finding.cohorts.join(", ")
            };
            let before = finding.before.as_deref().unwrap_or("—");
            let after = finding.after.as_deref().unwrap_or("—");
            let sources = if finding.source_refs.is_empty() {
                "—".to_string()
            } else {
                finding.source_refs.join("\n")
            };
            writeln!(
                writer,
                r#"<tr data-rule="{rule_id}" data-severity="{severity}" data-crawler="{crawler_attr}" data-cohort="{cohort_attr}">
<td class="severity {severity}">{severity}</td>
<td>{rule}</td>
<td>{crawler}</td>
<td><code>{url}</code><details><summary>Evidence</summary><p>{explanation}</p><p class="muted">Before: <code>{before}</code><br>After: <code>{after}</code><br>Sources: <code>{sources}</code></p></details></td>
<td>{cohorts}</td>
<td>{request_count}</td>
</tr>"#,
                rule_id = html_text(&finding.rule_id),
                severity = severity,
                crawler_attr = html_text(&crawler.to_lowercase()),
                cohort_attr = html_text(&serde_json::to_string(&finding.cohorts)?),
                rule = html_text(&human_rule_name(&finding.rule_id)),
                crawler = html_text(crawler),
                url = html_text(&finding.url),
                explanation = html_text(&finding.explanation),
                before = html_text(before),
                after = html_text(after),
                sources = html_text(&sources),
                cohorts = html_text(&cohorts),
                request_count = finding.request_count,
            )?;
        }

        writeln!(writer, "</tbody></table></section>")?;
        Ok(())
    }

    fn decision_label(&self) -> &'static str {
        match self.exit_code {
            ExitCode::ThresholdFailed => "Threshold failed",
            ExitCode::NetworkFailure => "Network failure",
            _ if self.findings.is_empty() => "No findings",
            _ => "Pass",
        }
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::Error => "Error",
        Severity::Warning => "Warning",
        Severity::Info => "Info",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding() -> Finding {
        Finding {
            rule_id: "status_regression".into(),
            fingerprint: "status:test".into(),
            severity: Severity::Error,
            crawler: Some("Google (verified)".into()),
            url: "https://example.com/?token=<REDACTED>".into(),
            before: Some("200".into()),
            after: Some("503".into()),
            explanation: "Status changed".into(),
            source_refs: vec!["access.log:4".into()],
            sort_key: "0002:status_regression:test".into(),
            request_count: 3,
            cohorts: vec!["products".into()],
        }
    }

    #[test]
    fn report_is_self_contained_and_escapes_untrusted_text() {
        let mut report = finding();
        report.url = "https://example.com/<script>alert(1)</script>".into();
        let mut output = Vec::new();
        HtmlReport::new(vec![report], ExitCode::Ok)
            .write(&mut output)
            .unwrap();
        let html = String::from_utf8(output).unwrap();
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<link "));
        assert!(!html.contains("<img "));
    }
}
