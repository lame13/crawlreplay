use std::io::{IsTerminal, Write};

use crawlreplay_core::{ExitCode, Finding, OutputFormat};
use crawlreplay_report::{HtmlReport, JsonReport, MarkdownReport, SarifReport, TerminalReport};

use crate::error::AppError;

pub fn write_report(
    format: &OutputFormat,
    findings: Vec<Finding>,
    exit_code: ExitCode,
    writer: impl Write,
    color: bool,
) -> Result<(), AppError> {
    let mut writer = writer;
    let result = match format {
        OutputFormat::Terminal => TerminalReport::new(findings, color).write(&mut writer),
        OutputFormat::Json => JsonReport::new(findings, exit_code).write(&mut writer),
        OutputFormat::Markdown => MarkdownReport::new(findings).write(&mut writer),
        OutputFormat::Sarif => SarifReport::new(findings).write(&mut writer),
        OutputFormat::Html => HtmlReport::new(findings, exit_code).write(&mut writer),
    };
    result.map_err(|error| AppError::Internal(format!("cannot write report: {error}")))
}

pub fn write_stdout(
    format: &OutputFormat,
    findings: Vec<Finding>,
    exit_code: ExitCode,
) -> Result<(), AppError> {
    let color = matches!(format, OutputFormat::Terminal) && stdout_supports_color();
    write_report(format, findings, exit_code, std::io::stdout(), color)
}

pub fn extension(format: &OutputFormat) -> &'static str {
    match format {
        OutputFormat::Terminal => "txt",
        OutputFormat::Json => "json",
        OutputFormat::Markdown => "md",
        OutputFormat::Sarif => "sarif",
        OutputFormat::Html => "html",
    }
}

pub fn format_name(format: &OutputFormat) -> &'static str {
    match format {
        OutputFormat::Terminal => "terminal",
        OutputFormat::Json => "json",
        OutputFormat::Markdown => "markdown",
        OutputFormat::Sarif => "sarif",
        OutputFormat::Html => "html",
    }
}

fn stdout_supports_color() -> bool {
    std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map_or(true, |term| term != "dumb")
}
