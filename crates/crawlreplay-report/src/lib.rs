//! Terminal, JSON, Markdown, and SARIF report output for crawlreplay.

mod error;
mod json;
mod markdown;
mod sanitize;
mod sarif;
mod terminal;

pub use error::ReportError;
pub use json::JsonReport;
pub use markdown::MarkdownReport;
pub use sarif::SarifReport;
pub use terminal::TerminalReport;
