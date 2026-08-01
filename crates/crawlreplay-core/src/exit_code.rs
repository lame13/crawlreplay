/// Exit codes following the crawlreplay contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    /// Run completed and no configured threshold failed.
    Ok = 0,
    /// Run completed and one or more finding thresholds failed.
    ThresholdFailed = 1,
    /// Invalid CLI arguments or configuration.
    InvalidArgs = 2,
    /// Input/import failure exceeded the configured tolerance.
    ImportFailure = 3,
    /// Network or comparison run could not produce a valid result.
    NetworkFailure = 4,
    /// Internal error; this is always a bug-worthy failure.
    Internal = 5,
}

impl ExitCode {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}
