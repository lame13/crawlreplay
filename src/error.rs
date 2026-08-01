use crawlreplay_core::ExitCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    InvalidArguments(String),
    #[error("{0}")]
    Import(String),
    #[error("{0}")]
    Internal(String),
}

impl AppError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::InvalidArguments(_) => ExitCode::InvalidArgs,
            Self::Import(_) => ExitCode::ImportFailure,
            Self::Internal(_) => ExitCode::Internal,
        }
    }
}
