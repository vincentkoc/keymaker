use thiserror::Error;

#[derive(Debug, Error)]
pub enum KeymakerError {
    #[error("refused: {0}")]
    Refusal(String),

    #[error("uncertain (do not retry blindly): {0}")]
    Uncertain(String),

    #[error("backend error: {0}")]
    Backend(String),

    #[error("1Password read rate-limited")]
    RateLimited,

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl KeymakerError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Refusal(_) => 2,
            Self::Uncertain(_) => 3,
            Self::Backend(_) | Self::Io(_) | Self::RateLimited => 1,
        }
    }
}
