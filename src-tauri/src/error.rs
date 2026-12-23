use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    Message(String),
    #[error("明文 DNS 上游被拒绝: {0}")]
    PlaintextDns(String),
    #[error("订阅解析失败: {0}")]
    Parse(String),
    #[error("保险库错误: {0}")]
    Vault(String),
    #[error("内核错误: {0}")]
    Core(String),
    #[error("网络错误: {0}")]
    Network(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl From<AppError> for String {
    fn from(value: AppError) -> Self {
        value.to_string()
    }
}

pub type AppResult<T> = Result<T, AppError>;
