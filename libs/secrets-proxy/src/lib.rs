pub mod broker;
pub mod embedded;
pub mod exec;
pub mod mitm;
pub mod render;
pub mod reverse;
pub mod sign;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("secret '{0}' not found in store or registry")]
    SecretNotFound(String),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("upstream HTTP error: {0}")]
    Upstream(String),
    #[error("TLS / certificate error: {0}")]
    Tls(String),
    #[error("subprocess error: {0}")]
    Exec(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
