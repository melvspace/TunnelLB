//! Pure validation of administrator configuration and pod-backed publications.

mod backends;
mod primitives;
mod server;
mod server_selector;
mod service;

#[cfg(test)]
mod test_support;

use thiserror::Error;

pub(crate) use backends::StalePodReference;
pub use backends::validate_backends;
pub use server::validate_server;
pub(crate) use server::{node_with_address, validate_ssh};
pub use server_selector::ServerSelector;
pub use service::service_request;

/// Callers can downcast `anyhow::Error` to distinguish absence from unsafe input.
/// Only `BackendUnavailable` is a readiness/availability failure. All other
/// variants require revocation; never retain forwarding for an unverified Pod.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("InvalidServer: {0}")]
    InvalidServer(String),
    #[error(
        "controlPortRange must include two adjacent ports outside SSH and reservedPorts for new publications."
    )]
    NoControlPair,
    #[error("InvalidService: {0}")]
    InvalidService(String),
    #[error("UnsafeBackend: {0}")]
    UnsafeBackend(String),
    #[error("BackendUnavailable: {0}")]
    BackendUnavailable(String),
}

impl ValidationError {
    pub fn is_backend_unavailable(&self) -> bool {
        matches!(self, Self::BackendUnavailable(_))
    }
}
