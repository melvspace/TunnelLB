//! Reconcile immutable, content-addressed SSH Jobs without performing SSH here.

mod artifacts;
mod cleanup;
mod identity;
mod outcome;
mod runtime;
mod schedule;

pub use cleanup::cleanup;
pub(crate) use runtime::operations_running;
pub(crate) use runtime::reconcile;
pub use runtime::run;
pub(crate) use schedule::Checks;

/// A verified Job's progress; failures contain only credential-safe diagnostics.
#[derive(Debug)]
pub enum State {
    Pending,
    Complete(crate::provision::Outcome),
    Failed(Failure),
}

/// Constructed only from fixed local messages and allowlisted worker codes.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct Failure {
    message: String,
    diagnostic: Option<crate::provision::Diagnostic>,
}

impl Failure {
    pub fn reason(&self) -> &'static str {
        self.diagnostic
            .map_or("SSHFailed", crate::provision::Diagnostic::reason)
    }
}

impl From<crate::provision::Diagnostic> for Failure {
    fn from(diagnostic: crate::provision::Diagnostic) -> Self {
        Self {
            message: diagnostic.to_string(),
            diagnostic: Some(diagnostic),
        }
    }
}

impl From<&'static str> for Failure {
    fn from(message: &'static str) -> Self {
        Self {
            message: message.into(),
            diagnostic: None,
        }
    }
}

#[cfg(test)]
mod tests;
