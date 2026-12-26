//! Where the gateway reports what it decided.

use std::collections::BTreeMap;
use std::sync::Arc;

use sso_domain::{AuditEvent, AuditRecord};
use thiserror::Error;
use time::OffsetDateTime;

use crate::BoxFuture;

/// The audit log could not take an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("audit sink is unavailable")]
pub struct AuditSinkError;

/// Destination of audit events, in production the append-only `audit_events` table.
pub trait AuditSink: Send + Sync {
    fn record(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), AuditSinkError>>;
}

/// The gateway's source of "now"; injected so expiry rules can be tested.
pub type Clock = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// The wall clock, in UTC.
#[must_use]
pub fn system_clock() -> Clock {
    Arc::new(OffsetDateTime::now_utc)
}

pub(crate) fn metadata<const N: usize>(
    pairs: [(&'static str, String); N],
) -> BTreeMap<String, String> {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}

pub(crate) async fn emit(sink: &dyn AuditSink, record: AuditRecord) -> Result<(), AuditSinkError> {
    let event = AuditEvent::new(record).map_err(|_| AuditSinkError)?;
    sink.record(event).await
}
