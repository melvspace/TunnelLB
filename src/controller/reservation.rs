//! The host arbitrates shared ports; local state must commit its answer before Apply.
use anyhow::{Context as _, Result, ensure};
use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::{
    api::{PortRange, Publication, Server, ServiceRequest},
    jobs::{self, State},
    provision::{AllocationOutcome, Operation, ReservationRequest},
    store::{HostPin, PublicationRecord},
};

use super::{
    Context, cleanup::cleanup_publication, publication::publication_hash, server::request_for,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum ReservationConflict {
    #[error("Public port {0} is already reserved or listening on the shared host.")]
    Port(u16),
    #[error("No free tunnel control port remains in this Server's controlPortRange.")]
    ControlRange,
}

/// A short-lived placement hint, never a lease. Losing it on restart can
/// cause an extra Reserve, which still goes through host arbitration.
#[derive(Default)]
pub(super) struct RecentConflicts {
    entries: Mutex<BTreeMap<String, Rejection>>,
}

struct Rejection {
    reason: ReservationConflict,
    range: PortRange,
    server_generation: Option<i64>,
    until: Instant,
}

impl RecentConflicts {
    pub(super) fn remember(
        &self,
        publication: &Publication,
        server: &Server,
        reason: ReservationConflict,
    ) {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap();
        entries.retain(|_, entry| entry.until > now);
        entries.insert(
            publication.id.clone(),
            Rejection {
                reason,
                range: server.spec.control_port_range,
                server_generation: server.metadata.generation,
                until: now + Duration::from_secs(600),
            },
        );
    }

    pub(super) fn active(
        &self,
        id: &str,
        server: &Server,
        request: &ServiceRequest,
    ) -> Option<ReservationConflict> {
        if !request.servers.is_empty() {
            return None;
        }

        let entries = self.entries.lock().unwrap();
        let rejection = entries.get(id)?;
        let applies = match rejection.reason {
            ReservationConflict::Port(number) => request.ports.iter().any(|p| p.port == number),
            ReservationConflict::ControlRange => {
                rejection.range == server.spec.control_port_range
                    && rejection.server_generation == server.metadata.generation
            }
        };

        (applies && rejection.until > Instant::now()).then_some(rejection.reason)
    }
}

impl ReservationConflict {
    pub(super) fn reason(&self) -> &'static str {
        match self {
            Self::Port(_) => "PortConflict",
            Self::ControlRange => "ControlPortsExhausted",
        }
    }
}

pub(super) async fn reserve_publication(
    record: &mut PublicationRecord,
    server: &Server,
    pin: &HostPin,
    generation: &str,
    checks: jobs::Checks,
    context: &Context,
) -> Result<()> {
    let publication = &record.publication;
    let mut request = request_for(
        server,
        Operation::Reserve,
        publication.server_address,
        Some(pin),
    );
    request.publication = Some(publication.clone());
    request.generation = Some(generation.into());
    request.reservation = Some(ReservationRequest {
        control_port_range: server.spec.control_port_range,
        excluded_ports: context
            .store
            .control_exclusions(server, publication)
            .await?,
    });
    let outcome = match Box::pin(jobs::reconcile(
        &context.client,
        &context.resources,
        server,
        &request,
        "reserve",
        checks,
    ))
    .await?
    {
        State::Pending => return Ok(()),
        State::Failed(error) => return Err(error.into()),
        State::Complete(outcome) => outcome,
    };

    match outcome
        .allocation
        .context("missing host reservation result")?
    {
        AllocationOutcome::Reserved { control_port } => {
            // Local leases can change while the SSH Job runs. Do not leave a
            // remote claim stranded if its chosen control has since been taken.
            let exclusions = context
                .store
                .control_exclusions(server, &record.publication)
                .await?;

            if !server.spec.control_port_range.accepts(
                control_port,
                record.publication.frp_metrics,
                |port| !exclusions.contains(&port),
            ) {
                replace_reservation(record, context).await?;

                return Ok(());
            }

            commit_reservation(record, server, control_port, context).await?;
        }
        AllocationOutcome::ReservationChanged => {
            replace_reservation(record, context).await?;
        }
        AllocationOutcome::PortConflict { port } => {
            return Err(ReservationConflict::Port(port).into());
        }
        AllocationOutcome::ControlRangeExhausted => {
            return Err(ReservationConflict::ControlRange.into());
        }
    }

    Ok(())
}

async fn replace_reservation(record: &PublicationRecord, context: &Context) -> Result<()> {
    ensure!(
        record.provisional(),
        "cannot replace an applied host reservation"
    );
    cleanup_publication(record, context, false).await?;

    Ok(())
}

pub(super) async fn commit_reservation(
    record: &mut PublicationRecord,
    server: &Server,
    control_port: u16,
    context: &Context,
) -> Result<()> {
    ensure!(
        control_port == record.publication.control_port || record.provisional(),
        "cannot change the control port of an applied publication"
    );
    context
        .store
        .confirm_control(server, &record.publication, control_port)
        .await?;
    record.publication.control_port = control_port;
    record.config_hash = publication_hash(&record.publication, &context.resources)?;
    record.reserved = true;
    context.store.save_record(record).await?;

    Ok(())
}
