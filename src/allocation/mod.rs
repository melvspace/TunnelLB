//! In-memory reservations; the controller persists the complete ledger using CAS.
//!
//! A compatible retry has the same Service namespace/name/UID, Server name/UID
//! and IPv4 address, and exact set of public `(protocol, port)` pairs. It retains
//! its sockets across changes to the administrator's allocation policy.
//! Backend, port-name, PROXY protocol and selection metadata do not own sockets
//! and may change without reallocating. Changing ownership, address or public
//! reservations requires explicit release after the old publication is stopped.
//!
//! FRP's allowPorts authorizes numbers without a protocol qualifier. Different
//! publications therefore cannot share any public/control port number on the
//! same Server/address. One publication may expose TCP and UDP on the same
//! number, but its control port must be distinct from all of its public ports.

mod control;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::api::{Protocol, Server, ServiceRequest};

/// Expected capacity failures for which a caller may try another Server.
/// Validation, ownership and persistence failures deliberately do not use this type.
#[derive(Debug, thiserror::Error)]
pub enum AllocationConflict {
    #[error(
        "public port {port} is already allocated or reserved on this Server/address regardless of protocol"
    )]
    PortUnavailable { port: u16 },
    #[error("SSH or administrator exclusions conflict with allocation {publication_id}")]
    ReservedPorts { publication_id: String },
    #[error("no TCP control ports available in the Server range")]
    ControlRangeExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PortReservation {
    pub protocol: Protocol,
    pub port: u16,
}

/// Socket ownership, independent of the Service's mutable forwarding metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Allocation {
    pub service_namespace: String,
    pub service_name: String,
    pub service_uid: String,
    pub server_name: String,
    pub server_uid: String,
    pub server_address: Ipv4Addr,
    pub ports: BTreeSet<PortReservation>,
    pub control_port: u16,
    /// Preserve the socket layout of publications created before private metrics.
    #[serde(default)]
    pub frp_metrics: bool,
    /// SSH and administrator-reserved ports, protected for both protocols.
    ///
    /// Aliases must respect this Server's exclusions. Numbers already in use
    /// are protected by their leases, including after a policy change.
    pub reserved_ports: BTreeSet<u16>,
}

impl Allocation {
    fn metrics_port(&self) -> Option<u16> {
        self.frp_metrics
            .then(|| self.control_port.checked_add(1))
            .flatten()
    }

    fn same_owner(&self, requested: &Self) -> bool {
        self.service_namespace == requested.service_namespace
            && self.service_name == requested.service_name
            && self.service_uid == requested.service_uid
            && self.server_name == requested.server_name
            && self.server_uid == requested.server_uid
    }

    fn compatible_with(&self, requested: &Self) -> bool {
        self.same_owner(requested)
            && self.server_address == requested.server_address
            && self.ports == requested.ports
            && self.frp_metrics == requested.frp_metrics
    }

    fn same_server(&self, other: &Self) -> bool {
        self.server_name == other.server_name
            && self.server_uid == other.server_uid
            && self.server_address == other.server_address
    }

    fn sockets(&self) -> impl Iterator<Item = u16> + '_ {
        self.ports
            .iter()
            .map(|port| port.port)
            .chain([self.control_port])
            .chain(self.metrics_port())
    }

    fn shares_server_with(&self, other: &Self) -> bool {
        // A recreated object or an address alias must not hide an old lease.
        self.server_name == other.server_name
            || self.server_uid == other.server_uid
            || self.server_address == other.server_address
    }

    fn validate(&self) -> Result<()> {
        for (kind, value) in [
            ("Service namespace", self.service_namespace.as_str()),
            ("Service name", self.service_name.as_str()),
            ("Service UID", self.service_uid.as_str()),
            ("Server name", self.server_name.as_str()),
            ("Server UID", self.server_uid.as_str()),
        ] {
            validate_id(kind, value)?;
        }

        ensure!(
            !self.ports.is_empty(),
            "a publication must reserve public ports"
        );
        ensure!(
            self.control_port != 0,
            "a TCP control port must be greater than zero"
        );
        ensure!(
            !self.reserved_ports.contains(&0),
            "reserved ports must be greater than zero"
        );
        ensure!(
            !self.reserved_ports.contains(&self.control_port),
            "TCP control port {} is reserved for SSH or administration",
            self.control_port
        );

        ensure!(
            !self.frp_metrics
                || self.metrics_port().is_some_and(|port| {
                    !self.reserved_ports.contains(&port)
                        && self.ports.iter().all(|public| public.port != port)
                }),
            "monitoring port is unavailable"
        );

        for reservation in &self.ports {
            ensure!(
                reservation.port != 0,
                "public ports must be greater than zero"
            );
            ensure!(
                !self.reserved_ports.contains(&reservation.port),
                "public port {} is reserved for SSH or administration",
                reservation.port
            );
            ensure!(
                reservation.port != self.control_port,
                "public port {} conflicts with the TCP control port",
                reservation.port
            );
        }

        Ok(())
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    pub allocations: BTreeMap<String, Allocation>,
}

impl Ledger {
    /// Reserve every public port number and a distinct control/metrics pair for
    /// new publications, or change nothing. Legacy retries retain their layout.
    /// Protocols remain part of a lease's exact retry identity, but never permit
    /// different publications to share a port number.
    ///
    /// Control ports are chosen in ascending order. A compatible allocation keeps
    /// its existing control port, even if a lower port has since become available.
    /// Within this ledger, conflicts are checked by Server name, UID or address.
    /// Callers using separate ledgers must arbitrate reservations on the shared
    /// host and persist each result with optimistic concurrency before use.
    pub fn allocate(
        &mut self,
        publication_id: &str,
        service: &ServiceRequest,
        server: &Server,
    ) -> Result<u16> {
        let frp_metrics = self
            .allocations
            .get(publication_id)
            .is_none_or(|existing| existing.frp_metrics);

        self.allocate_with_metrics(publication_id, service, server, frp_metrics)
    }

    /// Restore a publication's persisted listener layout, including when its
    /// ledger needs rebuilding. A conflicting existing layout is never replaced.
    pub(crate) fn allocate_with_metrics(
        &mut self,
        publication_id: &str,
        service: &ServiceRequest,
        server: &Server,
        frp_metrics: bool,
    ) -> Result<u16> {
        validate_id("publication ID", publication_id)?;
        let server_name = server
            .metadata
            .name
            .as_deref()
            .context("Server name is required")?;
        let server_uid = server
            .metadata
            .uid
            .as_deref()
            .context("Server UID is required")?;

        for (kind, value) in [
            ("Service namespace", service.namespace.as_str()),
            ("Service name", service.name.as_str()),
            ("Service UID", service.uid.as_str()),
            ("Server name", server_name),
            ("Server UID", server_uid),
        ] {
            validate_id(kind, value)?;
        }

        let range = server.spec.control_port_range;
        ensure!(
            range.start != 0 && range.start <= range.end,
            "control port range must be nonzero and ordered"
        );
        ensure!(
            server.spec.ssh.port != 0,
            "SSH port must be greater than zero"
        );
        let mut reserved_ports: BTreeSet<_> = server.spec.reserved_ports.iter().copied().collect();
        ensure!(
            !reserved_ports.contains(&0),
            "reserved ports must be greater than zero"
        );
        reserved_ports.insert(server.spec.ssh.port);

        ensure!(
            !service.ports.is_empty(),
            "a publication must reserve public ports"
        );
        let mut ports = BTreeSet::new();

        for port in &service.ports {
            ensure!(port.port != 0, "public ports must be greater than zero");
            ensure!(
                ports.insert(PortReservation {
                    protocol: port.protocol,
                    port: port.port
                }),
                "duplicate public {}/{} reservation",
                port.protocol.as_str(),
                port.port
            );
        }

        let mut requested = Allocation {
            service_namespace: service.namespace.clone(),
            service_name: service.name.clone(),
            service_uid: service.uid.clone(),
            server_name: server_name.to_owned(),
            server_uid: server_uid.to_owned(),
            server_address: server
                .spec
                .address
                .parse()
                .context("Server address must be IPv4")?,
            ports,
            control_port: 0,
            frp_metrics,
            reserved_ports,
        };
        // A capacity error permits assignment elsewhere. Validate every stored
        // lease first, so corruption cannot be mistaken for an unavailable edge.
        self.validate()?;
        let existing_control = if let Some(existing) = self.allocations.get(publication_id) {
            ensure!(
                existing.compatible_with(&requested),
                "publication {publication_id} already has a different owner, Server or reservation set"
            );
            for number in existing.sockets() {
                ensure!(number != server.spec.ssh.port, "lease overlaps SSH");
                requested.reserved_ports.remove(&number);
            }

            Some(existing.control_port)
        } else {
            None
        };

        let mut occupied = BTreeSet::new();
        let mut excluded = requested.reserved_ports.clone();

        for (id, existing) in &self.allocations {
            if id == publication_id || !existing.shares_server_with(&requested) {
                continue;
            }

            let same_server = existing.same_server(&requested);

            for number in existing.sockets() {
                ensure!(
                    number != server.spec.ssh.port
                        && (same_server || !requested.reserved_ports.contains(&number)),
                    AllocationConflict::ReservedPorts {
                        publication_id: id.clone()
                    }
                );
                occupied.insert(number);
                requested.reserved_ports.remove(&number);
            }

            if !same_server {
                excluded.extend(&existing.reserved_ports);
            }
        }

        for port in &requested.ports {
            ensure!(
                !occupied.contains(&port.port) && !excluded.contains(&port.port),
                AllocationConflict::PortUnavailable { port: port.port }
            );
        }

        // Check other owners first, then include our own public numbers. This
        // allows TCP+UDP within one publication while keeping control distinct.
        occupied.extend(requested.ports.iter().map(|p| p.port));
        requested.control_port = match existing_control {
            Some(port) => port,
            None => (range.start..=range.end)
                .find(|&control| {
                    range.accepts(control, requested.frp_metrics, |port| {
                        !excluded.contains(&port) && !occupied.contains(&port)
                    })
                })
                .ok_or(AllocationConflict::ControlRangeExhausted)?,
        };
        requested.validate()?;
        let control_port = requested.control_port;

        // Refresh the policy atomically for this Server. Removing a reservation
        // must make the number usable without waiting for every Service to run.
        for allocation in self.allocations.values_mut() {
            if allocation.same_server(&requested) {
                allocation
                    .reserved_ports
                    .clone_from(&requested.reserved_ports);
            }
        }

        self.allocations
            .insert(publication_id.to_owned(), requested);

        Ok(control_port)
    }

    /// Replace only a reservation with no publication record. The store checks
    /// record absence under controller serialization before committing this edit.
    pub(crate) fn allocate_unpublished(
        &mut self,
        publication_id: &str,
        service: &ServiceRequest,
        server: &Server,
    ) -> Result<u16> {
        // Releasing first must not erase evidence of malformed or foreign state.
        self.validate()?;

        if let Some(existing) = self.allocations.get(publication_id) {
            ensure!(
                existing.service_namespace == service.namespace
                    && existing.service_name == service.name
                    && existing.service_uid == service.uid
                    && Some(existing.server_name.as_str()) == server.metadata.name.as_deref()
                    && Some(existing.server_uid.as_str()) == server.metadata.uid.as_deref(),
                "unpublished reservation ownership cannot change"
            );
        }

        let mut replacement = self.clone();
        replacement.release(publication_id);
        let port = replacement.allocate(publication_id, service, server)?;
        *self = replacement;

        Ok(port)
    }

    fn validate(&self) -> Result<()> {
        // Validate all rows before considering cross-row conflicts. Scope by all
        // three identities used by shares_server_with, with numeric port sets
        // matching FRP's authorization semantics.
        for (id, allocation) in &self.allocations {
            validate_id("stored publication ID", id)?;
            allocation
                .validate()
                .with_context(|| format!("invalid allocation {id}"))?;
        }

        let mut scopes = BTreeMap::<String, (BTreeSet<u16>, BTreeSet<u16>)>::new();

        for (id, allocation) in &self.allocations {
            let ports: BTreeSet<_> = allocation.sockets().collect();

            for identity in [
                format!("name:{}", allocation.server_name),
                format!("uid:{}", allocation.server_uid),
                format!("address:{}", allocation.server_address),
            ] {
                let (occupied, reserved) = scopes.entry(identity).or_default();
                ensure!(
                    ports.is_disjoint(occupied)
                        && ports.is_disjoint(reserved)
                        && allocation.reserved_ports.is_disjoint(occupied),
                    "invalid allocation ledger: overlapping stored reservation {id}"
                );
                occupied.extend(&ports);
                reserved.extend(&allocation.reserved_ports);
            }
        }

        Ok(())
    }

    /// Forget a reservation after revocation/cleanup; absent IDs are a no-op.
    pub fn release(&mut self, id: &str) {
        self.allocations.remove(id);
    }

    /// Stable ordering makes orphan collection deterministic.
    pub fn publication_ids(&self) -> Vec<String> {
        self.allocations.keys().cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.allocations.is_empty()
    }
}

fn validate_id(kind: &str, value: &str) -> Result<()> {
    ensure!(
        !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control()),
        "{kind} must be nonempty and contain no whitespace or control characters"
    );

    Ok(())
}

#[cfg(test)]
mod tests;
