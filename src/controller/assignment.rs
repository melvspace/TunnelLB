use std::{collections::BTreeSet, net::Ipv4Addr};

use anyhow::Result;
use k8s_openapi::api::{apps::v1::Deployment, core::v1::Node};
use kube::ResourceExt;

use super::{
    Context,
    cleanup::{cleanup_publications, terminate_connector},
    publication::connector_matches,
    server::enrollment_current,
};
use crate::{
    api::{Publication, Server, ServiceRequest},
    store::PublicationRecord,
    validation,
};

#[derive(Default)]
pub(super) struct Assignments {
    pub records: Vec<PublicationRecord>,
    pub paused: BTreeSet<String>,
    pub reconfiguring: bool,
    pub diagnostic: Option<(&'static str, &'static str)>,
    pub cleanup_error: Option<anyhow::Error>,
}

impl Assignments {
    pub async fn resume(records: Vec<PublicationRecord>, context: &Context) -> Self {
        let (retiring, records): (Vec<_>, Vec<_>) =
            records.into_iter().partition(|record| record.removing);
        let mut assignments = Self {
            records,
            ..Default::default()
        };
        assignments.retire(&retiring, context).await;

        assignments
    }

    async fn retire(&mut self, retiring: &[PublicationRecord], context: &Context) {
        if retiring.is_empty() {
            return;
        }

        self.reconfiguring = true;

        if let Err(error) = cleanup_publications(retiring, context, false).await {
            self.cleanup_error = Some(error);
        }
    }

    pub async fn reconcile(
        &mut self,
        request: &ServiceRequest,
        servers: &[Server],
        nodes: &[Node],
        unavailable: bool,
        context: &Context,
    ) -> Result<()> {
        let mut retiring = Vec::new();

        for record in std::mem::take(&mut self.records) {
            let publication = &record.publication;
            let server = servers
                .iter()
                .find(|server| server.metadata.uid.as_ref() == Some(&publication.server_uid));

            // Revocation and destination changes take precedence over outages.
            let Some(server) = server.filter(|server| {
                server.metadata.deletion_timestamp.is_none()
                    && server_permitted(server, request)
                    && same_allocation(&publication.service, request)
                    && validation::node_with_address(publication.server_address, nodes).is_none()
            }) else {
                retiring.push(record);
                continue;
            };

            let address = publication.server_address.to_string();
            let duplicate = duplicate_address(server, &address, servers);
            let valid =
                validation::validate_server(server, nodes, context.config.allow_private_servers)
                    .ok()
                    == Some(publication.server_address);
            let current = valid && enrollment_current(server, context)?;

            if duplicate {
                self.diagnostic = Some((
                    "AddressConflict",
                    "An assigned Server shares its address. Its connector is stopped and its assignment retained.",
                ));
                self.paused.insert(publication.id.clone());

                if let Err(error) = terminate_connector(publication, context).await {
                    self.cleanup_error = Some(error);
                }
            } else if !current || unavailable {
                if !current {
                    self.paused.insert(publication.id.clone());
                    self.diagnostic.get_or_insert((
                        "ServerNotReady",
                        "An assigned Server is invalid or awaiting enrollment. Check its status. The last approved configuration is retained.",
                    ));
                }

                if let Err(error) = preserve_approved_connector(&record, request, context).await {
                    self.cleanup_error = Some(error);
                }
            } else if record.provisional() && !ports_permitted(publication, server) {
                retiring.push(record);
                continue;
            }

            self.records.push(record);
        }

        let requested = usize::from(request.replicas);

        if self.records.len() > requested {
            self.records
                .sort_by_key(|record| record.publication.server_name.clone());
            retiring.extend(self.records.drain(requested..));
        }

        self.retire(&retiring, context).await;

        Ok(())
    }
}

async fn preserve_approved_connector(
    record: &PublicationRecord,
    request: &ServiceRequest,
    context: &Context,
) -> Result<()> {
    let publication = &record.publication;

    // The record may have been saved just before a crash. Check the live
    // template before letting it survive an outage or an invalid Server edit.
    if record.rotating_credentials
        || publication.service.ports != request.ports
        || !context
            .api::<Deployment>()
            .get_opt(&publication.id)
            .await?
            .as_ref()
            .is_some_and(|deployment| connector_matches(deployment, &record.config_hash))
    {
        terminate_connector(publication, context).await?;
    }

    Ok(())
}

pub(super) fn candidate_address(
    server: &Server,
    servers: &[Server],
    request: &ServiceRequest,
    nodes: &[Node],
    context: &Context,
) -> Result<Option<Ipv4Addr>> {
    if server.metadata.deletion_timestamp.is_some()
        || !server_permitted(server, request)
        || !enrollment_current(server, context)?
        || duplicate_address(server, &server.spec.address, servers)
    {
        return Ok(None);
    }

    Ok(validation::validate_server(server, nodes, context.config.allow_private_servers).ok())
}

fn duplicate_address(server: &Server, address: &str, servers: &[Server]) -> bool {
    servers
        .iter()
        .any(|other| other.metadata.uid != server.metadata.uid && other.spec.address == address)
}

fn ports_permitted(publication: &Publication, server: &Server) -> bool {
    let range = server.spec.control_port_range;
    let allowed = |port: u16| !server.spec.reserved_ports.contains(&port);

    range.accepts(publication.control_port, publication.frp_metrics, allowed)
        && publication
            .service
            .ports
            .iter()
            .all(|port| allowed(port.port))
}

fn same_allocation(previous: &ServiceRequest, next: &ServiceRequest) -> bool {
    let bindings = |request: &ServiceRequest| {
        request
            .ports
            .iter()
            .map(|port| (port.protocol, port.port))
            .collect::<BTreeSet<_>>()
    };
    previous.cluster_ip == next.cluster_ip
        && previous.selector == next.selector
        && bindings(previous) == bindings(next)
}

pub(super) fn server_permitted(server: &Server, service: &ServiceRequest) -> bool {
    (server.spec.allowed_namespaces.is_empty()
        || server.spec.allowed_namespaces.contains(&service.namespace))
        && (service.servers.is_empty() || service.servers.contains(&server.name_any()))
        && (service.pool.is_none() || server.spec.pool == service.pool)
        && service
            .server_selector
            .as_ref()
            .is_none_or(|selector| selector.matches(server.labels()))
}
