use std::collections::BTreeSet;

use anyhow::{Context, Result, bail, ensure};
use k8s_openapi::api::core::v1::ConfigMap;
use kube::api::PostParams;

use super::{
    MAX_ATTEMPTS, Store, config_map_value, delete_params, delete_result, resource_version,
    retryable_write, server_labels, server_state_name, validate_id,
};
use crate::{
    allocation::Ledger,
    api::{Publication, Server, ServiceRequest},
};

impl Store {
    pub async fn allocate(&self, server: &Server, publication: &Publication) -> Result<u16> {
        self.allocate_lease(
            server,
            &publication.service,
            &publication.id,
            Some(publication),
        )
        .await
    }

    /// Recover a reservation committed before its publication record was saved.
    /// The controller must serialize this with record creation and first Apply.
    /// A present record, even unpublished or removing, always blocks replacement.
    pub async fn allocate_unpublished(
        &self,
        server: &Server,
        request: &ServiceRequest,
        id: &str,
    ) -> Result<u16> {
        self.allocate_lease(server, request, id, None).await
    }

    /// Probe a spare Server using the real allocation rules. No alternate
    /// lease may be written until the old reservation has been revoked.
    pub(crate) async fn can_allocate(
        &self,
        server: &Server,
        request: &ServiceRequest,
        id: &str,
    ) -> Result<bool> {
        if self.get_record(id).await?.is_some() {
            return Ok(false);
        }

        let uid = server
            .metadata
            .uid
            .as_deref()
            .context("missing Server UID")?;
        let mut ledger = self.ledger_snapshot(uid).await?.unwrap_or_default();

        match ledger.allocate_unpublished(id, request, server) {
            Ok(_) => Ok(true),
            Err(error) if error.is::<crate::allocation::AllocationConflict>() => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn ledger_snapshot(&self, server_uid: &str) -> Result<Option<Ledger>> {
        let labels = server_labels("allocation", server_uid)?;
        let name = server_state_name("ports", server_uid);
        let Some(object) = self.config_maps().get_opt(&name).await? else {
            return Ok(None);
        };
        self.check_owned(&object.metadata, &name, &labels)?;
        resource_version(&object.metadata)?;

        read_ledger(&object).map(Some)
    }

    /// Read local exclusions without reserving a second control port. The host
    /// arbitrates these numbers against reservations from other controllers.
    pub async fn control_exclusions(
        &self,
        server: &Server,
        publication: &Publication,
    ) -> Result<Vec<u16>> {
        validate_id(&publication.id)?;
        self.ledger_snapshot(&publication.server_uid)
            .await?
            .context("publication allocation ledger is missing")?
            .control_exclusions(server, publication)
    }

    /// Persist a host-selected control using the publication's previous control
    /// as a precondition. A successful earlier confirmation is an idempotent retry.
    pub async fn confirm_control(
        &self,
        server: &Server,
        publication: &Publication,
        control_port: u16,
    ) -> Result<()> {
        validate_id(&publication.id)?;
        self.edit_ledger(&publication.server_uid, false, None, |ledger| {
            ledger.confirm_control(server, publication, control_port)
        })
        .await?
        .context("publication allocation ledger is missing")
    }

    // A persisted listener layout restores an existing publication; None creates
    // or replaces an unpublished reservation using the current defaults.
    async fn allocate_lease(
        &self,
        server: &Server,
        request: &ServiceRequest,
        id: &str,
        publication: Option<&Publication>,
    ) -> Result<u16> {
        validate_id(id)?;
        ensure!(!request.uid.is_empty(), "Service UID is required");
        let server_uid = server
            .metadata
            .uid
            .as_deref()
            .filter(|uid| !uid.is_empty())
            .context("Server UID is required")?;
        self.edit_ledger(
            server_uid,
            true,
            publication.is_none().then_some(id),
            |ledger| match publication {
                Some(publication) => ledger.restore(server, publication),
                None => ledger.allocate_unpublished(id, request, server),
            },
        )
        .await?
        .context("allocation ledger was not created")
    }

    pub async fn release(&self, server_uid: &str, id: &str) -> Result<()> {
        validate_id(id)?;
        self.edit_ledger(server_uid, false, None, |ledger| {
            ledger.release(id);

            Ok(())
        })
        .await?;

        Ok(())
    }

    /// Serialize with allocation and keep every saved publication, including
    /// records whose host cleanup is still pending.
    pub async fn gc_allocations(
        &self,
        server_uid: &str,
        live_ids: &BTreeSet<String>,
    ) -> Result<()> {
        self.edit_ledger(server_uid, false, None, |ledger| {
            for id in ledger.publication_ids() {
                if !live_ids.contains(&id) {
                    ledger.release(&id);
                }
            }

            Ok(())
        })
        .await?;

        Ok(())
    }

    pub async fn delete_ledger(&self, server_uid: &str) -> Result<()> {
        let labels = server_labels("allocation", server_uid)?;
        let name = server_state_name("ports", server_uid);
        let api = self.config_maps();

        if let Some(object) = api.get_opt(&name).await? {
            self.check_owned(&object.metadata, &name, &labels)?;
            let ledger = read_ledger(&object)?;
            ensure!(
                ledger.is_empty(),
                "cannot delete a nonempty allocation ledger"
            );
            delete_result(api.delete(&name, &delete_params(&object.metadata)?).await)?;
        }

        Ok(())
    }

    async fn edit_ledger<T>(
        &self,
        server_uid: &str,
        create: bool,
        unpublished_id: Option<&str>,
        edit: impl Fn(&mut Ledger) -> Result<T>,
    ) -> Result<Option<T>> {
        let labels = server_labels("allocation", server_uid)?;
        let name = server_state_name("ports", server_uid);
        let api = self.config_maps();

        for _ in 0..MAX_ATTEMPTS {
            if let Some(id) = unpublished_id {
                ensure!(
                    self.get_record(id).await?.is_none(),
                    "cannot replace a reservation with an existing publication record"
                );
            }

            let existing = api.get_opt(&name).await?;
            let (mut object, mut ledger, replacing) = match existing {
                Some(object) => {
                    self.check_owned(&object.metadata, &name, &labels)?;
                    resource_version(&object.metadata)?;
                    let ledger = read_ledger(&object)?;
                    (object, ledger, true)
                }

                None if create => (
                    ConfigMap {
                        metadata: self.metadata(&name, labels.clone()),
                        ..Default::default()
                    },
                    Ledger::default(),
                    false,
                ),
                None => return Ok(None),
            };
            // Reapply the edit to the freshly read ledger on *every* conflict.
            let value = edit(&mut ledger)?;
            let encoded =
                serde_json::to_string(&ledger).context("serializing allocation ledger")?;

            if replacing && config_map_value(&object, "ledger.json")? == encoded {
                return Ok(Some(value));
            }

            object
                .data
                .get_or_insert_default()
                .insert("ledger.json".into(), encoded);
            let result = if replacing {
                api.replace(&name, &PostParams::default(), &object).await
            } else {
                api.create(&PostParams::default(), &object).await
            };
            match result {
                Ok(_) => return Ok(Some(value)),
                Err(error) if retryable_write(&error, replacing) => continue,
                Err(error) => return Err(error.into()),
            }
        }

        bail!("allocation ledger remained contended after {MAX_ATTEMPTS} attempts")
    }
}

fn read_ledger(object: &ConfigMap) -> Result<Ledger> {
    serde_json::from_str(config_map_value(object, "ledger.json")?)
        .context("decoding allocation ledger")
}
