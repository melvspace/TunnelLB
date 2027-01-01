use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use k8s_openapi::{ByteString, api::core::v1::Secret};
use kube::{Api, api::PostParams};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    MAX_ATTEMPTS, Store, delete_params, delete_result, has_status, publication_labels,
    server_labels, server_state_name,
};
use crate::{
    api::Publication,
    transport::{self, Credentials},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPin {
    pub known_hosts: String,
    pub fingerprint: String,
    pub address: String,
    pub ssh_port: u16,
}

impl HostPin {
    /// The canonical known_hosts entry binds the public key to the endpoint.
    pub(crate) fn digest(&self) -> String {
        let mut digest = Sha256::new();
        digest.update(self.address.as_bytes());
        digest.update(self.ssh_port.to_be_bytes());
        digest.update(self.known_hosts.trim().as_bytes());

        hex::encode(digest.finalize())
    }
}

impl Store {
    fn secrets(&self) -> Api<Secret> {
        Api::namespaced(self.client.clone(), &self.namespace)
    }

    pub async fn pin(&self, server_uid: &str) -> Result<Option<HostPin>> {
        let labels = server_labels("host-pin", server_uid)?;
        let name = server_state_name("host", server_uid);
        self.secrets()
            .get_opt(&name)
            .await?
            .map(|secret| {
                self.check_owned(&secret.metadata, &name, &labels)?;
                read_pin(&secret)
            })
            .transpose()
    }

    /// First enrollment wins. A changed key or endpoint requires explicit
    /// removal of the previous pin; no retry may silently replace it.
    pub async fn save_pin(&self, server_uid: &str, pin: &HostPin) -> Result<()> {
        validate_pin(pin)?;
        let labels = server_labels("host-pin", server_uid)?;
        let name = server_state_name("host", server_uid);
        let encoded = serde_json::to_vec(pin).context("serializing host pin")?;
        let api = self.secrets();

        for _ in 0..MAX_ATTEMPTS {
            if let Some(secret) = api.get_opt(&name).await? {
                self.check_owned(&secret.metadata, &name, &labels)?;
                let existing = read_pin(&secret)?;

                return ensure_same_pin(&existing, pin);
            }

            let secret = Secret {
                metadata: self.metadata(&name, labels.clone()),
                immutable: Some(true),
                type_: Some("Opaque".into()),
                data: Some(BTreeMap::from([(
                    "pin.json".into(),
                    ByteString(encoded.clone()),
                )])),
                ..Default::default()
            };
            match api.create(&PostParams::default(), &secret).await {
                Ok(persisted) => {
                    self.check_owned(&persisted.metadata, &name, &labels)?;

                    return ensure_same_pin(&read_pin(&persisted)?, pin);
                }

                Err(error) if has_status(&error, 409) => continue,
                Err(error) => return Err(error.into()),
            }
        }

        bail!("host pin remained contended after {MAX_ATTEMPTS} attempts")
    }

    pub async fn delete_pin(&self, server_uid: &str) -> Result<()> {
        let labels = server_labels("host-pin", server_uid)?;
        let name = server_state_name("host", server_uid);
        let api = self.secrets();

        if let Some(secret) = api.get_opt(&name).await? {
            self.check_owned(&secret.metadata, &name, &labels)?;
            delete_result(api.delete(&name, &delete_params(&secret.metadata)?).await)?;
        }

        Ok(())
    }

    pub(crate) async fn existing_credentials(
        &self,
        publication: &Publication,
    ) -> Result<Option<Credentials>> {
        let labels = publication_labels("credentials", publication)?;
        let name = format!("credentials-{}", publication.id);
        let Some(secret) = self.secrets().get_opt(&name).await? else {
            return Ok(None);
        };
        self.check_owned(&secret.metadata, &name, &labels)?;

        ensure!(
            secret.metadata.deletion_timestamp.is_none(),
            "publication credentials are being deleted",
        );

        read_credentials(&secret).map(Some)
    }

    /// Return the persisted winner, including when another instance wins a
    /// create race. Never regenerate malformed or foreign credential state.
    pub async fn credentials(&self, publication: &Publication) -> Result<Credentials> {
        let labels = publication_labels("credentials", publication)?;
        let name = format!("credentials-{}", publication.id);
        let api = self.secrets();

        for _ in 0..MAX_ATTEMPTS {
            if let Some(credentials) = self.existing_credentials(publication).await? {
                return Ok(credentials);
            }

            let generated = transport::credentials(publication)?;
            let secret = Secret {
                metadata: self.metadata(&name, labels.clone()),
                immutable: Some(true),
                type_: Some("Opaque".into()),
                data: Some(BTreeMap::from([
                    ("token".into(), ByteString(generated.token.into_bytes())),
                    (
                        "tls.crt".into(),
                        ByteString(generated.certificate_pem.into_bytes()),
                    ),
                    (
                        "tls.key".into(),
                        ByteString(generated.private_key_pem.into_bytes()),
                    ),
                ])),
                ..Default::default()
            };
            match api.create(&PostParams::default(), &secret).await {
                Ok(persisted) => {
                    self.check_owned(&persisted.metadata, &name, &labels)?;

                    return read_credentials(&persisted);
                }

                Err(error) if has_status(&error, 409) => continue,
                Err(error) => return Err(error.into()),
            }
        }

        bail!("credentials remained contended after {MAX_ATTEMPTS} attempts")
    }

    pub async fn delete_credentials(&self, publication: &Publication) -> Result<()> {
        let labels = publication_labels("credentials", publication)?;
        let name = format!("credentials-{}", publication.id);
        let api = self.secrets();

        if let Some(secret) = api.get_opt(&name).await? {
            self.check_owned(&secret.metadata, &name, &labels)?;
            delete_result(api.delete(&name, &delete_params(&secret.metadata)?).await)?;
        }

        Ok(())
    }
}

fn secret_value<'a>(secret: &'a Secret, key: &str) -> Result<&'a str> {
    let bytes = secret
        .data
        .as_ref()
        .and_then(|data| data.get(key))
        .with_context(|| format!("state Secret is missing {key}"))?;
    let value = std::str::from_utf8(&bytes.0)
        .with_context(|| format!("state Secret field {key} is not UTF-8"))?;
    ensure!(!value.is_empty(), "state Secret field {key} is empty");

    Ok(value)
}

fn read_pin(secret: &Secret) -> Result<HostPin> {
    ensure!(
        secret.immutable == Some(true),
        "host pin Secret is not immutable"
    );
    let pin =
        serde_json::from_str(secret_value(secret, "pin.json")?).context("decoding SSH host pin")?;
    validate_pin(&pin)?;

    Ok(pin)
}

fn validate_pin(pin: &HostPin) -> Result<()> {
    ensure!(
        !pin.known_hosts.is_empty()
            && !pin.fingerprint.is_empty()
            && !pin.address.is_empty()
            && pin.ssh_port != 0,
        "host pin is incomplete"
    );

    Ok(())
}

fn ensure_same_pin(existing: &HostPin, proposed: &HostPin) -> Result<()> {
    ensure!(
        existing.known_hosts == proposed.known_hosts
            && existing.fingerprint == proposed.fingerprint
            && existing.address == proposed.address
            && existing.ssh_port == proposed.ssh_port,
        "SSH host pin changed. Restore the original pin or explicitly replace this Server."
    );

    Ok(())
}

fn read_credentials(secret: &Secret) -> Result<Credentials> {
    ensure!(
        secret.immutable == Some(true),
        "credentials Secret is not immutable"
    );

    Ok(Credentials {
        token: secret_value(secret, "token")?.into(),
        certificate_pem: secret_value(secret, "tls.crt")?.into(),
        private_key_pem: secret_value(secret, "tls.key")?.into(),
    })
}
