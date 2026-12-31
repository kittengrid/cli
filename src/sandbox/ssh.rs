use crate::api::{Client, sandboxes::Connection};
use anyhow::{Result, bail, ensure};
use reqwest::Url;
use ssh_key::{Algorithm, PrivateKey, PublicKey, getrandom::SysRng, rand_core::UnwrapErr};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub(super) async fn run(client: &Client<'_>, sandbox_id: &str) -> Result<()> {
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)?;
    let public_key = key.public_key().to_openssh()?;
    let connection = client.connection(sandbox_id, &public_key).await?;
    let (_endpoint, _host_key) = validate(&connection)?;
    // Until the WSS bridge is available, discard the grant and key on exit.
    bail!("Connection authorized. SSH transport is not yet implemented.")
}

fn validate(connection: &Connection) -> Result<(Url, PublicKey)> {
    let invalid = || anyhow::anyhow!("Invalid SSH connection response");
    let endpoint = Url::parse(&connection.url).map_err(|_| invalid())?;
    ensure!(
        endpoint.scheme() == "wss"
            && endpoint.has_host()
            && endpoint.username().is_empty()
            && endpoint.password().is_none()
            && endpoint.query().is_none()
            && endpoint.fragment().is_none()
            && endpoint.path() == "/ssh",
        "Invalid WSS endpoint"
    );
    let expiry = OffsetDateTime::parse(&connection.expires_at, &Rfc3339).map_err(|_| invalid())?;
    ensure!(expiry > OffsetDateTime::now_utc(), "SSH grant expired");
    ensure!(
        connection.grant.len() == 43
            && connection
                .grant
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "Invalid SSH grant"
    );
    let pin = PublicKey::from_openssh(&connection.ssh_host_key).map_err(|_| invalid())?;
    ensure!(
        pin.algorithm() == Algorithm::Ed25519,
        "Invalid SSH host key"
    );
    Ok((endpoint, pin))
}
