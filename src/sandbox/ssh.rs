use crate::api::{Client, sandboxes::Connection};
use anyhow::{Result, bail, ensure};
use reqwest::Url;
use ssh_key::{Algorithm, PrivateKey, PublicKey, getrandom::SysRng, rand_core::UnwrapErr};
use std::time::Duration;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::timeout;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Error, client::IntoClientRequest, http::header::AUTHORIZATION},
};

pub(super) async fn run(client: &Client<'_>, sandbox_id: &str) -> Result<()> {
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)?;
    let public_key = key.public_key().to_openssh()?;
    let connection = client.connection(sandbox_id, &public_key).await?;
    let (endpoint, _host_key) = validate(&connection)?;
    let mut request = endpoint
        .as_str()
        .into_client_request()
        .map_err(|_| anyhow::anyhow!("Invalid WSS endpoint"))?;
    let mut bearer =
        reqwest::header::HeaderValue::from_str(&format!("Bearer {}", connection.grant))?;
    bearer.set_sensitive(true);
    request.headers_mut().insert(AUTHORIZATION, bearer);

    // One TLS handshake, no redirects or retries. Never display response bodies or headers.
    let (mut socket, _) = timeout(Duration::from_secs(18), connect_async(request))
        .await
        .map_err(|_| anyhow::anyhow!("WSS handshake timed out"))?
        .map_err(|error| match error {
            Error::Http(response) => anyhow::anyhow!(
                "WSS handshake rejected (HTTP {})",
                response.status().as_u16()
            ),
            _ => anyhow::anyhow!("WSS handshake failed"),
        })?;
    let _ = timeout(Duration::from_secs(1), socket.close(None)).await;
    bail!("WSS connection established. SSH session transport is not yet implemented.")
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
