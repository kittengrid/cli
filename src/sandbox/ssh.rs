mod banner;

use crate::api::{Client, sandboxes::Connection};
use log::info;
use reqwest::Url;
use ssh_key::{Algorithm, PrivateKey, PublicKey, getrandom::SysRng, rand_core::UnwrapErr};
use std::time::Duration;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::timeout;
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{
        self, client::IntoClientRequest, http::header::AUTHORIZATION, protocol::WebSocketConfig,
    },
};

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("Failed to generate SSH client key")]
    Key(#[from] ssh_key::Error),
    #[error(transparent)]
    Api(#[from] anyhow::Error),
    #[error("Invalid SSH connection response")]
    InvalidResponse,
    #[error("Invalid WSS endpoint")]
    InvalidEndpoint,
    #[error("SSH grant expired")]
    ExpiredGrant,
    #[error("Invalid SSH grant")]
    InvalidGrant,
    #[error("Invalid SSH host key")]
    InvalidHostKey,
    #[error("WSS handshake timed out")]
    HandshakeTimeout,
    #[error("WSS handshake rejected (HTTP {0})")]
    Rejected(u16),
    #[error("WSS handshake failed")]
    Handshake,
    #[error(transparent)]
    Banner(#[from] banner::Error),
    #[error("SSH authentication and shell are not yet implemented.")]
    NotImplemented,
}

pub(super) async fn run(client: &Client<'_>, sandbox_id: &str) -> Result<(), Error> {
    // Tungstenite traces serialized Authorization headers and raw SSH frames.
    // This command owns the process for the rest of the session.
    if log::max_level() == log::LevelFilter::Trace {
        log::set_max_level(log::LevelFilter::Debug);
    }
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)?;
    let public_key = key.public_key().to_openssh()?;
    let connection = client.connection(sandbox_id, &public_key).await?;
    let (endpoint, _host_key) = validate(&connection)?;
    let mut request = endpoint
        .as_str()
        .into_client_request()
        .map_err(|_| Error::InvalidEndpoint)?;
    let mut bearer =
        reqwest::header::HeaderValue::from_str(&format!("Bearer {}", connection.grant))
            .map_err(|_| Error::InvalidGrant)?;
    bearer.set_sensitive(true);
    request.headers_mut().insert(AUTHORIZATION, bearer);

    // One TLS handshake, no redirects or retries. Never display response bodies or headers.
    let config = WebSocketConfig::default()
        .max_frame_size(Some(64 * 1024))
        .max_message_size(Some(64 * 1024));
    let (mut socket, _) = timeout(
        Duration::from_secs(18),
        connect_async_with_config(request, Some(config), false),
    )
    .await
    .map_err(|_| Error::HandshakeTimeout)?
    .map_err(|error| match error {
        tungstenite::Error::Http(response) => Error::Rejected(response.status().as_u16()),
        _ => Error::Handshake,
    })?;
    info!("WebSocket connection established.");
    let identification = timeout(Duration::from_secs(5), banner::read(&mut socket)).await;
    let _ = timeout(Duration::from_secs(1), socket.close(None)).await;
    let identification = identification.map_err(|_| banner::Error::Timeout)??;
    info!("SSH server identification (unverified): {identification}");
    Err(Error::NotImplemented)
}

fn validate(connection: &Connection) -> Result<(Url, PublicKey), Error> {
    let endpoint = Url::parse(&connection.url).map_err(|_| Error::InvalidResponse)?;
    if endpoint.scheme() != "wss"
        || !endpoint.has_host()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || endpoint.path() != "/ssh"
    {
        return Err(Error::InvalidEndpoint);
    }
    let expiry = OffsetDateTime::parse(&connection.expires_at, &Rfc3339)
        .map_err(|_| Error::InvalidResponse)?;
    if expiry <= OffsetDateTime::now_utc() {
        return Err(Error::ExpiredGrant);
    }
    if connection.grant.len() != 43
        || !connection
            .grant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::InvalidGrant);
    }
    let pin =
        PublicKey::from_openssh(&connection.ssh_host_key).map_err(|_| Error::InvalidResponse)?;
    if pin.algorithm() != Algorithm::Ed25519 {
        return Err(Error::InvalidHostKey);
    }
    Ok((endpoint, pin))
}
