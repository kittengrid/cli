mod exec;
mod handshake;
mod terminal;
mod websocket;

#[cfg(test)]
mod tests;

use crate::api::{
    Client,
    sandboxes::{Connection, ConnectionAuth},
};
use log::debug;
use reqwest::Url;
use ssh_key::{Algorithm, PrivateKey, PublicKey, getrandom::SysRng, rand_core::UnwrapErr};
use std::{
    process::ExitCode,
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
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
    Ssh(#[from] handshake::Error),
    #[error(transparent)]
    Terminal(#[from] terminal::Error),
}

pub(super) struct Timings {
    start: Instant,
    previous: Instant,
}

impl Timings {
    pub(super) fn new() -> Self {
        let start = Instant::now();
        Self {
            start,
            previous: start,
        }
    }

    // Only static labels: no endpoints, credentials, commands or terminal bytes.
    pub(super) fn mark(&mut self, stage: &'static str) {
        let now = Instant::now();
        debug!(
            "SSH timing: {stage}: +{} ms ({} ms total)",
            now.duration_since(self.previous).as_millis(),
            now.duration_since(self.start).as_millis()
        );
        self.previous = now;
    }
}

enum Action<'a> {
    Shell(terminal::Terminal),
    Exec(exec::Command<'a>),
}

pub(super) fn protect_session_logs() {
    // Tungstenite traces serialized Authorization headers and raw SSH frames.
    if log::max_level() == log::LevelFilter::Trace {
        log::set_max_level(log::LevelFilter::Debug);
    }
}

pub(super) async fn run(
    client: &Client<'_>,
    sandbox_id: &str,
    argv: Option<&[String]>,
    mut timings: Timings,
) -> Result<ExitCode, Error> {
    timings.mark("sandbox resolved");
    protect_session_logs();
    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();
    let action = match argv {
        None => Action::Shell(terminal::Terminal::open()?),
        Some(argv) => Action::Exec(exec::Command {
            argv,
            stdin: Box::new(std::io::stdin()),
            stdout: &mut stdout,
            stderr: &mut stderr,
        }),
    };
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)?;
    let public_key = key.public_key().to_openssh()?;
    timings.mark("local setup and ephemeral key generation");
    let connection = client
        .connection(sandbox_id, ConnectionAuth::PublicKey(&public_key))
        .await?;
    let grant = validate(connection)?;
    timings.mark("connection grant obtained and validated");
    let (socket, host_key) = grant.connect().await?;
    timings.mark("WSS established (including relay admission)");
    let status = handshake::run(socket, host_key, key, action, timings).await?;
    Ok(ExitCode::from(status))
}

pub(super) struct Grant {
    endpoint: Url,
    bearer: String,
    pub(super) host_key: PublicKey,
    pub(super) expires_at: OffsetDateTime,
}

impl Grant {
    async fn connect(
        self,
    ) -> Result<(WebSocketStream<MaybeTlsStream<TcpStream>>, PublicKey), Error> {
        let mut request = self
            .endpoint
            .as_str()
            .into_client_request()
            .map_err(|_| Error::InvalidEndpoint)?;
        let mut bearer = reqwest::header::HeaderValue::from_str(&format!("Bearer {}", self.bearer))
            .map_err(|_| Error::InvalidGrant)?;
        bearer.set_sensitive(true);
        request.headers_mut().insert(AUTHORIZATION, bearer);

        // One TLS handshake, no redirects or retries. Never display response bodies or headers.
        let config = WebSocketConfig::default()
            .max_frame_size(Some(64 * 1024))
            .max_message_size(Some(64 * 1024));
        let (socket, _) = timeout(
            Duration::from_secs(18),
            // Disable Nagle (TCP_NODELAY) for small SSH packets and keystrokes.
            connect_async_with_config(request, Some(config), true),
        )
        .await
        .map_err(|_| Error::HandshakeTimeout)?
        .map_err(|error| match error {
            tungstenite::Error::Http(response) => Error::Rejected(response.status().as_u16()),
            _ => Error::Handshake,
        })?;
        Ok((socket, self.host_key))
    }

    pub(super) async fn proxy(self, peer: TcpStream) -> anyhow::Result<()> {
        let (mut socket, _) = self.connect().await?;
        let result = websocket::forward(&mut socket, peer).await;
        let _ = timeout(
            Duration::from_secs(1),
            futures_util::SinkExt::close(&mut socket),
        )
        .await;
        Ok(result?)
    }
}

pub(super) fn validate(connection: Connection) -> Result<Grant, Error> {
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
    Ok(Grant {
        endpoint,
        bearer: connection.grant,
        host_key: pin,
        expires_at: expiry,
    })
}
