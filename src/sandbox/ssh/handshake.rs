use super::{Action, Timings, exec, terminal, websocket};
use futures_util::{SinkExt, StreamExt};
use russh::{
    Disconnect, Preferred, client,
    keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate},
};
use ssh_key::{Algorithm, PrivateKey, PublicKey};
use std::{borrow::Cow, time::Duration};
use tokio::{
    io::{self, AsyncRead, AsyncWrite},
    time::timeout,
};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("SSH server host key does not match the sandbox host key")]
    HostKeyMismatch,
    #[error("SSH session establishment timed out")]
    Timeout,
    #[error("SSH key exchange failed")]
    Exchange,
    #[error("SSH public-key authentication rejected for root")]
    Rejected,
    #[error("SSH authentication failed")]
    Authentication,
    #[error("Failed to open SSH session channel")]
    Channel,
    #[error(transparent)]
    Command(#[from] exec::Error),
    #[error(transparent)]
    Terminal(#[from] terminal::Error),
    #[error("SSH disconnect failed")]
    Disconnect,
    #[error(transparent)]
    Transport(#[from] websocket::Error),
}

// russh flushes outgoing packets before it reads again. Keep enough room
// in the transport for a full receive window plus SSH framing so concurrent
// uploads and downloads cannot both stall waiting for the other side to read.
const WINDOW: u32 = 256 * 1024;

struct PinnedHost(PublicKey);

impl client::Handler for PinnedHost {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        presented: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Compare the key material, not the optional OpenSSH comment. A
        // certificate is not a substitute for the raw key pinned by Rails.
        match presented {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                Ok(key.key_data() == self.0.key_data())
            }
            PublicKeyOrCertificate::Certificate(_) => Ok(false),
        }
    }
}

async fn authenticate(
    stream: io::DuplexStream,
    pin: PublicKey,
    identity: PrivateKey,
    timings: &mut Timings,
) -> Result<client::Handle<PinnedHost>, Error> {
    let config = client::Config {
        window_size: WINDOW,
        preferred: Preferred {
            key: Cow::Borrowed(&[Algorithm::Ed25519]),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut session = client::connect_stream(config.into(), stream, PinnedHost(pin))
        .await
        .map_err(|err| match err {
            russh::Error::UnknownKey => Error::HostKeyMismatch,
            _ => Error::Exchange,
        })?;
    timings.mark("key exchange and host verification");

    // Only offer the ephemeral key registered for this grant, after host verification.
    let key = PrivateKeyWithHashAlg::new(identity.into(), None);
    let auth = session
        .authenticate_publickey("root", key)
        .await
        .map_err(|_| Error::Authentication)?;
    if !auth.success() {
        let _ = disconnect(session).await;
        return Err(Error::Rejected);
    }
    timings.mark("public-key authentication");
    Ok(session)
}

async fn disconnect(session: client::Handle<PinnedHost>) -> Result<(), Error> {
    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .map_err(|_| Error::Disconnect)?;
    // russh reports a locally initiated disconnect as Error::Disconnect.
    match session.await {
        Ok(()) | Err(russh::Error::Disconnect) => Ok(()),
        Err(_) => Err(Error::Disconnect),
    }
}

async fn session(
    stream: io::DuplexStream,
    pin: PublicKey,
    identity: PrivateKey,
    action: Action<'_>,
    mut timings: Timings,
) -> Result<u8, Error> {
    // Bound establishment, not the lifetime of a running command.
    let session = timeout(
        Duration::from_secs(12),
        authenticate(stream, pin, identity, &mut timings),
    )
    .await
    .map_err(|_| Error::Timeout)??;
    let channel = timeout(Duration::from_secs(12), session.channel_open_session())
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Channel)?;
    timings.mark("session channel opened");
    let result = match action {
        Action::Exec(command) => command.run(channel, timings).await.map_err(Error::from),
        Action::Shell(terminal) => terminal.run(channel, timings).await.map_err(Error::from),
    };
    let closed = timeout(Duration::from_secs(2), disconnect(session)).await;
    let status = result?;
    closed.map_err(|_| Error::Disconnect)??;
    Ok(status)
}

pub(super) async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: WebSocketStream<S>,
    pin: PublicKey,
    identity: PrivateKey,
    action: Action<'_>,
    timings: Timings,
) -> Result<u8, Error> {
    let (stream, peer) = io::duplex(2 * WINDOW as usize);
    // A timed-out SSH task can still own the other end of the pipe. Bound
    // the final drain so it cannot keep the WebSocket alive indefinitely.
    let (result, transport) = {
        let ssh = session(stream, pin, identity, action, timings);
        let bridge = websocket::forward(&mut socket, peer);
        tokio::pin!(ssh, bridge);
        tokio::select! {
            result = &mut ssh => {
                let drain = timeout(Duration::from_secs(1), bridge).await;
                (result, drain.unwrap_or(Err(websocket::Error::Socket)))
            }
            transport = &mut bridge => (ssh.await, transport),
        }
    };
    if matches!(
        result,
        Ok(_) | Err(Error::Rejected | Error::Command(_) | Error::Terminal(_))
    ) {
        // Let the server consume SSH_MSG_DISCONNECT before closing the relay.
        // It can still be sending encrypted extensions after key exchange.
        let _ = timeout(Duration::from_secs(1), async {
            while let Some(Ok(message)) = socket.next().await {
                if matches!(message, Message::Close(_)) {
                    break;
                }
            }
        })
        .await;
    }
    // Sink close also flushes the automatic reply to a peer-initiated close.
    let _ = timeout(Duration::from_secs(1), SinkExt::close(&mut socket)).await;
    match result {
        Err(Error::Timeout | Error::HostKeyMismatch) => result,
        _ => {
            transport?;
            result
        }
    }
}
