use super::websocket;
use futures_util::StreamExt;
use log::info;
use russh::{Disconnect, Preferred, client, keys::PublicKeyOrCertificate};
use ssh_key::{Algorithm, PublicKey};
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
    #[error("SSH key exchange timed out")]
    Timeout,
    #[error("SSH key exchange failed")]
    Exchange,
    #[error("SSH disconnect failed")]
    Disconnect,
    #[error(transparent)]
    Transport(#[from] websocket::Error),
}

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

async fn exchange(stream: io::DuplexStream, pin: PublicKey) -> Result<(), Error> {
    let config = client::Config {
        preferred: Preferred {
            key: Cow::Borrowed(&[Algorithm::Ed25519]),
            ..Default::default()
        },
        ..Default::default()
    };
    let session = client::connect_stream(config.into(), stream, PinnedHost(pin))
        .await
        .map_err(|err| match err {
            russh::Error::UnknownKey => Error::HostKeyMismatch,
            _ => Error::Exchange,
        })?;
    info!("SSH server host key verified.");
    info!("SSH key exchange completed.");

    // No user authentication yet. Wait for russh to flush SSH_MSG_DISCONNECT.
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

pub(super) async fn probe<S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: WebSocketStream<S>,
    pin: PublicKey,
) -> Result<(), Error> {
    let (stream, peer) = io::duplex(64 * 1024);
    // Keep both futures scoped to this probe. Dropping the bridge on timeout
    // closes the peer even if russh has already started its session task.
    let result = timeout(Duration::from_secs(12), async {
        let (ssh, transport) =
            tokio::join!(exchange(stream, pin), websocket::forward(&mut socket, peer));
        transport?;
        ssh
    })
    .await;
    if matches!(result, Ok(Ok(()))) {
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
    let _ = timeout(Duration::from_secs(1), socket.close(None)).await;
    result.map_err(|_| Error::Timeout)?
}
