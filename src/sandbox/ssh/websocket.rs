use futures_util::{SinkExt, StreamExt};
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Expected binary SSH data")]
    NonBinary,
    #[error("SSH WebSocket transport failed")]
    Socket,
}

pub(super) async fn forward<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut WebSocketStream<S>,
    peer: impl AsyncRead + AsyncWrite + Unpin,
) -> Result<(), Error> {
    let (mut outgoing, mut incoming) = socket.split();
    let (mut reader, mut writer) = io::split(peer);
    // WebSocket boundaries have no significance to SSH. Await each write for
    // backpressure, while allowing the other direction to progress independently.
    let download = async {
        while let Some(message) = incoming.next().await {
            match message.map_err(|_| Error::Socket)? {
                Message::Binary(bytes) => {
                    if writer.write_all(&bytes).await.is_err() {
                        // Let a closing SSH client finish sending its buffered
                        // disconnect, but don't wait forever on a broken TCP peer.
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        return Err(Error::Socket);
                    }
                }
                Message::Ping(_) | Message::Pong(_) => continue,
                Message::Close(_) => break,
                _ => return Err(Error::NonBinary),
            }
        }
        Ok(())
    };
    let upload = async {
        let mut buf = [0; 16 * 1024];
        loop {
            let n = reader.read(&mut buf).await.map_err(|_| Error::Socket)?;
            if n == 0 {
                break;
            }
            outgoing
                .send(Message::binary(buf[..n].to_vec()))
                .await
                .map_err(|_| Error::Socket)?;
        }
        Ok(())
    };
    tokio::select! {
        result = download => result,
        result = upload => result,
    }
}
