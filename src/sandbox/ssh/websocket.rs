use futures_util::{SinkExt, StreamExt};
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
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
    peer: DuplexStream,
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
                        // russh dropped the stream. Let upload finish sending
                        // the buffered disconnect instead of cancelling it.
                        return std::future::pending().await;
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
