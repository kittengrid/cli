use futures_util::{Stream, StreamExt};
use tokio_tungstenite::tungstenite::{self, Message};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("SSH server identification timed out")]
    Timeout,
    #[error("Expected binary SSH data")]
    NonBinary,
    #[error("Failed to read SSH server identification")]
    Read,
    #[error("SSH server preamble too long")]
    PreambleTooLong,
    #[error("SSH server identification too long")]
    TooLong,
    #[error("Invalid SSH server identification")]
    Invalid,
    #[error("Connection closed before SSH server identification")]
    Closed,
}

// Diagnostic only. The SSH client must eventually consume the original bytes
// itself, including any key exchange packet following the identification.
pub(super) async fn read(
    socket: &mut (impl Stream<Item = Result<Message, tungstenite::Error>> + Unpin),
) -> Result<String, Error> {
    let mut line = Vec::new();
    let mut total = 0;
    while let Some(message) = socket.next().await {
        let bytes = match message {
            Ok(Message::Binary(bytes)) => bytes,
            Ok(Message::Ping(_) | Message::Pong(_)) => continue,
            Ok(Message::Close(_)) => break,
            Ok(_) => return Err(Error::NonBinary),
            Err(_) => return Err(Error::Read),
        };
        for byte in bytes {
            total += 1;
            if total > 4096 {
                return Err(Error::PreambleTooLong);
            }
            line.push(byte);
            if byte != b'\n' {
                continue;
            }
            // RFC 4253 allows non-SSH lines before the identification. Never print them.
            if !line.starts_with(b"SSH-") {
                line.clear();
                continue;
            }
            if line.len() > 255 {
                return Err(Error::TooLong);
            }
            let id = line.strip_suffix(b"\r\n").ok_or(Error::Invalid)?;
            let version = id.strip_prefix(b"SSH-2.0-").ok_or(Error::Invalid)?;
            if !version.first().is_some_and(u8::is_ascii_graphic)
                || !version.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
            {
                return Err(Error::Invalid);
            }
            return String::from_utf8(id.to_vec()).map_err(|_| Error::Invalid);
        }
    }
    Err(Error::Closed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;

    #[tokio::test]
    async fn assembles_fragments_and_ignores_preamble_control_frames_and_trailing_packets() {
        let mut messages = stream::iter([
            Ok(Message::binary(b"notice\r\nSS".to_vec())),
            Ok(Message::Ping(Default::default())),
            Ok(Message::binary(b"H-2.0-russh_0.65.4\r".to_vec())),
            Ok(Message::binary(b"\n\x00\xff".to_vec())),
        ]);
        assert_eq!(read(&mut messages).await.unwrap(), "SSH-2.0-russh_0.65.4");
    }

    #[tokio::test]
    async fn rejects_invalid_truncated_or_unsafe_identification_without_echoing_it() {
        for bytes in [
            b"SSH-2.0-\r\n".to_vec(),
            b"SSH-1.0-invalid\r\n".to_vec(),
            b"SSH-2.0-untrusted\x1b[2J\r\n".to_vec(),
            b"SSH-2.0-untrusted\n".to_vec(),
            b"SSH-2.0-untrusted".to_vec(),
            format!("SSH-2.0-{}\r\n", "x".repeat(246)).into_bytes(),
            vec![b'x'; 4097],
        ] {
            let error = read(&mut stream::iter([Ok(Message::binary(bytes))]))
                .await
                .unwrap_err();
            assert!(!error.to_string().contains("untrusted"));
        }
        assert!(
            read(&mut stream::iter([Ok(Message::text("SSH-2.0-text\r\n"))]))
                .await
                .is_err()
        );
    }
}
