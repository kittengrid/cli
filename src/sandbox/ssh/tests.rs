use super::{Action, Timings, exec, handshake, terminal, websocket};
use futures_util::{SinkExt, StreamExt};
use russh::server::{self, Auth, PublicKeyOffer, VerifiedPublicKey};
use ssh_key::{Algorithm, PrivateKey, getrandom::SysRng, rand_core::UnwrapErr};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt, DuplexStream},
    time::timeout,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::Role},
};

type Socket = WebSocketStream<DuplexStream>;

async fn sockets() -> (Socket, Socket) {
    let (a, b) = io::duplex(1024);
    (
        WebSocketStream::from_raw_socket(a, Role::Client, None).await,
        WebSocketStream::from_raw_socket(b, Role::Server, None).await,
    )
}

struct Server {
    authorized: ssh_key::PublicKey,
    attempted: Arc<AtomicBool>,
    verified: Arc<AtomicBool>,
    channel: Option<russh::Channel<server::Msg>>,
    early_exit: bool,
    pty: bool,
}

impl server::Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        self.attempted.store(true, Ordering::SeqCst);
        Ok(Auth::reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.attempted.store(true, Ordering::SeqCst);
        Ok(
            if user == "root" && offer.public_key.key_data() == self.authorized.key_data() {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.attempted.store(true, Ordering::SeqCst);
        assert_eq!(user, "root");
        assert_eq!(key.public_key.key_data(), self.authorized.key_data());
        self.verified.store(true, Ordering::SeqCst);
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        assert!(self.verified.load(Ordering::SeqCst));
        assert!(self.channel.replace(channel).is_none());
        reply.accept().await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        id: russh::ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        assert!(!term.is_empty());
        assert_eq!((cols, rows), (92, 31));
        self.pty = true;
        session.channel_success(id)
    }

    async fn shell_request(
        &mut self,
        id: russh::ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        assert!(self.pty);
        session.channel_success(id)?;
        session.data(id, b"$ ".to_vec())
    }

    async fn window_change_request(
        &mut self,
        id: russh::ChannelId,
        cols: u32,
        rows: u32,
        _: u32,
        _: u32,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        assert!(self.pty);
        if (cols, rows) == (120, 45) {
            session.data(id, b"resized".to_vec())?;
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: russh::ChannelId,
        command: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        match command {
            b"'echo-input'" | b"'first-byte'" => {
                session.channel_success(id)?;
                // Like Microsandbox, consume input via data/channel_eof only,
                // not the duplicate bounded Channel message queue.
                self.channel.take();
                self.early_exit = command == b"'first-byte'";
                return Ok(());
            }
            b"'uname' '-a'" => {
                session.channel_success(id)?;
                session.data(id, b"Linux fixture\n".to_vec())?;
                session.exit_status_request(id, 0)?;
            }
            b"'fixture' 'a b' 'it'\\''s' '' '$(id)'" => {
                session.channel_success(id)?;
                session.data(id, vec![0, 255])?;
                session.extended_data(id, 1, b"warning".to_vec())?;
                session.exit_status_request(id, 23)?;
                session.data(id, b"tail".to_vec())?;
            }
            b"'missing'" => session.channel_success(id)?,
            b"'denied'" => session.channel_failure(id)?,
            _ => panic!("unexpected command"),
        }
        session.eof(id)?;
        session.close(id)?;
        Ok(())
    }

    async fn data(
        &mut self,
        id: russh::ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.pty {
            match data {
                b"\x03" => return session.data(id, b"^C".to_vec()),
                b"\x04" => session.exit_status_request(id, 17)?,
                b"!" => (), // abrupt channel close without an exit status
                _ => panic!("unexpected terminal input"),
            }
            return session.close(id);
        }
        session.data(id, data.to_vec())?;
        if self.early_exit {
            self.channel_eof(id, session).await?;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        id: russh::ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.channel.is_none() {
            session.extended_data(id, 1, b"done".to_vec())?;
            session.exit_status_request(id, 23)?;
            session.eof(id)?;
            session.close(id)?;
        }
        Ok(())
    }
}

fn key() -> PrivateKey {
    PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap()
}

async fn probe(
    correct_pin: bool,
    authorized: bool,
    action: Action<'_>,
) -> Result<u8, handshake::Error> {
    let host = key();
    let mut pin = if correct_pin {
        host.public_key().clone()
    } else {
        key().public_key().clone()
    };
    pin.set_comment("fixture");
    let config = server::Config {
        keys: vec![host],
        auth_rejection_time: Duration::ZERO,
        ..Default::default()
    };
    let attempted = Arc::new(AtomicBool::new(false));
    let verified = Arc::new(AtomicBool::new(false));
    let identity = key();
    let handler = Server {
        authorized: if authorized {
            identity.public_key().clone()
        } else {
            key().public_key().clone()
        },
        attempted: attempted.clone(),
        verified: verified.clone(),
        channel: None,
        early_exit: false,
        pty: false,
    };
    let (client, mut relay) = sockets().await;
    let (stream, peer) = io::duplex(4096);
    let server = async {
        server::run_stream(config.into(), stream, handler)
            .await
            .unwrap()
            .await
    };
    let (result, transport, server_result) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            handshake::run(client, pin, identity, action, Timings::new()),
            async {
                let result = websocket::forward(&mut relay, peer).await;
                let _ = relay.close(None).await;
                if correct_pin {
                    assert!(matches!(relay.next().await, Some(Ok(Message::Close(_)))));
                }
                result
            },
            server
        )
    })
    .await
    .unwrap();
    assert_eq!(attempted.load(Ordering::SeqCst), correct_pin);
    assert_eq!(verified.load(Ordering::SeqCst), correct_pin && authorized);
    if correct_pin {
        transport.unwrap();
        server_result.unwrap();
    }
    result
}

mod shell;

fn unused_shell() -> Action<'static> {
    shell::fixture().0
}

#[tokio::test]
async fn rejects_an_unregistered_ephemeral_key() {
    assert!(matches!(
        probe(true, false, unused_shell()).await,
        Err(handshake::Error::Rejected)
    ));
}

#[tokio::test]
async fn rejects_another_ed25519_host_before_authentication() {
    assert!(matches!(
        probe(false, true, unused_shell()).await,
        Err(handshake::Error::HostKeyMismatch)
    ));
}

#[tokio::test]
async fn executes_literal_arguments_and_drains_both_streams_until_close() {
    for (argv, expected, out, err) in [
        (vec!["uname", "-a"], 0, &b"Linux fixture\n"[..], &b""[..]),
        (
            vec!["fixture", "a b", "it's", "", "$(id)"],
            23,
            &b"\0\xfftail"[..],
            &b"warning"[..],
        ),
    ] {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let argv = argv.into_iter().map(String::from).collect::<Vec<_>>();
        let command = exec::Command {
            argv: &argv,
            stdin: Box::new(std::io::empty()),
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        assert_eq!(
            probe(true, true, Action::Exec(command)).await.unwrap(),
            expected
        );
        assert_eq!(stdout, out);
        assert_eq!(stderr, err);
    }
}

#[tokio::test]
async fn streams_binary_input_and_drains_output_after_eof() {
    for input in [
        Vec::new(),
        (0..=255u8).cycle().take(3 * 1024 * 1024 + 7).collect(),
    ] {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let command = exec::Command {
            argv: &["echo-input".into()],
            stdin: Box::new(std::io::Cursor::new(input.clone())),
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        assert_eq!(probe(true, true, Action::Exec(command)).await.unwrap(), 23);
        assert_eq!(stdout.len(), input.len());
        assert_eq!(stdout, input);
        assert_eq!(stderr, b"done");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn remote_exit_does_not_wait_for_local_stdin_to_close() {
    use std::{io::Write, os::unix::net::UnixStream};
    let (reader, mut writer) = UnixStream::pair().unwrap();
    writer.write_all(b"x").unwrap();
    let mut stdout = Vec::new();
    let command = exec::Command {
        argv: &["first-byte".into()],
        stdin: Box::new(reader),
        stdout: &mut stdout,
        stderr: &mut io::sink(),
    };
    assert_eq!(probe(true, true, Action::Exec(command)).await.unwrap(), 23);
    assert_eq!(stdout, b"x");
    drop(writer);
}

#[tokio::test]
async fn rejected_or_incomplete_execution_is_not_success() {
    for name in ["missing", "denied"] {
        let argv = [name.to_string()];
        let command = exec::Command {
            argv: &argv,
            stdin: Box::new(std::io::empty()),
            stdout: &mut io::sink(),
            stderr: &mut io::sink(),
        };
        let result = probe(true, true, Action::Exec(command)).await;
        assert!(matches!(
            result,
            Err(handshake::Error::Command(
                exec::Error::MissingStatus | exec::Error::Rejected
            ))
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_key_exchange_times_out_and_closes_the_socket() {
    let (client, mut relay) = sockets().await;
    let result = handshake::run(
        client,
        key().public_key().clone(),
        key(),
        unused_shell(),
        Timings::new(),
    )
    .await;
    assert!(matches!(result, Err(handshake::Error::Timeout)));
    assert!(matches!(relay.next().await, Some(Ok(Message::Binary(_)))));
    assert!(matches!(relay.next().await, Some(Ok(Message::Close(_)))));
}

#[tokio::test]
async fn rejects_text_without_displaying_peer_data() {
    let (client, mut relay) = sockets().await;
    relay.send(Message::text("untrusted")).await.unwrap();
    let result = handshake::run(
        client,
        key().public_key().clone(),
        key(),
        unused_shell(),
        Timings::new(),
    )
    .await;
    assert!(matches!(
        result,
        Err(handshake::Error::Transport(websocket::Error::NonBinary))
    ));
}

#[tokio::test]
async fn tcp_bridge_preserves_binary_data_and_closes_on_relay_disconnect() {
    use tokio::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut local = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    let (mut client, mut relay) = sockets().await;
    let data: Vec<u8> = (0..=255).cycle().take(128 * 1024 + 7).collect();
    let ssh_side = async {
        local.write_all(&data).await.unwrap();
        let mut reply = Vec::new();
        local.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, data);
    };
    let relay_side = async {
        let mut bytes = Vec::new();
        while bytes.len() < data.len() {
            let Message::Binary(chunk) = relay.next().await.unwrap().unwrap() else {
                panic!("expected binary")
            };
            bytes.extend_from_slice(&chunk);
        }
        assert_eq!(bytes, data);
        for chunk in bytes.chunks(8192) {
            relay.send(Message::binary(chunk.to_vec())).await.unwrap();
        }
        relay.close(None).await.unwrap();
    };
    timeout(Duration::from_secs(5), async {
        let (transport, (), ()) =
            tokio::join!(websocket::forward(&mut client, peer), ssh_side, relay_side);
        transport.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn adapter_preserves_fragmented_banner_and_binary_packets_under_backpressure() {
    let (mut client, mut relay) = sockets().await;
    let (mut ssh, peer) = io::duplex(32);
    let data: Vec<u8> = (0..=255).cycle().take(128 * 1024 + 7).collect();
    let ssh_side = async {
        let mut bytes = vec![0; 14 + data.len()];
        ssh.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..14], b"SSH-2.0-test\r\n");
        assert_eq!(&bytes[14..], data);
        ssh.write_all(&data).await.unwrap();
        ssh.shutdown().await.unwrap();
    };
    let relay_side = async {
        relay.send(Message::binary(b"SS".to_vec())).await.unwrap();
        relay.send(Message::Ping(Default::default())).await.unwrap();
        relay
            .send(Message::binary(
                [&b"H-2.0-test\r\n"[..], &data[..7]].concat(),
            ))
            .await
            .unwrap();
        for chunk in data[7..].chunks(8192) {
            relay.send(Message::binary(chunk.to_vec())).await.unwrap();
        }
        let mut bytes = Vec::new();
        while bytes.len() < data.len() {
            match relay.next().await.unwrap().unwrap() {
                Message::Binary(chunk) => bytes.extend_from_slice(&chunk),
                Message::Pong(_) => (),
                _ => panic!("unexpected message"),
            }
        }
        assert_eq!(bytes, data);
    };
    timeout(Duration::from_secs(5), async {
        let (transport, (), ()) =
            tokio::join!(websocket::forward(&mut client, peer), ssh_side, relay_side);
        transport.unwrap();
    })
    .await
    .unwrap();
}
