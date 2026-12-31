use super::{handshake, websocket};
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
}

fn key() -> PrivateKey {
    PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap()
}

async fn probe(correct_pin: bool, authorized: bool) -> Result<(), handshake::Error> {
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
            handshake::probe(client, pin, identity),
            async {
                let result = websocket::forward(&mut relay, peer).await;
                let _ = relay.close(None).await;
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

#[tokio::test]
async fn authenticates_as_root_with_the_authorized_ephemeral_key() {
    probe(true, true).await.unwrap();
}

#[tokio::test]
async fn rejects_an_unregistered_ephemeral_key() {
    assert!(matches!(
        probe(true, false).await,
        Err(handshake::Error::Rejected)
    ));
}

#[tokio::test]
async fn rejects_another_ed25519_host_before_authentication() {
    assert!(matches!(
        probe(false, true).await,
        Err(handshake::Error::HostKeyMismatch)
    ));
}

#[tokio::test(start_paused = true)]
async fn stalled_key_exchange_times_out_and_closes_the_socket() {
    let (client, mut relay) = sockets().await;
    let result = handshake::probe(client, key().public_key().clone(), key()).await;
    assert!(matches!(result, Err(handshake::Error::Timeout)));
    assert!(matches!(relay.next().await, Some(Ok(Message::Binary(_)))));
    assert!(matches!(relay.next().await, Some(Ok(Message::Close(_)))));
}

#[tokio::test]
async fn rejects_text_without_displaying_peer_data() {
    let (client, mut relay) = sockets().await;
    relay.send(Message::text("untrusted")).await.unwrap();
    let result = handshake::probe(client, key().public_key().clone(), key()).await;
    assert!(matches!(
        result,
        Err(handshake::Error::Transport(websocket::Error::NonBinary))
    ));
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
