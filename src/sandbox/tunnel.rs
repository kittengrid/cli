use super::ssh;
use crate::api::{
    Client,
    sandboxes::{ConnectionAuth, Sandboxes},
};
use anyhow::{Context, Result, ensure};
use clap::{Args, ValueEnum};
use ssh_key::HashAlg;
use std::{net::Ipv4Addr, num::NonZeroU16};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;

#[derive(Clone, Copy, ValueEnum)]
enum Transport {
    Auto,
    Relay,
}

#[derive(Args)]
pub(super) struct Options {
    /// Public ID from `kittengrid sandbox list` in the selected scope.
    #[arg(value_parser = super::parse_id)]
    sandbox_id: String,
    /// Transport to use. Auto currently selects the WSS relay.
    #[arg(long, value_enum, default_value_t = Transport::Auto)]
    transport: Transport,
    /// Requested loopback port (default: automatically assigned).
    #[arg(long)]
    port: Option<NonZeroU16>,
}

impl Options {
    pub(super) async fn run(self, client: &Client<'_>, api: &Sandboxes<'_>) -> Result<()> {
        ssh::protect_session_logs();
        let sandbox = api.by_id(&self.sandbox_id).await?;
        let authorize = async || -> Result<ssh::Grant> {
            let response = client
                .connection(&sandbox.id, ConnectionAuth::LinkedKeys)
                .await?;
            Ok(ssh::validate(response)?)
        };
        let mut grant = authorize().await?;
        let port = self.port.map_or(0, NonZeroU16::get);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .with_context(|| format!("Cannot bind SSH tunnel to 127.0.0.1:{port}"))?;
        let address = listener.local_addr()?;
        let transport = match self.transport {
            Transport::Auto | Transport::Relay => "relay (WSS)",
        };
        println!("Sandbox: {} ({})", sandbox.name, sandbox.id);
        println!("Transport: {transport}");
        println!("Listening: {address}");
        println!("Host key: {}", grant.host_key.fingerprint(HashAlg::Sha256));
        println!("Verify this fingerprint in your SSH client before accepting the host key.");
        println!("ssh -p {} root@127.0.0.1", address.port());
        println!("Waiting for one connection. Press Ctrl+C to cancel.");

        let (peer, _) = listener.accept().await?;
        drop(listener);
        peer.set_nodelay(true)?;
        // Leave time for relay admission. Never replay a failed WSS handshake.
        if grant.expires_at <= OffsetDateTime::now_utc() + Duration::seconds(5) {
            let fresh = authorize().await?;
            ensure!(
                fresh.host_key.key_data() == grant.host_key.key_data(),
                "Sandbox SSH host key changed. Restart the tunnel to verify the new fingerprint."
            );
            grant = fresh;
        }
        grant.proxy(peer).await
    }
}
