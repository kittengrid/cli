use super::ssh;
use crate::api::{
    Client,
    sandboxes::{ConnectionAuth, Sandboxes},
};
use anyhow::Result;
use clap::{Args, ValueEnum};
use ssh_key::HashAlg;
use std::num::NonZeroU16;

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
        let sandbox = api.by_id(&self.sandbox_id).await?;
        let connection = client
            .connection(&sandbox.id, ConnectionAuth::LinkedKeys)
            .await?;
        let (_, host_key) = ssh::validate(&connection)?;
        let transport = match self.transport {
            Transport::Auto | Transport::Relay => "relay (WSS)",
        };
        println!("Sandbox: {} ({})", sandbox.name, sandbox.id);
        println!("Transport: {transport}");
        if let Some(port) = self.port {
            println!("Requested port: {port}");
        }
        println!("Host key: {}", host_key.fingerprint(HashAlg::Sha256));
        println!("Tunnel authorized. No local listener started.");
        Ok(())
    }
}
