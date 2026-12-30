mod api;
mod config;

use anyhow::Result;
use clap::Parser;
use config::{Cli, Command};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let (config, command) = Cli::parse().load()?;
    kittengrid_core::initialize_logger(&config.log_level);
    let auth = config.credentials();
    match command {
        Command::Login(options) => kittengrid_core::login(&auth, &options).await?,
        Command::Logout => {
            if auth.logout().await? {
                println!("Logged out of Kittengrid CLI. API keys are unaffected.");
            } else {
                println!("No saved CLI OAuth login. API keys are unaffected.");
            }
        }
        Command::Whoami { json } => {
            let identity = api::Client::new(auth)?.me().await?;
            if json {
                println!("{}", serde_json::to_string(&identity)?);
            } else {
                print_identity(identity);
            }
        }
    }
    Ok(())
}

fn print_identity(identity: api::Identity) {
    // Never print control sequences supplied through account/profile fields.
    let text = |s: &str| s.replace(char::is_control, "");
    if let Some(user) = identity.user {
        println!("Authentication: OAuth");
        println!("User: {}", text(&user.nickname));
        if let Some(email) = user.email {
            println!("Email: {}", text(&email));
        }
    } else {
        println!("Authentication: API key");
    }
    let name = identity.organization.name.as_deref().unwrap_or("(unnamed)");
    println!("Organization: {}", text(name));
}
