mod api;
mod config;
mod dev;
mod sandbox;

use anyhow::Result;
use clap::Parser;
use config::{Cli, Command, KittenCommand};
use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<ExitCode> {
    let (config, command) = Cli::parse().load()?;
    kittengrid_core::initialize_logger(&config.log_level);
    let auth = config.credentials();
    match command {
        Command::Login(options) => kittengrid_core::login(&auth, &options).await?,
        Command::Dev(options) => options.run(auth).await?,
        Command::Logout => {
            if auth.logout().await? {
                println!("Logged out of Kittengrid CLI. API keys are unaffected.");
            } else {
                println!("No saved CLI OAuth login. API keys are unaffected.");
            }
        }
        Command::Kitten(KittenCommand::List { json }) => {
            let kittens = api::Client::new(auth)?.kittens().await?;
            if json {
                println!("{}", serde_json::to_string(&kittens)?);
            } else {
                print_kittens(&kittens);
            }
        }
        Command::Sandbox(options) => return options.run(api::Client::new(auth)?).await,
        Command::Whoami { json } => {
            let identity = api::Client::new(auth)?.me().await?;
            if json {
                println!("{}", serde_json::to_string(&identity)?);
            } else {
                print_identity(identity);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn print_kittens(kittens: &[api::Kitten]) {
    if kittens.is_empty() {
        println!("No kittens found.");
        return;
    }
    let width = kittens
        .iter()
        .map(|kitten| kitten.name.len())
        .fold(4, usize::max);
    println!("{:<12}  {:<width$}  {:<12}  STATUS", "ID", "NAME", "SCOPE");
    for kitten in kittens {
        let status = if kitten.online { "online" } else { "offline" };
        println!(
            "{:<12}  {:<width$}  {:<12}  {status}",
            kitten.kitten_id, kitten.name, kitten.scope
        );
    }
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
