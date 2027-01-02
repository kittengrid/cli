use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use kittengrid_core::{AuthConfig, LoginOptions};
use serde::Deserialize;
use std::{fs, io, path::PathBuf};

const DEFAULT_API_URL: &str = "https://app.kittengrid.com";

#[derive(Parser)]
#[command(
    name = "kittengrid",
    about,
    version = option_env!("KITTENGRID_CLI_VERSION").unwrap_or(env!("CARGO_PKG_VERSION")),
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Read YAML settings (for dev, selects the project service file instead).
    #[arg(short, long, global = true, env = "KITTENGRID_CONFIG_PATH")]
    config: Option<PathBuf>,
    /// Override the CLI's per-user config.yaml.
    #[arg(long, global = true, env = "KITTENGRID_GLOBAL_CONFIG")]
    global_config: Option<PathBuf>,
    /// Ignore the per-user configuration file.
    #[arg(long, global = true)]
    no_global_config: bool,
    /// Disable saved credentials (for example, in CI).
    #[arg(long, global = true)]
    no_auth_file: bool,
    #[command(flatten)]
    settings: Settings,
}

#[derive(Subcommand)]
pub enum Command {
    /// Authorize the CLI with your Kittengrid account.
    Login(LoginOptions),
    /// Publish local services through a development environment.
    Dev(Box<crate::dev::Options>),
    /// Revoke and remove the saved CLI OAuth login. API keys are unaffected.
    Logout,
    /// Discover Kittengrid execution nodes.
    #[command(subcommand)]
    Kitten(KittenCommand),
    /// Manage your development machines, projectless by default (OAuth only).
    Sandbox(crate::sandbox::Options),
    /// Show the authenticated user and organization.
    Whoami {
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum KittenCommand {
    /// List visible kittens and their heartbeat status, including offline nodes.
    List {
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

// No Debug: settings may contain an API key.
#[derive(Args, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// Kittengrid server origin (default: https://app.kittengrid.com).
    #[arg(
        long,
        global = true,
        env = "KITTENGRID_API_URL",
        hide_env_values = true
    )]
    api_url: Option<String>,
    /// Organization API key. Prefer KITTENGRID_API_KEY to command-line arguments.
    #[arg(
        long,
        global = true,
        env = "KITTENGRID_API_KEY",
        hide_env_values = true
    )]
    api_key: Option<String>,
    /// Private authentication JSON (default: the CLI's per-user authn.json).
    #[arg(long, global = true, env = "KITTENGRID_AUTH_FILE")]
    auth_file: Option<PathBuf>,
    #[arg(short, long, global = true, env = "KITTENGRID_LOG_LEVEL")]
    log_level: Option<String>,
}

impl Settings {
    fn read(path: PathBuf, required: bool) -> Result<Self> {
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(err) if !required && err.kind() == io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(err) => return Err(err).with_context(|| format!("Cannot read {}", path.display())),
        };
        // YAML diagnostics can contain the actual value of a secret.
        match serde_yaml::from_slice::<Option<Self>>(&data) {
            Ok(settings) => Ok(settings.unwrap_or_default()),
            Err(err) => {
                let line = err.location().map_or(1, |pos| pos.line());
                bail!("Invalid configuration in {} at line {line}", path.display())
            }
        }
    }

    fn overlay(self, other: Self) -> Self {
        Self {
            api_url: other.api_url.or(self.api_url),
            api_key: other.api_key.or(self.api_key),
            auth_file: other.auth_file.or(self.auth_file),
            log_level: other.log_level.or(self.log_level),
        }
    }
}

pub struct Config {
    api_url: String,
    api_key: String,
    auth_file: PathBuf,
    pub log_level: String,
}

impl Config {
    pub fn credentials(&self) -> AuthConfig<'_> {
        AuthConfig::cli(&self.api_url, &self.api_key, &self.auth_file)
    }
}

impl Cli {
    pub fn load(mut self) -> Result<(Config, Command)> {
        let dir = dirs::config_dir()
            .context("No user configuration directory available")?
            .join("kittengrid-cli");
        let mut settings = match self.global_config {
            _ if self.no_global_config => Settings::default(),
            Some(path) => Settings::read(path, true)?,
            None => Settings::read(dir.join("config.yaml"), false)?,
        };
        // Never let an untrusted checkout implicitly select a server for our credentials.
        if let Command::Dev(options) = &mut self.command {
            options.project_file = self.config;
        } else if let Some(path) = self.config {
            settings = settings.overlay(Settings::read(path, true)?);
        }
        let settings = settings.overlay(self.settings);
        let config = Config {
            api_url: settings.api_url.unwrap_or_else(|| DEFAULT_API_URL.into()),
            api_key: settings.api_key.unwrap_or_default(),
            auth_file: if self.no_auth_file {
                PathBuf::new()
            } else {
                settings.auth_file.unwrap_or_else(|| dir.join("authn.json"))
            },
            log_level: settings.log_level.unwrap_or_else(|| "info".into()),
        };
        config.credentials().backend()?;
        Ok((config, self.command))
    }
}
