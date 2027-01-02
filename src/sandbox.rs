mod ssh;
mod tunnel;

use crate::api::{
    Client, public_id,
    sandboxes::{Create, Sandbox, Sandboxes},
    slug,
};
use anyhow::{Result, bail, ensure};
use clap::{Args, Subcommand};
use kittengrid_core::repository::RepositoryIdentity;
use std::{process::ExitCode, time::Duration};
use tokio::time::{sleep, timeout};

#[derive(Args)]
pub struct Options {
    #[command(subcommand)]
    command: Command,
    /// Scope commands to a project by public ID (default: projectless).
    #[arg(
        long,
        global = true,
        env = "KITTENGRID_PROJECT_ID",
        conflicts_with = "repository"
    )]
    project_id: Option<String>,
    /// Scope commands to the project matching a GitHub/GitLab URL.
    #[arg(
        long,
        global = true,
        env = "KITTENGRID_REPOSITORY",
        hide_env_values = true
    )]
    repository: Option<String>,
    /// Scope commands to the project matching a local Git remote, e.g. origin.
    #[arg(long, global = true, env = "KITTENGRID_GIT_REMOTE", conflicts_with_all = ["project_id", "repository"])]
    remote: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long, global = true)]
    json: bool,
}

fn parse_id(value: &str) -> Result<String, &'static str> {
    if public_id(value) {
        Ok(value.to_owned())
    } else {
        Err("expected a public ID (12 lowercase letters or digits), not a name")
    }
}

#[derive(Subcommand)]
enum Command {
    /// Provision a Docker-ready machine and wait for readiness.
    Create {
        /// Optional label. The server generates one if omitted.
        name: Option<String>,
        /// Public ID from `kittengrid kitten list`.
        #[arg(long = "kitten", value_parser = parse_id)]
        kitten_id: String,
        /// Logical CPUs.
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..))]
        cpu: u8,
        /// Memory in MiB.
        #[arg(long, default_value_t = 2048, value_parser = clap::value_parser!(u32).range(512..))]
        memory: u32,
        /// Return after admission instead of waiting for readiness.
        #[arg(long)]
        no_wait: bool,
    },
    /// List your projectless sandboxes or those in the selected project.
    List,
    /// Show a sandbox's latest recorded state.
    Describe {
        #[arg(value_parser = parse_id)]
        sandbox_id: String,
    },
    /// Open an interactive SSH shell as root in the sandbox.
    Ssh {
        #[arg(value_parser = parse_id)]
        sandbox_id: String,
    },
    /// Check SSH tunnel authorization and show the host fingerprint (no listener yet).
    Tunnel(tunnel::Options),
    /// Execute a command as root with stdin, stdout and stderr (no PTY).
    Exec {
        #[arg(value_parser = parse_id)]
        sandbox_id: String,
        /// Program and literal arguments after --.
        #[arg(last = true, required = true, num_args = 1..)]
        command: Vec<String>,
    },
    /// Permanently destroy a sandbox and all its data.
    Destroy {
        #[arg(value_parser = parse_id)]
        sandbox_id: String,
        /// Return after requesting deletion rather than waiting for removal.
        #[arg(long)]
        no_wait: bool,
    },
}

impl Options {
    async fn project(&self, client: &Client<'_>) -> Result<Option<String>> {
        if let Some(id) = &self.project_id {
            return Ok(Some(id.clone()));
        }
        let repo = if let Some(url) = &self.repository {
            RepositoryIdentity::from_remote(url)
        } else if let Some(remote) = &self.remote {
            RepositoryIdentity::discover(&std::env::current_dir()?, remote).await
        } else {
            return Ok(None);
        }
        .map_err(anyhow::Error::msg)?;
        client.resolve(&repo).await.map(Some)
    }

    pub async fn run(self, client: Client<'_>) -> Result<ExitCode> {
        let mut timings = ssh::Timings::new();
        let api = client.sandboxes(self.project(&client).await?)?;
        if matches!(self.command, Command::Ssh { .. } | Command::Exec { .. }) {
            timings.mark("project resolved");
        }
        let row = match self.command {
            Command::List => {
                let rows = api.list().await?;
                if self.json {
                    println!("{}", serde_json::to_string(&rows)?);
                } else {
                    print_list(&rows);
                }
                return Ok(ExitCode::SUCCESS);
            }
            Command::Create {
                name,
                kitten_id,
                cpu,
                memory,
                no_wait,
            } => {
                ensure!(
                    name.as_deref().is_none_or(slug),
                    "Use 1–63 lowercase letters, digits or internal hyphens for the sandbox name"
                );
                let row = api
                    .create(Create {
                        name,
                        kitten_id,
                        cpu,
                        memory_mib: memory,
                    })
                    .await?;
                if no_wait {
                    row
                } else {
                    wait(&api, row, false).await?
                }
            }
            Command::Ssh { sandbox_id } => {
                ensure!(!self.json, "SSH does not support --json");
                let sandbox = api.by_id(&sandbox_id).await?;
                return Ok(ssh::run(&client, &sandbox.id, None, timings).await?);
            }
            Command::Tunnel(options) => {
                ensure!(!self.json, "Tunnel does not support --json");
                options.run(&client, &api).await?;
                return Ok(ExitCode::SUCCESS);
            }
            Command::Exec {
                sandbox_id,
                command,
            } => {
                ensure!(!self.json, "Exec does not support --json");
                let sandbox = api.by_id(&sandbox_id).await?;
                return Ok(ssh::run(&client, &sandbox.id, Some(&command), timings).await?);
            }
            Command::Describe { sandbox_id } => api.by_id(&sandbox_id).await?,
            Command::Destroy {
                sandbox_id,
                no_wait,
            } => {
                let row = api.destroy(&sandbox_id).await?;
                if no_wait {
                    row
                } else {
                    wait(&api, row, true).await?
                }
            }
        };
        if self.json {
            println!("{}", serde_json::to_string(&row)?);
        } else {
            println!(
                "{} ({}) — {}\nProject: {}\nKitten: {} ({})\nCPU: {}\nMemory: {} MiB",
                row.name,
                row.id,
                row.status,
                row.project_id.as_deref().unwrap_or("none"),
                row.kitten_name,
                row.kitten_id,
                row.cpu,
                row.memory_mib
            );
        }
        Ok(ExitCode::SUCCESS)
    }
}

fn print_list(rows: &[Sandbox]) {
    if rows.is_empty() {
        println!("No sandboxes found.");
        return;
    }
    let name = rows.iter().map(|r| r.name.len()).fold(4, usize::max);
    println!(
        "{:<12}  {:<name$}  {:<12}  CPU  MEMORY (MiB)  STATUS",
        "ID", "NAME", "KITTEN ID"
    );
    for row in rows {
        println!(
            "{}  {:<name$}  {}  {:>3}  {:>12}  {}",
            row.id, row.name, row.kitten_id, row.cpu, row.memory_mib, row.status
        );
    }
}

async fn wait(api: &Sandboxes<'_>, mut row: Sandbox, deleting: bool) -> Result<Sandbox> {
    timeout(Duration::from_secs(300), async {
        loop {
            match row.status.as_str() {
                "ready" if !deleting => return Ok(row),
                "cleanup_failed" => bail!("Sandbox cleanup failed. Retry `kittengrid sandbox destroy {}`.", row.id),
                "failed" => bail!("Sandbox failed. Run `kittengrid sandbox destroy {}` to release the name.", row.id),
                "stopping" if !deleting => bail!("Sandbox stopped before becoming ready"),
                _ => {}
            }
            sleep(Duration::from_secs(1)).await;
            let Some(next) = api.get(&row).await? else {
                ensure!(deleting, "Sandbox disappeared before becoming ready");
                row.status = "destroyed".into();
                return Ok(row);
            };
            row = next;
        }
    }).await.map_err(|_| anyhow::anyhow!("Timed out after 5 minutes. The operation may still be running; check `kittengrid sandbox list`."))?
}
