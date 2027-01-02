mod workspaces;

use crate::api::{
    Client,
    development::{Environment, Unauthorized},
};
use agent_runtime::{
    config::{Config, IngressAuth, ServiceConfig},
    kittengrid_agent::KittengridAgent,
    kittengrid_api::EnvironmentStatus,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use kittengrid_core::{AuthConfig, LoginOptions, repository::RepositoryIdentity};
use std::{
    collections::HashSet,
    fs,
    io::{self, IsTerminal},
    path::{Path, PathBuf},
};

#[derive(clap::Args)]
pub struct Options {
    #[arg(skip)]
    pub project_file: Option<PathBuf>,
    #[command(flatten)]
    login: LoginOptions,
    /// Find or create a named environment instead of reusing this workspace.
    #[arg(long, env = "KITTENGRID_DEV_NAME")]
    name: Option<String>,
    /// Select an existing project directly, without Git discovery.
    #[arg(long, env = "KITTENGRID_PROJECT_ID", conflicts_with = "repository")]
    project_id: Option<String>,
    /// Resolve a repository URL instead of discovering a local remote.
    #[arg(long, env = "KITTENGRID_REPOSITORY", hide_env_values = true)]
    repository: Option<String>,
    #[arg(long, env = "KITTENGRID_GIT_REMOTE", default_value = "origin")]
    remote: String,
    #[arg(long, env = "KITTENGRID_VCS_PROVIDER")]
    vcs_provider: Option<String>,
    #[arg(long, env = "KITTENGRID_PROJECT_VCS_PATH")]
    project_vcs_path: Option<String>,
    /// Manage configured processes. By default, only expose them.
    #[arg(long)]
    start_services: bool,
    #[arg(long, env = "KITTENGRID_SHOW_SERVICES_OUTPUT")]
    show_services_output: bool,
    /// Access policy for published local services. `none` makes them public.
    #[arg(long, value_enum, default_value = "kittengrid")]
    auth: IngressAuth,
    #[arg(long, env = "KITTENGRID_BIND_ADDRESS", default_value = "127.0.0.1")]
    bind_address: String,
    #[arg(long, env = "KITTENGRID_BIND_PORT", default_value_t = 0)]
    bind_port: u16,
    /// Override the CLI workspace mapping file.
    #[arg(long, env = "KITTENGRID_WORKSPACES_FILE")]
    workspaces_file: Option<PathBuf>,
}

// A checkout may describe services, but cannot select credentials, an API origin,
// a management listener, public access, or process startup.
#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct Project {
    services: Vec<ServiceConfig>,
    vcs_provider: String,
    project_vcs_path: String,
    show_services_output: bool,
}

impl Project {
    fn load(path: Option<&Path>) -> Result<Self> {
        let defaults = [Path::new("kittengrid.yml"), Path::new("kittengrid.yaml")];
        let paths = match &path {
            Some(path) => std::slice::from_ref(path),
            None => &defaults[..],
        };
        for file in paths {
            let data = match fs::read(file) {
                Err(e) if path.is_none() && e.kind() == io::ErrorKind::NotFound => continue,
                result => result.with_context(|| format!("Cannot read {}", file.display()))?,
            };
            return serde_yaml::from_slice(&data).map_err(|e| {
                anyhow!(
                    "Invalid project configuration in {} at line {}",
                    file.display(),
                    e.location().map_or(1, |p| p.line())
                )
            });
        }
        Ok(Self::default())
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            !self.services.is_empty(),
            "Define services with names and ports in kittengrid.yaml (or --config) before running dev"
        );
        let mut ports = HashSet::new();
        let mut names = HashSet::new();
        for service in &self.services {
            ensure!(
                service.port != 0
                    && !service.name.is_empty()
                    && ports.insert(service.port)
                    && names.insert(&service.name),
                "Dev services need unique nonempty names and unique ports between 1 and 65535"
            );
        }
        Ok(())
    }
}

impl Options {
    async fn repository(&self, project: &Project) -> Result<RepositoryIdentity> {
        if let Some(remote) = &self.repository {
            return RepositoryIdentity::from_remote(remote).map_err(anyhow::Error::msg);
        }
        let provider = self.vcs_provider.as_ref().unwrap_or(&project.vcs_provider);
        let path = self
            .project_vcs_path
            .as_ref()
            .unwrap_or(&project.project_vcs_path);
        match (provider.is_empty(), path.is_empty()) {
            (true, true) => RepositoryIdentity::discover(&std::env::current_dir()?, &self.remote)
                .await
                .map_err(anyhow::Error::msg),
            (false, false) => Ok(RepositoryIdentity {
                provider: provider.clone(),
                path: path.clone(),
            }),
            _ => bail!(
                "Configure both vcs_provider and project_vcs_path, or use --repository / --project-id"
            ),
        }
    }

    async fn prepare(&self, auth: &AuthConfig<'_>, project: &Project) -> Result<Environment> {
        if auth.bearer().await?.is_empty() {
            return Err(Unauthorized.into());
        }
        let client = Client::new(AuthConfig::cli(auth.api_url, auth.api_key, auth.auth_file))?;
        let resolved = match &self.project_id {
            Some(id) => client.project(id).await?,
            None => {
                client
                    .resolve_project(&self.repository(project).await?)
                    .await?
            }
        };
        let identity = workspaces::identity(&resolved)
            .await
            .map_err(anyhow::Error::msg)?;
        let file = self
            .workspaces_file
            .clone()
            .or_else(|| dirs::config_dir().map(|dir| dir.join("kittengrid-cli/workspaces.json")))
            .context("Cannot locate workspace state; supply --workspaces-file")?;
        let mut store = workspaces::Store::open(file)
            .await
            .map_err(anyhow::Error::msg)?;
        let cached = if self.name.is_none() {
            store.get(&identity).map_err(anyhow::Error::msg)?
        } else {
            None
        };
        let environment = client
            .development_environment(&resolved.id, cached, self.name.as_deref())
            .await?;
        store
            .save(identity, environment.id.clone())
            .map_err(anyhow::Error::msg)?;
        Ok(environment)
    }

    pub async fn run(self, auth: AuthConfig<'_>) -> Result<()> {
        let project = Project::load(self.project_file.as_deref())?;
        project.validate()?;
        let environment = match self.prepare(&auth, &project).await {
            Err(error)
                if auth.api_key.is_empty()
                    && (error.is::<Unauthorized>()
                        || matches!(error.downcast_ref::<kittengrid_core::AuthError>(), Some(kittengrid_core::AuthError::OAuth(reason)) if reason.contains("run login again"))) =>
            {
                ensure!(
                    io::stdin().is_terminal() || self.login.manual || self.login.no_browser,
                    "Login required. Run kittengrid login first, or explicitly use dev --manual / --no-browser"
                );
                kittengrid_core::login(&auth, &self.login).await?;
                self.prepare(&auth, &project).await?
            }
            result => result?,
        };
        println!(
            "Development environment: {} ({})",
            environment.name.replace(char::is_control, ""),
            environment.id
        );
        serve(Config {
            api_url: auth.api_url.into(),
            api_key: auth.api_key.into(),
            auth_file: auth.auth_file.into(),
            environment_id: environment.id,
            services: project.services,
            auth: self.auth,
            bind_address: self.bind_address,
            bind_port: self.bind_port,
            start_services: self.start_services,
            show_services_output: self.show_services_output || project.show_services_output,
            ..Config::default()
        })
        .await
    }
}

async fn serve(config: Config) -> Result<()> {
    let show_output = config.show_services_output;
    let manage = config.start_services;
    let public = config.auth == IngressAuth::None;
    let mut agent = KittengridAgent::new_development(config);
    agent.init().await;
    let listener = agent
        .try_bind()
        .await
        .context("Cannot bind agent listener")?;
    agent.register().await?;
    if public {
        eprintln!("Public sharing enabled: anyone with a service URL can access it.");
    }
    let result: Result<()> = async {
        agent.publish_services().await?;
        agent
            .configure_network()
            .await
            .context("Cannot configure userspace development networking")?;
        agent.register_services().await?;
        if manage {
            agent.spawn_services(show_output).await?;
        }
        Ok(())
    }
    .await;
    if let Err(error) = result {
        agent.stop_managed_services().await;
        agent.set_status(EnvironmentStatus::Error).await;
        return Err(error);
    }
    agent.set_status(EnvironmentStatus::Running).await;
    println!(
        "{} Press Ctrl-C to stop.",
        if manage {
            "Managing configured services."
        } else {
            "Exposing services; their processes remain externally managed."
        }
    );
    agent.wait(listener).await;
    Ok(())
}
