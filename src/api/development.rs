use super::Client;
use anyhow::{Result, bail, ensure};
use kittengrid_core::repository::RepositoryIdentity;
use reqwest::{Method, RequestBuilder, Response, StatusCode};
use serde::{Deserialize, de::DeserializeOwned};

#[derive(Deserialize)]
pub struct ResolvedProject {
    pub id: String,
    pub vcs_provider: String,
    pub vcs_path: String,
}

#[derive(Deserialize)]
pub struct Environment {
    pub id: String,
    pub name: String,
    project_id: String,
}

#[derive(Debug, thiserror::Error)]
#[error("Authentication expired or invalid; run kittengrid login again")]
pub struct Unauthorized;

fn check_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()),
        "Invalid project or environment ID"
    );
    Ok(())
}

async fn send(request: RequestBuilder) -> Result<Response> {
    request
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("Development environment request failed"))
}

async fn decode<T: DeserializeOwned>(response: Response) -> Result<T> {
    match response.status() {
        StatusCode::OK | StatusCode::CREATED => response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("Invalid development environment API response")),
        StatusCode::UNAUTHORIZED => Err(Unauthorized.into()),
        StatusCode::FORBIDDEN => bail!("Your current credentials do not permit this operation"),
        StatusCode::NOT_FOUND => bail!(
            "Project not found or inaccessible; check the repository, organization, and project ID"
        ),
        StatusCode::CONFLICT => bail!(
            "Project is ambiguous or the environment name belongs to another owner; use --project-id or choose another --name"
        ),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => bail!(
            "Check the project identity and use a name that normalizes to a 1–63 character URL-safe slug"
        ),
        status => bail!("Development environment API rejected the request (HTTP {status})"),
    }
}

impl Client<'_> {
    pub async fn project(&self, id: &str) -> Result<ResolvedProject> {
        check_id(id)?;
        let request = self.request(Method::GET, &format!("projects/{id}")).await?;
        let project: ResolvedProject = decode(send(request).await?).await?;
        ensure!(project.id == id, "Unexpected project identity");
        Ok(project)
    }

    pub async fn resolve_project(
        &self,
        repository: &RepositoryIdentity,
    ) -> Result<ResolvedProject> {
        let request = self
            .request(Method::GET, "projects/resolve")
            .await?
            .query(&[
                ("vcs_provider", &repository.provider),
                ("project_vcs_path", &repository.path),
            ]);
        decode(send(request).await?).await
    }

    pub async fn development_environment(
        &self,
        project: &str,
        cached: Option<&str>,
        name: Option<&str>,
    ) -> Result<Environment> {
        check_id(project)?;
        let path = format!("projects/{project}/development-environments");
        if let Some(id) = cached {
            check_id(id)?;
            let response = send(self.request(Method::GET, &format!("{path}/{id}")).await?).await?;
            if response.status() != StatusCode::NOT_FOUND {
                let env: Environment = decode(response).await?;
                ensure!(
                    env.project_id == project && env.id == id,
                    "Unexpected environment identity"
                );
                return Ok(env);
            }
        }
        let body = name
            .map(|name| serde_json::json!({"name":name}))
            .unwrap_or_else(|| serde_json::json!({}));
        let request = self.request(Method::POST, &path).await?.json(&body);
        let env: Environment = decode(send(request).await?).await?;
        check_id(&env.id)?;
        ensure!(env.project_id == project, "Unexpected environment project");
        Ok(env)
    }
}
