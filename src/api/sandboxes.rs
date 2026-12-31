use super::{Client, public_id, slug};
use anyhow::{Result, bail, ensure};
use kittengrid_core::repository::RepositoryIdentity;
use reqwest::{Method, RequestBuilder, Response, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

#[derive(Serialize)]
pub struct Create {
    pub name: String,
    pub kitten_id: String,
    pub cpu: u8,
    pub memory_mib: u32,
}

// Not Debug or Serialize: a grant is a short-lived bearer credential.
#[derive(Deserialize)]
pub struct Connection {
    pub grant: String,
    pub expires_at: String,
    pub url: String,
    pub ssh_host_key: String,
}

#[derive(Serialize, Deserialize)]
pub struct Sandbox {
    pub id: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub project_id: Option<String>,
    pub name: String,
    pub kitten_id: String,
    pub kitten_name: String,
    pub cpu: u8,
    pub memory_mib: u32,
    pub status: String,
}

impl Sandbox {
    fn validate(&self, project: Option<&str>) -> Result<()> {
        ensure!(
            self.project_id.as_deref() == project
                && public_id(&self.id)
                && public_id(&self.kitten_id)
                && slug(&self.name)
                && slug(&self.kitten_name)
                && self.cpu > 0
                && self.memory_mib >= 512
                && matches!(
                    self.status.as_str(),
                    "created" | "provisioning" | "ready" | "stopping" | "failed" | "cleanup_failed"
                ),
            "Invalid sandbox response"
        );
        Ok(())
    }
}

async fn decode<T: DeserializeOwned>(response: Response) -> Result<T> {
    response
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("Invalid sandbox API response"))
}

async fn send(request: RequestBuilder) -> Result<Response> {
    request.send().await.map_err(|_| {
        anyhow::anyhow!(
            "Sandbox API request failed; check `kittengrid sandbox list` before retrying"
        )
    })
}

#[derive(Deserialize)]
struct ErrorBody {
    code: String,
}

async fn checked<T: DeserializeOwned>(response: Response, expected: StatusCode) -> Result<T> {
    let status = response.status();
    if status == expected {
        return decode(response).await;
    }
    let error = response.json::<ErrorBody>().await.ok();
    let message = match (status, error.as_ref().map(|err| err.code.as_str())) {
        (StatusCode::UNAUTHORIZED, _) | (StatusCode::FORBIDDEN, Some("oauth_required")) => {
            "Sandbox commands require OAuth. Unset KITTENGRID_API_KEY and run `kittengrid login`."
        }
        (StatusCode::FORBIDDEN, _) => "Access denied. Check your organization membership.",
        (StatusCode::NOT_FOUND, _) => "Project, kitten or sandbox not found or inaccessible.",
        (StatusCode::CONFLICT, Some("sandbox_name_taken")) => "Sandbox name is already in use.",
        (StatusCode::CONFLICT, Some("insufficient_capacity")) => {
            "Insufficient capacity on the selected kitten."
        }
        (StatusCode::CONFLICT, Some("kitten_offline")) => "The selected kitten is offline.",
        (StatusCode::CONFLICT, Some("sandbox_not_ready")) => "Sandbox is not ready for SSH.",
        (StatusCode::SERVICE_UNAVAILABLE, Some("connection_unavailable")) => {
            "Sandbox connection authorization is temporarily unavailable."
        }
        (StatusCode::CONFLICT, Some("project_ambiguous")) => {
            "Multiple projects match; use --project-id."
        }
        (StatusCode::SERVICE_UNAVAILABLE, Some("kitten_unavailable")) => {
            "The selected kitten is unreachable or shutting down."
        }
        _ => "Sandbox API request failed.",
    };
    bail!("{message} (HTTP {status})")
}

impl Client<'_> {
    pub async fn resolve(&self, repo: &RepositoryIdentity) -> Result<String> {
        #[derive(Deserialize)]
        struct Project {
            id: String,
        }
        let builder = self
            .request(Method::GET, "projects/resolve")
            .await?
            .query(&[
                ("vcs_provider", &repo.provider),
                ("project_vcs_path", &repo.path),
            ]);
        let project: Project = checked(send(builder).await?, StatusCode::OK).await?;
        Ok(project.id)
    }

    pub async fn connection(&self, sandbox_id: &str, public_key: &str) -> Result<Connection> {
        ensure!(public_id(sandbox_id), "Invalid sandbox public ID");
        let path = format!("sandboxes/{sandbox_id}/connections");
        let request = self
            .request(Method::POST, &path)
            .await?
            .json(&serde_json::json!({"public_key": public_key}));
        checked(send(request).await?, StatusCode::CREATED).await
    }

    pub fn sandboxes(&self, project: Option<String>) -> Result<Sandboxes<'_>> {
        let path = if let Some(id) = &project {
            ensure!(public_id(id), "Invalid project public ID");
            format!("projects/{id}/sandboxes")
        } else {
            "sandboxes".to_owned()
        };
        Ok(Sandboxes {
            client: self,
            path,
            project,
        })
    }
}

pub struct Sandboxes<'a> {
    client: &'a Client<'a>,
    path: String,
    project: Option<String>,
}

impl Sandboxes<'_> {
    pub async fn list(&self) -> Result<Vec<Sandbox>> {
        let builder = self.client.request(Method::GET, &self.path).await?;
        let rows: Vec<Sandbox> = checked(send(builder).await?, StatusCode::OK).await?;
        for row in &rows {
            row.validate(self.project.as_deref())?;
        }
        Ok(rows)
    }

    pub async fn create(&self, params: Create) -> Result<Sandbox> {
        let builder = self
            .client
            .request(Method::POST, &self.path)
            .await?
            .json(&params);
        let row: Sandbox = checked(send(builder).await?, StatusCode::ACCEPTED).await?;
        row.validate(self.project.as_deref())?;
        ensure!(
            row.name == params.name
                && row.kitten_id == params.kitten_id
                && row.cpu == params.cpu
                && row.memory_mib == params.memory_mib,
            "Mismatched sandbox admission"
        );
        Ok(row)
    }

    pub async fn named(&self, name: &str) -> Result<Sandbox> {
        self.list()
            .await?
            .into_iter()
            .find(|row| row.name == name)
            .ok_or_else(|| anyhow::anyhow!("Sandbox not found in the selected scope"))
    }

    pub async fn destroy(&self, row: &Sandbox) -> Result<Sandbox> {
        let path = format!("{}/{}", self.path, row.id);
        let response = send(self.client.request(Method::DELETE, &path).await?).await?;
        let snapshot = self.snapshot(row, response, StatusCode::ACCEPTED).await?;
        ensure!(
            snapshot.status == "stopping",
            "Invalid sandbox deletion response"
        );
        Ok(snapshot)
    }

    pub async fn get(&self, row: &Sandbox) -> Result<Option<Sandbox>> {
        let path = format!("{}/{}", self.path, row.id);
        let response = send(self.client.request(Method::GET, &path).await?).await?;
        // Losing project access or hitting a missing route is not deletion.
        if response.status() == StatusCode::NOT_FOUND {
            let error: ErrorBody = decode(response).await?;
            ensure!(
                error.code == "sandbox_not_found",
                "Project not found or inaccessible (404)"
            );
            return Ok(None);
        }
        self.snapshot(row, response, StatusCode::OK).await.map(Some)
    }

    async fn snapshot(
        &self,
        row: &Sandbox,
        response: Response,
        expected: StatusCode,
    ) -> Result<Sandbox> {
        let snapshot: Sandbox = checked(response, expected).await?;
        snapshot.validate(self.project.as_deref())?;
        ensure!(
            snapshot.id == row.id
                && snapshot.name == row.name
                && snapshot.kitten_id == row.kitten_id,
            "Mismatched sandbox response"
        );
        Ok(snapshot)
    }
}
