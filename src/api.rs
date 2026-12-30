use anyhow::{Result, bail, ensure};
use kittengrid_core::AuthConfig;
use reqwest::{Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub struct Client<'a> {
    http: reqwest::Client,
    auth: AuthConfig<'a>,
}

impl<'a> Client<'a> {
    pub fn new(auth: AuthConfig<'a>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self { http, auth })
    }

    async fn request(&self, method: Method, path: &str) -> Result<RequestBuilder> {
        let mut url = self.auth.backend()?;
        url.set_path(&format!("/api/v1/{path}"));
        // Resolve on every request: keys can change and OAuth refresh tokens rotate.
        let bearer = self.auth.bearer().await?;
        ensure!(
            !bearer.is_empty(),
            "Not authenticated. Run `kittengrid login` or set KITTENGRID_API_KEY."
        );
        Ok(self.http.request(method, url).bearer_auth(bearer))
    }

    pub async fn me(&self) -> Result<Identity> {
        let response = self.request(Method::GET, "me").await?.send().await?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED => {
                bail!("Authentication failed (401). Run `kittengrid login` or check your API key.")
            }
            StatusCode::FORBIDDEN => {
                bail!("Access denied (403). Check your account and organization membership.")
            }
            status => bail!("Identity request failed (HTTP {status})"),
        }
        let identity: Identity = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("Invalid identity response"))?;
        ensure!(
            matches!(identity.authentication, Authentication::Oauth) == identity.user.is_some(),
            "Invalid identity response"
        );
        Ok(identity)
    }
}

#[derive(Serialize, Deserialize)]
pub struct Identity {
    pub authentication: Authentication,
    pub organization: Organization,
    pub user: Option<User>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authentication {
    Oauth,
    ApiKey,
}

#[derive(Serialize, Deserialize)]
pub struct Organization {
    pub name: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct User {
    pub nickname: String,
    pub email: Option<String>,
}
