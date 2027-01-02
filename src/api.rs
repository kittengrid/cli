pub mod development;
pub mod sandboxes;

use anyhow::{Result, bail, ensure};
use kittengrid_core::AuthConfig;
use reqwest::{Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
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

    async fn get<T: DeserializeOwned>(&self, path: &str, description: &str) -> Result<T> {
        let response = self.request(Method::GET, path).await?.send().await?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED => {
                bail!("Authentication failed (401). Run `kittengrid login` or check your API key.")
            }
            StatusCode::FORBIDDEN => {
                bail!("Access denied (403). Check your account and organization membership.")
            }
            status => bail!("GET /api/v1/{path} failed (HTTP {status})"),
        }
        response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("Invalid {description} response"))
    }

    pub async fn me(&self) -> Result<Identity> {
        let identity: Identity = self.get("me", "identity").await?;
        ensure!(
            matches!(identity.authentication, Authentication::Oauth) == identity.user.is_some(),
            "Invalid identity response"
        );
        Ok(identity)
    }

    pub async fn kittens(&self) -> Result<Vec<Kitten>> {
        let kittens: Vec<Kitten> = self.get("kittens", "kitten list").await?;
        ensure!(
            kittens.iter().all(Kitten::valid),
            "Invalid kitten list response"
        );
        Ok(kittens)
    }
}

#[derive(Serialize, Deserialize)]
pub struct Kitten {
    pub kitten_id: String,
    pub name: String,
    pub scope: String,
    pub online: bool,
}

impl Kitten {
    // These values go directly into a terminal table. Reject malformed rows
    // rather than displaying control sequences or changing an identifier.
    fn valid(&self) -> bool {
        public_id(&self.kitten_id)
            && slug(&self.name)
            && matches!(self.scope.as_str(), "personal" | "organization")
    }
}

fn alphanumeric(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

pub(crate) fn public_id(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(alphanumeric)
}

pub(crate) fn slug(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value.bytes().all(|b| alphanumeric(b) || b == b'-')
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
