//! Relay HTTP client with cached token login (SPEC sections 4 and 7).

use std::fmt;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use pqlnk_core::api::{self, ChallengeResponse, LoginRequest, LoginResponse};
use pqlnk_core::encoding::{b64, unb64};
use pqlnk_core::{Identity, now_ms};
use reqwest::{Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::state::{Home, Token};

/// A 4xx/5xx answer from the relay, kept typed so commands can turn known statuses into clear messages.
#[derive(Debug)]
pub struct RelayError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

impl fmt::Display for RelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "relay error {} {}: {}", self.status, self.code, self.message)
    }
}

impl std::error::Error for RelayError {}

/// The relay status code behind an error, if it came from the relay.
pub fn status_of(e: &anyhow::Error) -> Option<u16> {
    e.downcast_ref::<RelayError>().map(|r| r.status)
}

pub fn origin(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

pub struct Relay {
    pub base: String,
    http: reqwest::Client,
    ident: Option<Identity>,
    token_home: Option<std::path::PathBuf>,
    token: Option<Token>,
}

impl Relay {
    /// Unauthenticated client, e.g. for fetching an invite offer.
    pub fn anonymous(base: &str) -> Result<Self> {
        Ok(Self { base: origin(base), http: http_client()?, ident: None, token_home: None, token: None })
    }

    pub fn new(base: &str, ident: Identity, home: &Home) -> Result<Self> {
        let base = origin(base);
        let token = home.load_token()?.filter(|t| t.relay == base && t.agent_id == ident.agent_id());
        Ok(Self { base, http: http_client()?, ident: Some(ident), token_home: Some(home.root.clone()), token })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    /// WebSocket URL for `/v1/ws`, with a fresh token.
    pub async fn ws_url(&mut self) -> Result<String> {
        let token = self.token().await?;
        let ws_base = if let Some(rest) = self.base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err(anyhow!("relay URL must start with http:// or https://: {}", self.base));
        };
        Ok(format!("{ws_base}/v1/ws?token={token}"))
    }

    /// Drops the cached token so the next call logs in again.
    pub fn forget_token(&mut self) {
        self.token = None;
        if let Some(root) = &self.token_home {
            let _ = Home::new(root.clone()).clear_token();
        }
    }

    async fn token(&mut self) -> Result<String> {
        if let Some(t) = &self.token
            && t.expires_at > now_ms() + 60_000
        {
            return Ok(t.token.clone());
        }
        self.login().await
    }

    async fn login(&mut self) -> Result<String> {
        let ident = self.ident.as_ref().ok_or_else(|| anyhow!("no identity for relay login"))?;
        let empty = serde_json::json!({});
        let ch: ChallengeResponse = self.send(Method::POST, "/v1/auth/challenge", None, Some(&empty)).await?;
        let challenge = unb64(&ch.challenge).map_err(|e| anyhow!("relay sent a bad challenge: {e}"))?;
        let req = LoginRequest {
            ed: b64(&ident.public().ed),
            dsa: b64(&ident.public().dsa),
            challenge: ch.challenge.clone(),
            sig: b64(&ident.sign("auth", &api::auth_data(&challenge, &self.base))),
        };
        let resp: LoginResponse = self.send(Method::POST, "/v1/auth/login", None, Some(&req)).await?;
        if resp.agent_id != ident.agent_id() {
            return Err(anyhow!("relay logged us in as {} but our agent id is {}", resp.agent_id, ident.agent_id()));
        }
        let token =
            Token { relay: self.base.clone(), agent_id: resp.agent_id, token: resp.token, expires_at: resp.expires_at };
        if let Some(root) = &self.token_home {
            Home::new(root.clone()).save_token(&token)?;
        }
        let t = token.token.clone();
        self.token = Some(token);
        Ok(t)
    }

    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&(impl Serialize + ?Sized)>,
    ) -> Result<T> {
        let mut req = self.http.request(method, self.url(path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.with_context(|| format!("cannot reach relay at {}", self.base))?;
        let status = resp.status();
        let text = resp.text().await.with_context(|| format!("reading reply from {}", self.base))?;
        if !status.is_success() {
            return Err(relay_error(status, &text).into());
        }
        let text = if text.trim().is_empty() { "null" } else { text.as_str() };
        serde_json::from_str(text).with_context(|| format!("unexpected reply from relay for {path}"))
    }

    /// Unauthenticated request.
    pub async fn public<T: DeserializeOwned>(&self, method: Method, path: &str) -> Result<T> {
        self.send(method, path, None, None::<&()>).await
    }

    /// Authenticated request; logs in on demand and once more on 401.
    pub async fn call<T: DeserializeOwned>(
        &mut self,
        method: Method,
        path: &str,
        body: Option<&(impl Serialize + ?Sized)>,
    ) -> Result<T> {
        let token = self.token().await?;
        match self.send(method.clone(), path, Some(&token), body).await {
            Err(e) if status_of(&e) == Some(401) => {
                self.forget_token();
                let token = self.login().await?;
                self.send(method, path, Some(&token), body).await
            }
            r => r,
        }
    }
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("pqlnk/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("building HTTP client")
}

fn relay_error(status: StatusCode, text: &str) -> RelayError {
    match serde_json::from_str::<api::ErrorBody>(text) {
        Ok(b) => RelayError { status: status.as_u16(), code: b.error, message: b.message },
        Err(_) => RelayError {
            status: status.as_u16(),
            code: status.canonical_reason().unwrap_or("error").to_ascii_lowercase().replace(' ', "_"),
            message: text.chars().take(200).collect::<String>().trim().to_string(),
        },
    }
}
