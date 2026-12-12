//! WebSocket delivery for `listen` and `wait`, with reconnects.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use futures_util::{SinkExt, StreamExt};
use pqlnk_core::api::{Message, WsClientFrame, WsServerFrame};
use tokio_tungstenite::tungstenite::{self, Message as WsMessage};

use crate::process::{self, Ctx, Outcome, warn};
use crate::proxy;
use crate::state::InboxItem;

const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Streams messages until `on_item` returns true (then acks over HTTP and returns). Never returns otherwise.
pub async fn run(ctx: &mut Ctx, mut on_item: impl FnMut(&InboxItem) -> bool) -> Result<()> {
    let mut backoff = Duration::from_secs(1);
    loop {
        match connection(ctx, &mut on_item).await {
            Ok(true) => return Ok(()),
            Ok(false) => warn("relay connection closed; reconnecting"),
            Err(e) => {
                warn(&format!("{e:#}; reconnecting in {}s", backoff.as_secs()));
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        }
        backoff = Duration::from_secs(1);
        tokio::time::sleep(backoff).await;
    }
}

/// One connection. `Ok(true)` when `on_item` asked to stop, `Ok(false)` on a clean close.
async fn connection(ctx: &mut Ctx, on_item: &mut impl FnMut(&InboxItem) -> bool) -> Result<bool> {
    let url = ctx.relay.ws_url().await?;
    let target = reqwest::Url::parse(&url).context("relay WebSocket URL")?;
    let stream = proxy::connect(&target).await.map_err(|e| anyhow!("cannot connect to {}: {e:#}", ctx.relay.base))?;
    let (mut ws, _) = match tokio_tungstenite::client_async_tls(url.as_str(), stream).await {
        Ok(c) => c,
        Err(tungstenite::Error::Http(resp)) if resp.status().as_u16() == 401 => {
            ctx.relay.forget_token();
            return Err(anyhow!("relay rejected the token"));
        }
        Err(e) => return Err(anyhow!("cannot connect to {}: {e}", ctx.relay.base)),
    };
    // Messages from a peer whose pairing is pending; retried once a confirm is processed.
    let mut held: Vec<Message> = Vec::new();
    loop {
        let frame = match tokio::time::timeout(IDLE_TIMEOUT, ws.next()).await {
            Err(_) => return Err(anyhow!("no traffic from relay for {}s", IDLE_TIMEOUT.as_secs())),
            Ok(None) => return Ok(false),
            Ok(Some(f)) => f?,
        };
        let text = match frame {
            WsMessage::Text(t) => t.to_string(),
            WsMessage::Close(_) => return Ok(false),
            _ => continue,
        };
        let msg = match serde_json::from_str::<WsServerFrame>(&text) {
            Ok(WsServerFrame::Ping) => {
                ws.send(WsMessage::text(serde_json::to_string(&WsClientFrame::Pong)?)).await?;
                continue;
            }
            Ok(WsServerFrame::Message { message }) => message,
            Err(e) => {
                warn(&format!("ignoring unexpected frame from relay: {e}"));
                continue;
            }
        };
        let mut queue = vec![msg];
        while let Some(m) = queue.pop() {
            let item = match process::process(ctx, &m).await? {
                Outcome::Held => {
                    held.push(m);
                    continue;
                }
                Outcome::Done => None,
                Outcome::New(item) => Some(*item),
            };
            if let Some(item) = &item
                && on_item(item)
            {
                process::ack(&mut ctx.relay, std::slice::from_ref(&m.id)).await?;
                let _ = ws.close(None).await;
                return Ok(true);
            }
            let ack = WsClientFrame::Ack { ids: vec![m.id.clone()] };
            ws.send(WsMessage::text(serde_json::to_string(&ack)?)).await?;
            if process::completes_pairing(&m) {
                queue.extend(held.drain(..).rev());
            }
        }
    }
}
