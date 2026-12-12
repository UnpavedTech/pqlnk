//! Handling of relay messages, shared by sync, inbox, wait and listen.
//!
//! Each message is processed under the state lock, with the session and inbox written before the caller acks.

use anyhow::{Context, Result};
use pqlnk_core::api::{self, Message, MessagesResponse, SendRequest};
use pqlnk_core::encoding::{b64, unb64};
use pqlnk_core::identity::{fingerprint, safety_code};
use pqlnk_core::pairing::{complete_invite, finish_join};
use pqlnk_core::{Entropy, Identity, OsEntropy, now_ms};
use reqwest::Method;

use crate::relay::Relay;
use crate::state::{
    Contact, Contacts, Home, IdentityFile, InboxItem, Peer, PendingInvite, Status, StoredConfirm, alias_from_name,
    is_agent_id, is_invite_id, is_message_id,
};

pub struct Ctx {
    pub home: Home,
    pub idf: IdentityFile,
    pub ident: Identity,
    pub relay: Relay,
}

impl Ctx {
    pub fn load(home: Home) -> Result<Self> {
        let idf = home.load_identity()?;
        let ident = idf.identity();
        let relay = Relay::new(&idf.relay, idf.identity(), &home)?;
        Ok(Self { home, idf, ident, relay })
    }
}

pub enum Outcome {
    /// Processed and produced an inbox item; ack it.
    New(Box<InboxItem>),
    /// Processed (or ignored) with nothing to show; ack it.
    Done,
    /// The sender's pairing is still pending: leave it on the relay.
    Held,
}

pub fn warn(msg: &str) {
    eprintln!("warning: {msg}");
}

pub fn random_id() -> String {
    b64(&OsEntropy.bytes::<16>())
}

pub fn peer_of(contacts: &Contacts, agent_id: &str) -> Peer {
    let alias = contacts.by_agent(agent_id).map(|c| c.alias.clone()).unwrap_or_else(|| fingerprint(agent_id));
    Peer { alias, agent_id: agent_id.to_string(), fingerprint: fingerprint(agent_id) }
}

fn event(contacts: &Contacts, m: &Message, kind: &str) -> InboxItem {
    InboxItem {
        id: if is_message_id(&m.id) { m.id.clone() } else { random_id() },
        from: peer_of(contacts, &m.from),
        kind: kind.to_string(),
        re: None,
        sent_at: m.received_at,
        received_at: m.received_at,
        read: false,
        untrusted_content: None,
        safety_code: None,
    }
}

fn paired_event(ctx: &Ctx, contacts: &Contacts, m: &Message) -> InboxItem {
    InboxItem { safety_code: Some(safety_code(ctx.ident.agent_id(), &m.from)), ..event(contacts, m, "paired") }
}

/// Processes one relay message. Errors mean "try again later" (do not ack); protocol failures are warned and acked.
pub async fn process(ctx: &mut Ctx, m: &Message) -> Result<Outcome> {
    let _lock = ctx.home.lock()?;
    if !is_agent_id(&m.from) {
        warn(&format!("dropping message with invalid sender {:?}", m.from));
        return Ok(Outcome::Done);
    }
    let mut seen = ctx.home.load_seen()?;
    if seen.contains(&m.from, &m.id) {
        return Ok(Outcome::Done);
    }
    let outcome = match m.kind.as_str() {
        api::KIND_INVITE_ACCEPT => invite_accept(ctx, m).await?,
        api::KIND_CONFIRM => confirm(ctx, m)?,
        api::KIND_UNPAIRED => unpaired(ctx, m)?,
        api::KIND_MSG => message(ctx, m)?,
        other => {
            warn(&format!("ignoring message of unknown kind {other:?}"));
            Outcome::Done
        }
    };
    if !matches!(outcome, Outcome::Held) {
        seen.insert(&m.from, &m.id, now_ms());
        ctx.home.save_seen(&seen)?;
    }
    Ok(outcome)
}

/// Inviter side of SPEC 5.3. The confirm is stored before sending so a retry resends the same one.
async fn invite_accept(ctx: &mut Ctx, m: &Message) -> Result<Outcome> {
    let Some(invite_id) = m.invite_id.clone().filter(|i| is_invite_id(i)) else {
        warn("dropping invite accept without a valid invite id");
        return Ok(Outcome::Done);
    };
    let mut item = None;
    let stored = match ctx.home.load_confirm(&invite_id)? {
        Some(c) if c.peer == m.from => c,
        Some(_) => {
            warn(&format!("invite {invite_id} was already accepted by someone else; ignoring a second accept"));
            return Ok(Outcome::Done);
        }
        None => {
            let Some(inv) = ctx.home.load_invite(&invite_id)? else {
                let known = ctx.home.load_contacts()?.by_agent(&m.from).is_some_and(|c| c.status == Status::Active);
                if !known {
                    warn(&format!("accept for unknown or revoked invite {invite_id} from {}", fingerprint(&m.from)));
                }
                return Ok(Outcome::Done);
            };
            let PendingInvite { pending, alias, .. } = inv;
            let completed = unb64(&m.payload)
                .map_err(anyhow::Error::from)
                .and_then(|a| Ok(complete_invite(&mut OsEntropy, &ctx.ident, pending, &a, &m.from, now_ms())?));
            let (confirm, session) = match completed {
                Ok(r) => r,
                Err(e) => {
                    warn(&format!("rejected invite accept from {}: {e:#}", fingerprint(&m.from)));
                    return Ok(Outcome::Done);
                }
            };
            ctx.home.save_session(&session)?;
            let mut contacts = ctx.home.load_contacts()?;
            let base = alias.unwrap_or_else(|| alias_from_name(&session.peer_bundle.name, &m.from));
            contacts.upsert(Contact {
                alias: contacts.unique_alias(&base, &m.from),
                agent_id: m.from.clone(),
                bundle: session.peer_bundle.clone(),
                status: Status::Active,
                created_at: now_ms(),
            });
            ctx.home.save_contacts(&contacts)?;
            let stored = StoredConfirm {
                invite_id: invite_id.clone(),
                peer: m.from.clone(),
                id: random_id(),
                payload: b64(&confirm),
            };
            ctx.home.save_confirm(&stored)?;
            let paired = paired_event(ctx, &contacts, m);
            ctx.home.save_inbox(&paired)?;
            item = Some(paired);
            stored
        }
    };

    let req = SendRequest {
        to: stored.peer.clone(),
        id: stored.id,
        kind: api::KIND_CONFIRM.into(),
        payload: stored.payload,
        invite_id: Some(invite_id.clone()),
    };
    let _: serde_json::Value =
        ctx.relay.call(Method::POST, "/v1/messages", Some(&req)).await.context("sending pairing confirm")?;
    ctx.home.delete_invite(&invite_id)?;
    ctx.home.delete_confirm(&invite_id)?;
    Ok(item.map_or(Outcome::Done, |i| Outcome::New(Box::new(i))))
}

/// Joiner side of SPEC 5.3: the confirm names the invite it answers.
fn confirm(ctx: &mut Ctx, m: &Message) -> Result<Outcome> {
    let join = match m.invite_id.as_deref().filter(|i| is_invite_id(i)) {
        Some(id) => ctx.home.load_join(id)?.filter(|j| j.pending.peer == m.from),
        None => None,
    };
    let Some(join) = join else {
        if ctx.home.load_session(&m.from)?.is_none() {
            warn(&format!("confirm from {} with no matching pending pairing", fingerprint(&m.from)));
        }
        return Ok(Outcome::Done);
    };
    let invite_id = join.pending.invite_id.clone();
    let finished = unb64(&m.payload)
        .map_err(anyhow::Error::from)
        .and_then(|c| Ok(finish_join(&ctx.ident, join.pending, &c, now_ms())?));
    let session = match finished {
        Ok(s) => s,
        Err(e) => {
            warn(&format!("rejected pairing confirm from {}: {e:#}", fingerprint(&m.from)));
            return Ok(Outcome::Done);
        }
    };
    ctx.home.save_session(&session)?;
    let mut contacts = ctx.home.load_contacts()?;
    match contacts.by_agent_mut(&m.from) {
        Some(c) => c.status = Status::Active,
        None => {
            let alias = contacts.unique_alias(&alias_from_name(&session.peer_bundle.name, &m.from), &m.from);
            contacts.upsert(Contact {
                alias,
                agent_id: m.from.clone(),
                bundle: session.peer_bundle.clone(),
                status: Status::Active,
                created_at: now_ms(),
            });
        }
    }
    ctx.home.save_contacts(&contacts)?;
    let item = paired_event(ctx, &contacts, m);
    ctx.home.save_inbox(&item)?;
    ctx.home.delete_join(&invite_id)?;
    Ok(Outcome::New(Box::new(item)))
}

/// The relay's unpair notice is unauthenticated: mark the contact but keep its session until `pqlnk unpair`.
fn unpaired(ctx: &mut Ctx, m: &Message) -> Result<Outcome> {
    let mut contacts = ctx.home.load_contacts()?;
    let item = event(&contacts, m, "unpaired");
    match contacts.by_agent_mut(&m.from) {
        Some(c) if c.status != Status::Unpaired => c.status = Status::Unpaired,
        _ => return Ok(Outcome::Done),
    }
    ctx.home.save_contacts(&contacts)?;
    ctx.home.save_inbox(&item)?;
    Ok(Outcome::New(Box::new(item)))
}

fn message(ctx: &mut Ctx, m: &Message) -> Result<Outcome> {
    let home = &ctx.home;
    let who = fingerprint(&m.from);
    if !is_message_id(&m.id) {
        warn(&format!("dropping message with invalid id from {who}"));
        return Ok(Outcome::Done);
    }
    let Some(mut session) = home.load_session(&m.from)? else {
        if home.join_for_peer(&m.from)?.is_some() {
            return Ok(Outcome::Held);
        }
        warn(&format!("dropping message from {who}: not paired"));
        return Ok(Outcome::Done);
    };
    let decrypted = unb64(&m.payload).map_err(anyhow::Error::from).and_then(|p| Ok(session.decrypt(&p, now_ms())?));
    let pt = match decrypted {
        Ok(pt) => pt,
        Err(e) => {
            warn(&format!("could not decrypt message {} from {who}: {e:#}; dropping it", m.id));
            return Ok(Outcome::Done);
        }
    };
    let contacts = home.load_contacts()?;
    let item = InboxItem {
        id: if is_message_id(&pt.id) { pt.id } else { m.id.clone() },
        from: peer_of(&contacts, &m.from),
        kind: pt.kind,
        re: pt.re,
        sent_at: pt.sent_at,
        received_at: m.received_at,
        read: false,
        untrusted_content: Some(pt.body),
        safety_code: None,
    };
    home.save_inbox(&item)?;
    home.save_session(&session)?;
    Ok(Outcome::New(Box::new(item)))
}

pub async fn ack(relay: &mut Relay, ids: &[String]) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let _: serde_json::Value = relay
        .call(Method::POST, "/v1/messages/ack", Some(&api::AckRequest { ids: ids.to_vec() }))
        .await
        .context("acknowledging messages")?;
    Ok(())
}

/// True for message kinds that may unblock held messages once processed.
pub fn completes_pairing(m: &Message) -> bool {
    m.kind == api::KIND_CONFIRM
}

/// Fetches and processes queued messages over HTTP. With `stop`, returns as soon as an item matches it, leaving
/// later messages queued on the relay.
pub async fn sync(ctx: &mut Ctx, stop: Option<&dyn Fn(&InboxItem) -> bool>) -> Result<Vec<InboxItem>> {
    let mut new = Vec::new();
    loop {
        let resp: MessagesResponse =
            ctx.relay.call(Method::GET, "/v1/messages?limit=100", None::<&()>).await.context("fetching messages")?;
        if resp.messages.is_empty() {
            break;
        }
        let mut acks = Vec::new();
        let mut held = Vec::new();
        let mut queue: std::collections::VecDeque<Message> = resp.messages.into();
        while let Some(m) = queue.pop_front() {
            match process(ctx, &m).await? {
                Outcome::Held => {
                    held.push(m);
                    continue;
                }
                Outcome::Done => acks.push(m.id.clone()),
                Outcome::New(item) => {
                    acks.push(m.id.clone());
                    let hit = stop.is_some_and(|f| f(&item));
                    new.push(*item);
                    if hit {
                        ack(&mut ctx.relay, &acks).await?;
                        return Ok(new);
                    }
                }
            }
            if completes_pairing(&m) && !held.is_empty() {
                for h in held.drain(..).rev() {
                    queue.push_front(h);
                }
            }
        }
        if acks.is_empty() {
            break;
        }
        ack(&mut ctx.relay, &acks).await?;
    }
    Ok(new)
}
