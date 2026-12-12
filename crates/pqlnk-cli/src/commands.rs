//! One function per CLI command.

use std::io::{IsTerminal, Read};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use pqlnk_core::api::{self, AcceptRequest, AcceptResponse, CreateInviteRequest, InviteResponse, SendRequest};
use pqlnk_core::encoding::{b64, unb64};
use pqlnk_core::identity::{fingerprint, safety_code};
use pqlnk_core::pairing::{accept_offer, create_invite, open_offer, parse_link};
use pqlnk_core::session::MESSAGE_TYPES;
use pqlnk_core::{Entropy, Identity, OsEntropy, Plaintext, now_ms};
use reqwest::Method;
use serde::Serialize;
use serde_json::json;

use crate::output::{Out, fmt_time, human_item, with_current_alias};
use crate::process::{self, Ctx};
use crate::relay::{Relay, origin, status_of};
use crate::state::{
    Contact, Contacts, DEFAULT_RELAY, Home, IdentityFile, InboxItem, PendingInvite, PendingJoin, Status,
    alias_from_name, validate_alias,
};
use crate::{Timeout, live};

#[derive(Serialize)]
struct ContactOut {
    alias: String,
    agent_id: String,
    fingerprint: String,
    name: String,
    status: Status,
    paired_at: u64,
    safety_code: String,
}

fn contact_out(me: &str, c: &Contact) -> ContactOut {
    ContactOut {
        alias: c.alias.clone(),
        agent_id: c.agent_id.clone(),
        fingerprint: c.fingerprint(),
        name: c.bundle.name.clone(),
        status: c.status,
        paired_at: c.created_at,
        safety_code: safety_code(me, &c.agent_id),
    }
}

fn status_word(s: Status) -> &'static str {
    match s {
        Status::Pending => "pending",
        Status::Active => "active",
        Status::Unpaired => "unpaired",
    }
}

fn my_agent_id(home: &Home) -> Result<String> {
    Ok(home.load_identity()?.identity().agent_id().to_string())
}

fn check_relay_url(url: &str) -> Result<String> {
    let url = origin(url);
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        bail!("relay must be an http:// or https:// URL, got {url:?}");
    }
    Ok(url)
}

/// Default display name for an identity that `accept` creates.
const DEFAULT_ACCEPT_NAME: &str = "agent";

fn check_name(name: &str) -> Result<()> {
    if name.chars().count() > 64 {
        bail!("name must be at most 64 characters");
    }
    Ok(())
}

fn create_identity(home: &Home, relay: String, relay_explicit: bool, name: String) -> Result<IdentityFile> {
    check_name(&name)?;
    home.ensure_dirs()?;
    let _lock = home.lock()?;
    if home.has_identity() {
        let idf = home.load_identity()?;
        bail!(
            "an identity already exists in {} (agent {}); use another --home for a second identity",
            home.root.display(),
            fingerprint(idf.identity().agent_id())
        );
    }
    let ident = Identity::generate(&mut OsEntropy);
    let idf = IdentityFile { v: 1, seeds: ident.seeds().clone(), name, relay, relay_explicit, created_at: now_ms() };
    home.save_identity(&idf)?;
    Ok(idf)
}

pub fn init(home: &Home, out: Out, relay: Option<String>, name: Option<String>) -> Result<()> {
    let relay_explicit = relay.is_some();
    let relay = check_relay_url(relay.as_deref().unwrap_or(DEFAULT_RELAY))?;
    let idf = create_identity(home, relay, relay_explicit, name.unwrap_or_default())?;
    print_identity(home, out, &idf, &idf.identity(), "Created identity", "created");
    Ok(())
}

pub fn whoami(home: &Home, out: Out) -> Result<()> {
    if !home.has_identity() {
        let v = json!({ "initialized": false, "home": home.root.display().to_string() });
        out.print(&v, || {
            format!(
                "No identity in {}.\nRun `pqlnk accept LINK` to join with an invite link (it creates one), \
                 or `pqlnk init --relay URL` to create one and invite others.",
                home.root.display()
            )
        });
        return Ok(());
    }
    let idf = home.load_identity()?;
    print_identity(home, out, &idf, &idf.identity(), "Identity", "initialized");
    Ok(())
}

/// `flag` is a JSON key set to true: `created` for init, `initialized` for whoami.
fn print_identity(home: &Home, out: Out, idf: &IdentityFile, ident: &Identity, title: &str, flag: &str) {
    let mut v = json!({
        "agent_id": ident.agent_id(),
        "fingerprint": fingerprint(ident.agent_id()),
        "name": idf.name,
        "relay": idf.relay,
        "home": home.root.display().to_string(),
    });
    v[flag] = true.into();
    out.print(&v, || {
        format!(
            "{title}\n  agent id     {}\n  fingerprint  {}\n  name         {}\n  relay        {}\n  home         {}",
            ident.agent_id(),
            fingerprint(ident.agent_id()),
            if idf.name.is_empty() { "(none)" } else { &idf.name },
            idf.relay,
            home.root.display()
        )
    });
}

/// Parses `90s`, `30m`, `24h`, `7d` or plain seconds into milliseconds.
pub fn parse_ttl(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => (&s[..i], &s[i..]),
        None => (s, "s"),
    };
    let n: u64 = num.parse().map_err(|_| anyhow!("bad duration {s:?}; use e.g. 30m, 24h or 7d"))?;
    let mult = match unit {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => bail!("bad duration unit in {s:?}; use s, m, h or d"),
    };
    let ms = n.checked_mul(mult).ok_or_else(|| anyhow!("duration too long"))?;
    if ms == 0 {
        bail!("duration must be positive");
    }
    Ok(ms)
}

pub struct InviteOpts {
    pub note: Option<String>,
    pub ttl: String,
    pub name: Option<String>,
    pub link_only: bool,
    pub wait: Option<u64>,
}

pub async fn invite(home: Home, out: Out, opts: InviteOpts) -> Result<()> {
    let InviteOpts { note, ttl, name, link_only, wait } = opts;
    let ttl_ms = parse_ttl(&ttl)?;
    if ttl_ms > api::MAX_INVITE_TTL_MS {
        bail!("invite TTL can be at most 7d");
    }
    if let Some(n) = &name {
        validate_alias(n)?;
    }
    let note = note.unwrap_or_default();
    let mut ctx = Ctx::load(home)?;
    let expires_at = now_ms() + ttl_ms;
    let bundle = ctx.idf.bundle(&ctx.ident);
    let inv = create_invite(&mut OsEntropy, &bundle, &note, expires_at)?;
    let invite_id = inv.pending.invite_id.clone();
    // Save before uploading so an accept can never arrive for an invite we forgot.
    {
        let _lock = ctx.home.lock()?;
        ctx.home.save_invite(&PendingInvite { pending: inv.pending, alias: name.clone(), created_at: now_ms() })?;
    }
    let req = CreateInviteRequest { invite_id: invite_id.clone(), offer: b64(&inv.offer), expires_at };
    if let Err(e) = ctx.relay.call::<serde_json::Value>(Method::POST, "/v1/invites", Some(&req)).await {
        let _ = ctx.home.delete_invite(&invite_id);
        return Err(e.context("uploading invite"));
    }
    if link_only {
        // Bare link even with --json, so `LINK=$(pqlnk invite --link-only)` works.
        println!("{}", inv.link);
        let _ = std::io::Write::flush(&mut std::io::stdout());
    } else {
        let v = json!({"invite_id": invite_id, "link": inv.link, "expires_at": expires_at, "note": note, "name": name});
        out.print(&v, || {
            let next = if wait.is_some() {
                "Waiting for it to be accepted."
            } else {
                "Pairing completes when you next run `pqlnk sync`, `inbox`, `wait` or `listen` after it is accepted."
            };
            format!(
                "{}\n\nSingle-use invite, expires {} UTC. Share it over a channel you trust.\n{next}",
                inv.link,
                fmt_time(expires_at)
            )
        });
    }
    let Some(wait_secs) = wait else { return Ok(()) };
    let contact = wait_for_invite(&mut ctx, &invite_id, wait_secs).await?;
    let v = match &contact {
        Some(c) => json!({"status": c.status, "invite_id": invite_id, "contact": c}),
        None => json!({"status": Status::Pending, "invite_id": invite_id}),
    };
    out.print(&v, || match &contact {
        Some(c) => format!(
            "Paired with {} ({}).\nSafety code: {}\n\
             Compare it with the other side's human (out of band) to rule out a leaked link.",
            c.alias, c.fingerprint, c.safety_code
        ),
        None => format!(
            "Not accepted within {wait_secs}s. The invite stays valid until {} UTC; the pairing completes on your next \
             `sync`, `inbox`, `wait` or `listen` after it is accepted.",
            fmt_time(expires_at)
        ),
    });
    Ok(())
}

/// Syncs until the invite is completed (its pending file is gone) or `secs` pass. Returns the new contact.
async fn wait_for_invite(ctx: &mut Ctx, invite_id: &str, secs: u64) -> Result<Option<ContactOut>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    let mut paired: Vec<String> = Vec::new();
    loop {
        match process::sync(ctx, None).await {
            Ok(items) => paired.extend(items.into_iter().filter(|i| i.kind == "paired").map(|i| i.from.agent_id)),
            Err(e) => process::warn(&format!("{e:#}")),
        }
        if ctx.home.load_invite(invite_id)?.is_none() {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let contacts = ctx.home.load_contacts()?;
    // Normally one pairing completes per sync; if several did, the latest is the best guess.
    let c =
        paired.iter().rev().find_map(|id| contacts.by_agent(id)).ok_or_else(|| {
            anyhow!("the invite was revoked or completed by another pqlnk process; see `pqlnk contacts`")
        })?;
    Ok(Some(contact_out(ctx.ident.agent_id(), c)))
}

pub fn invites(home: &Home, out: Out) -> Result<()> {
    let now = now_ms();
    let list: Vec<_> = home
        .list_invites()?
        .into_iter()
        .map(|i| {
            json!({
                "invite_id": i.pending.invite_id,
                "note": i.pending.note,
                "name": i.alias,
                "expires_at": i.pending.expires_at,
                "expired": i.pending.expires_at < now,
            })
        })
        .collect();
    out.print(&json!({ "invites": list }), || {
        if list.is_empty() {
            return "No pending invites.".into();
        }
        list.iter()
            .map(|i| {
                let state = if i["expired"].as_bool().unwrap_or(false) { "expired" } else { "expires" };
                let mut s = format!(
                    "{}  {state} {} UTC",
                    i["invite_id"].as_str().unwrap_or(""),
                    fmt_time(i["expires_at"].as_u64().unwrap_or(0))
                );
                if let Some(n) = i["name"].as_str() {
                    s.push_str(&format!("  name {n}"));
                }
                if let Some(n) = i["note"].as_str().filter(|n| !n.is_empty()) {
                    s.push_str(&format!("  note {n:?}"));
                }
                s
            })
            .collect::<Vec<_>>()
            .join("\n")
    });
    Ok(())
}

pub async fn revoke_invite(home: Home, out: Out, id: &str) -> Result<()> {
    let matches: Vec<_> =
        home.list_invites()?.into_iter().filter(|i| i.pending.invite_id.starts_with(id.trim())).collect();
    let invite_id = match matches.as_slice() {
        [] => bail!("no pending invite matches {id:?}; see `pqlnk invites`"),
        [i] => i.pending.invite_id.clone(),
        _ => bail!("{id:?} matches several invites; use a longer id"),
    };
    let mut ctx = Ctx::load(home)?;
    let path = format!("/v1/invites/{invite_id}");
    match ctx.relay.call::<serde_json::Value>(Method::DELETE, &path, None::<&()>).await {
        Ok(_) => {}
        Err(e) if matches!(status_of(&e), Some(404 | 410)) => {}
        Err(e) => return Err(e.context("revoking invite")),
    }
    let _lock = ctx.home.lock()?;
    ctx.home.delete_invite(&invite_id)?;
    out.print(&json!({ "revoked": invite_id }), || format!("Revoked invite {invite_id}."));
    Ok(())
}

pub async fn accept(
    home: Home,
    out: Out,
    link: &str,
    name: Option<String>,
    me: Option<String>,
    wait_secs: u64,
) -> Result<()> {
    if let Some(n) = &name {
        validate_alias(n)?;
    }
    if let Some(n) = &me {
        check_name(n)?;
    }
    let link = parse_link(link).map_err(|e| anyhow!("invalid invite link: {e}"))?;
    let link_relay = origin(&link.relay);

    let offer_resp: InviteResponse = Relay::anonymous(&link_relay)?
        .public(Method::GET, &format!("/v1/invites/{}", link.invite_id))
        .await
        .map_err(|e| match status_of(&e) {
            Some(404) => anyhow!("invite not found on {link_relay}; check the link"),
            Some(410) => anyhow!("this invite has expired or was already used; ask for a new link"),
            _ => e.context("fetching invite"),
        })?;
    let offer_bytes = unb64(&offer_resp.offer).map_err(|e| anyhow!("relay sent a bad offer: {e}"))?;
    let offer = open_offer(&link, &offer_bytes, now_ms()).map_err(|e| match e {
        pqlnk_core::Error::Expired => anyhow!("this invite has expired; ask for a new link"),
        e => anyhow!("invite offer is invalid: {e}"),
    })?;

    // No identity yet: create one on the link's relay, so joining needs no `init`.
    let created_identity = !home.has_identity();
    if created_identity {
        let idf = create_identity(&home, link_relay.clone(), true, me.unwrap_or_else(|| DEFAULT_ACCEPT_NAME.into()))?;
        if !out.json {
            eprintln!(
                "Created identity {} (name {:?}, relay {}) in {}",
                fingerprint(idf.identity().agent_id()),
                idf.name,
                idf.relay,
                home.root.display()
            );
        }
    } else if me.is_some() {
        process::warn("an identity already exists; ignoring --me");
    }
    // The PoC assumes both agents use the inviter's relay; adopt it if ours was only the default.
    let mut idf = home.load_identity()?;
    if origin(&idf.relay) != link_relay {
        if idf.relay_explicit {
            bail!(
                "this invite is for relay {link_relay} but your identity uses {}; both agents must use the same relay",
                idf.relay
            );
        }
        let _lock = home.lock()?;
        idf.relay = link_relay.clone();
        idf.relay_explicit = true;
        home.save_identity(&idf)?;
        home.clear_token()?;
    }
    let mut ctx = Ctx::load(home)?;
    if offer.agent_id == ctx.ident.agent_id() {
        bail!("this is your own invite; send the link to the other agent");
    }

    let my_bundle = ctx.idf.bundle(&ctx.ident);
    let (accept_bytes, pending) = accept_offer(&mut OsEntropy, &ctx.ident, &my_bundle, &link, &offer)?;
    let resp: AcceptResponse = ctx
        .relay
        .call(
            Method::POST,
            &format!("/v1/invites/{}/accept", link.invite_id),
            Some(&AcceptRequest { accept: b64(&accept_bytes) }),
        )
        .await
        .map_err(|e| match status_of(&e) {
            Some(409 | 410) => anyhow!("this invite has expired or was already used; ask for a new link"),
            Some(404) => anyhow!("invite not found on the relay; it may have been revoked"),
            _ => e.context("accepting invite"),
        })?;
    if resp.owner != offer.agent_id {
        bail!("relay reports invite owner {} but the invite was signed by {}; not pairing", resp.owner, offer.agent_id);
    }

    let contact = {
        let _lock = ctx.home.lock()?;
        ctx.home.save_join(&PendingJoin { pending, created_at: now_ms() })?;
        let mut contacts = ctx.home.load_contacts()?;
        let base = name.clone().unwrap_or_else(|| alias_from_name(&offer.bundle.name, &offer.agent_id));
        let alias = contacts.unique_alias(&base, &offer.agent_id);
        if name.as_deref().is_some_and(|n| n != alias) {
            process::warn(&format!("alias {base:?} is taken; using {alias:?}"));
        }
        let c = Contact {
            alias,
            agent_id: offer.agent_id.clone(),
            bundle: offer.bundle.clone(),
            status: Status::Pending,
            created_at: now_ms(),
        };
        // A stale session from an earlier pairing with this peer must not be used.
        ctx.home.delete_session(&offer.agent_id)?;
        contacts.upsert(c.clone());
        ctx.home.save_contacts(&contacts)?;
        c
    };
    if !out.json {
        let note = if offer.note.is_empty() { String::new() } else { format!("\n  note         {:?}", offer.note) };
        eprintln!(
            "Accepted invite from {}\n  fingerprint  {}\n  agent id     {}{note}",
            if offer.bundle.name.is_empty() { "(unnamed agent)" } else { &offer.bundle.name },
            fingerprint(&offer.agent_id),
            offer.agent_id
        );
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
    let mut status = Status::Pending;
    if wait_secs > 0 {
        loop {
            if let Err(e) = process::sync(&mut ctx, None).await {
                process::warn(&format!("{e:#}"));
            }
            status = ctx.home.load_contacts()?.by_agent(&offer.agent_id).map(|c| c.status).unwrap_or(Status::Pending);
            if status != Status::Pending || tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    let contact = ContactOut { status, ..contact_out(ctx.ident.agent_id(), &contact) };
    let v = json!({
        "status": status,
        "contact": contact,
        "inviter": {"name": offer.bundle.name, "agent_id": offer.agent_id, "fingerprint": fingerprint(&offer.agent_id)},
        "note": offer.note,
        "created_identity": created_identity,
    });
    out.print(&v, || match status {
        Status::Active => format!(
            "Paired with {} ({}).\nSafety code: {}\n\
             Compare it with the other side's human (out of band) to rule out a leaked link.",
            contact.alias, contact.fingerprint, contact.safety_code
        ),
        _ => format!(
            "Waiting for {} ({}) to confirm. It completes when they next sync; \
             your `sync`, `inbox`, `wait` or `listen` will pick it up.",
            contact.alias, contact.fingerprint
        ),
    });
    Ok(())
}

pub fn contacts(home: &Home, out: Out) -> Result<()> {
    let contacts = home.load_contacts()?;
    let me = my_agent_id(home)?;
    let list: Vec<ContactOut> = contacts.contacts.iter().map(|c| contact_out(&me, c)).collect();
    out.print(&json!({ "contacts": list }), || {
        if list.is_empty() {
            return "No contacts. Create an invite with `pqlnk invite` or accept one with `pqlnk accept LINK`.".into();
        }
        list.iter()
            .map(|c| {
                format!("{:<20} {}  {:<8}  safety {}", c.alias, c.fingerprint, status_word(c.status), c.safety_code)
            })
            .collect::<Vec<_>>()
            .join("\n")
    });
    Ok(())
}

pub fn rename(home: &Home, out: Out, contact: &str, alias: &str) -> Result<()> {
    validate_alias(alias)?;
    let _lock = home.lock()?;
    let mut contacts = home.load_contacts()?;
    let agent_id = contacts.resolve(contact)?.agent_id.clone();
    if contacts.alias_taken(alias, &agent_id) {
        bail!("alias {alias:?} is already used by another contact");
    }
    let c = contacts.by_agent_mut(&agent_id).expect("resolved contact exists");
    c.alias = alias.to_string();
    let c = contact_out(&my_agent_id(home)?, c);
    home.save_contacts(&contacts)?;
    out.print(&json!({ "contact": c }), || format!("Renamed {} to {}.", c.fingerprint, c.alias));
    Ok(())
}

pub async fn unpair(home: Home, out: Out, contact: &str) -> Result<()> {
    let mut ctx = Ctx::load(home)?;
    let c = ctx.home.load_contacts()?.resolve(contact)?.clone();
    let path = format!("/v1/pairings/{}", c.agent_id);
    match ctx.relay.call::<serde_json::Value>(Method::DELETE, &path, None::<&()>).await {
        Ok(_) => {}
        Err(e) if status_of(&e) == Some(404) => {}
        Err(e) => return Err(e.context("unpairing on the relay")),
    }
    let _lock = ctx.home.lock()?;
    let mut contacts = ctx.home.load_contacts()?;
    contacts.remove(&c.agent_id);
    ctx.home.save_contacts(&contacts)?;
    ctx.home.delete_session(&c.agent_id)?;
    ctx.home.delete_joins_for_peer(&c.agent_id)?;
    let c = contact_out(ctx.ident.agent_id(), &c);
    out.print(&json!({ "unpaired": c }), || format!("Unpaired {} ({}).", c.alias, c.fingerprint));
    Ok(())
}

fn read_body(words: &[String]) -> Result<String> {
    if !words.is_empty() {
        return Ok(words.join(" "));
    }
    let mut stdin = std::io::stdin();
    if stdin.is_terminal() {
        bail!("no message: pass it as arguments or pipe it on stdin");
    }
    let mut body = String::new();
    stdin.read_to_string(&mut body).context("reading message from stdin")?;
    if body.ends_with('\n') {
        body.pop();
        if body.ends_with('\r') {
            body.pop();
        }
    }
    Ok(body)
}

pub async fn send(home: Home, out: Out, contact: &str, words: &[String], kind: &str, re: Option<String>) -> Result<()> {
    if !MESSAGE_TYPES.contains(&kind) {
        bail!("unknown message type {kind:?}; use one of {}", MESSAGE_TYPES.join(", "));
    }
    let body = read_body(words)?;
    if body.is_empty() {
        bail!("message is empty");
    }
    let mut ctx = Ctx::load(home)?;
    let c = ctx.home.load_contacts()?.resolve(contact)?.clone();
    match c.status {
        Status::Active => {}
        Status::Pending => bail!(
            "pairing with {} is still pending: the inviter has not confirmed yet (run `pqlnk sync` later)",
            c.alias
        ),
        Status::Unpaired => bail!("{} unpaired; pair again with a new invite", c.alias),
    }
    let id = b64(&OsEntropy.bytes::<16>());
    let sent_at = now_ms();
    let pt = Plaintext { kind: kind.to_string(), body, re, sent_at, id: id.clone() };
    // Held from encrypt through the POST so concurrent sends cannot reuse or reorder ratchet steps.
    let _lock = ctx.home.lock()?;
    let mut session =
        ctx.home.load_session(&c.agent_id)?.ok_or_else(|| anyhow!("no session with {}; pair again", c.alias))?;
    let payload = session.encrypt(&mut OsEntropy, &pt)?;
    ctx.home.save_session(&session)?;
    drop(session);
    let req = SendRequest {
        to: c.agent_id.clone(),
        id: id.clone(),
        kind: api::KIND_MSG.into(),
        payload: b64(&payload),
        invite_id: None,
    };
    let sent = ctx.relay.call::<serde_json::Value>(Method::POST, "/v1/messages", Some(&req)).await;
    sent.map_err(|e| match status_of(&e) {
        Some(403) => anyhow!("the relay says you are not paired with {} (they may have unpaired; run `sync`)", c.alias),
        Some(429) => anyhow!("{}'s mailbox is full; try again later", c.alias),
        _ => e.context("sending message"),
    })?;
    let to = json!({"alias": c.alias, "agent_id": c.agent_id, "fingerprint": c.fingerprint()});
    let v = json!({"id": id, "to": to, "sent_at": sent_at});
    out.print(&v, || id.clone());
    Ok(())
}

pub fn verify(home: &Home, out: Out, contact: &str) -> Result<()> {
    let contacts = home.load_contacts()?;
    let c = contact_out(&my_agent_id(home)?, contacts.resolve(contact)?);
    out.print(&json!({ "contact": c, "safety_code": c.safety_code }), || {
        format!(
            "Safety code with {} ({}):\n\n  {}\n\nBoth sides see the same code. Compare it with the other side's human \
             over a channel you trust (call, chat).\nA mismatch means someone else accepted or intercepted the invite.",
            c.alias, c.fingerprint, c.safety_code
        )
    });
    Ok(())
}

fn print_items(out: Out, items: &[InboxItem], empty: &str) {
    out.print(&json!({ "messages": items }), || {
        if items.is_empty() { empty.to_string() } else { items.iter().map(human_item).collect::<Vec<_>>().join("\n") }
    });
}

pub async fn sync(home: Home, out: Out) -> Result<()> {
    let mut ctx = Ctx::load(home)?;
    let items = process::sync(&mut ctx, None).await?;
    let contacts = ctx.home.load_contacts()?;
    let items: Vec<_> = items.into_iter().map(|i| with_current_alias(i, &contacts)).collect();
    print_items(out, &items, "No new messages.");
    Ok(())
}

fn resolve_from(contacts: &Contacts, from: Option<&str>) -> Result<Option<String>> {
    from.map(|f| contacts.resolve(f).map(|c| c.agent_id.clone())).transpose()
}

pub struct InboxOpts {
    pub all: bool,
    pub from: Option<String>,
    pub limit: Option<usize>,
    pub no_sync: bool,
    pub ack: bool,
}

pub async fn inbox(home: Home, out: Out, opts: InboxOpts) -> Result<()> {
    let InboxOpts { all, from, limit, no_sync, ack } = opts;
    let from = resolve_from(&home.load_contacts()?, from.as_deref())?;
    let home = if no_sync {
        home
    } else {
        let mut ctx = Ctx::load(home)?;
        if let Err(e) = process::sync(&mut ctx, None).await {
            process::warn(&format!("could not sync, showing local messages: {e:#}"));
        }
        ctx.home
    };
    let contacts = home.load_contacts()?;
    let mut items: Vec<InboxItem> = home
        .list_inbox()?
        .into_iter()
        .filter(|i| all || !i.read)
        .filter(|i| from.as_ref().is_none_or(|f| &i.from.agent_id == f))
        .map(|i| with_current_alias(i, &contacts))
        .collect();
    if let Some(n) = limit {
        // Unread is a queue (oldest first); --all is history (most recent N).
        if all {
            items.drain(..items.len().saturating_sub(n));
        } else {
            items.truncate(n);
        }
    }
    if ack {
        let keys: Vec<_> = items.iter().map(item_key).collect();
        mark_read(&home, |i| keys.contains(&item_key(i)))?;
        items.iter_mut().for_each(|i| i.read = true);
    }
    print_items(out, &items, if all { "Inbox is empty." } else { "No unread messages." });
    Ok(())
}

/// Identifies an inbox item: ids are chosen by senders, so pair them with the sender.
fn item_key(i: &InboxItem) -> (String, String) {
    (i.from.agent_id.clone(), i.id.clone())
}

/// Marks unread inbox items matching `pick` read; returns how many changed.
fn mark_read(home: &Home, pick: impl Fn(&InboxItem) -> bool) -> Result<usize> {
    let _lock = home.lock()?;
    let mut n = 0;
    for mut item in home.list_inbox()? {
        if !item.read && pick(&item) {
            item.read = true;
            home.save_inbox(&item)?;
            n += 1;
        }
    }
    Ok(n)
}

pub fn ack(home: &Home, out: Out, ids: &[String], all: bool) -> Result<()> {
    if ids.is_empty() && !all {
        bail!("give message ids to acknowledge, or --all");
    }
    if !all {
        let items = home.list_inbox()?;
        if let Some(missing) = ids.iter().find(|id| !items.iter().any(|i| &i.id == *id)) {
            bail!("no message with id {missing:?} in the inbox");
        }
    }
    let n = mark_read(home, |i| all || ids.contains(&i.id))?;
    out.print(&json!({ "acked": n }), || format!("Marked {n} message{} read.", if n == 1 { "" } else { "s" }));
    Ok(())
}

pub async fn wait(home: Home, out: Out, timeout_secs: u64, from: Option<String>, ack: bool) -> Result<()> {
    let from = resolve_from(&home.load_contacts()?, from.as_deref())?;
    let mut ctx = Ctx::load(home)?;
    let matches = |i: &InboxItem| from.as_ref().is_none_or(|f| &i.from.agent_id == f);
    let mut found: Option<InboxItem> = None;
    let run = async {
        // Already-queued messages first, then live delivery.
        let synced = process::sync(&mut ctx, Some(&matches)).await?;
        if let Some(i) = synced.into_iter().find(|i| matches(i)) {
            found = Some(i);
            return Ok(());
        }
        live::run(&mut ctx, |i| {
            let hit = matches(i);
            if hit {
                found = Some(i.clone());
            }
            hit
        })
        .await
    };
    match tokio::time::timeout(Duration::from_secs(timeout_secs), run).await {
        Ok(r) => r?,
        Err(_) => return Err(Timeout(timeout_secs).into()),
    }
    let mut item = found.ok_or_else(|| anyhow!("wait ended without a message"))?;
    if ack {
        let key = item_key(&item);
        mark_read(&ctx.home, |i| item_key(i) == key)?;
        item.read = true;
    }
    out.item(&with_current_alias(item, &ctx.home.load_contacts()?));
    Ok(())
}

pub async fn listen(home: Home, out: Out) -> Result<()> {
    let mut ctx = Ctx::load(home)?;
    if !out.json {
        eprintln!("Listening on {} (Ctrl-C to stop)", ctx.relay.base);
    }
    let contacts_home = Home::new(ctx.home.root.clone());
    live::run(&mut ctx, |i| {
        let contacts = contacts_home.load_contacts().unwrap_or_default();
        out.item(&with_current_alias(i.clone(), &contacts));
        false
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::parse_ttl;

    #[test]
    fn ttl_parsing() {
        assert_eq!(parse_ttl("24h").unwrap(), 86_400_000);
        assert_eq!(parse_ttl("7d").unwrap(), 7 * 86_400_000);
        assert_eq!(parse_ttl("90").unwrap(), 90_000);
        assert_eq!(parse_ttl("30m").unwrap(), 1_800_000);
        assert!(parse_ttl("0h").is_err());
        assert!(parse_ttl("5w").is_err());
        assert!(parse_ttl("h").is_err());
    }
}
