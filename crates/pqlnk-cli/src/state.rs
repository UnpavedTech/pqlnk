//! Local state: identity, contacts, sessions, pending pairings, inbox and token (docs/CLI.md "Local state layout").

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use pqlnk_core::identity::{IdentitySeeds, fingerprint};
use pqlnk_core::pairing::{InviterPending, JoinerPending};
use pqlnk_core::{Bundle, Identity, Session};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const DEFAULT_RELAY: &str = "https://pqlnk.com";
const SEEN_TTL_MS: u64 = 35 * 24 * 3600 * 1000;

pub struct Home {
    pub root: PathBuf,
}

/// Holds the advisory lock on `<home>/lock` until dropped.
pub struct LockGuard(#[allow(dead_code)] File);

#[derive(Clone, Serialize, Deserialize)]
pub struct IdentityFile {
    pub v: u32,
    pub seeds: IdentitySeeds,
    #[serde(default)]
    pub name: String,
    pub relay: String,
    /// False when `init` fell back to the default relay; `accept` may then adopt the link's relay.
    #[serde(default)]
    pub relay_explicit: bool,
    pub created_at: u64,
}

impl IdentityFile {
    pub fn identity(&self) -> Identity {
        Identity::from_seeds(self.seeds.clone())
    }

    pub fn bundle(&self, id: &Identity) -> Bundle {
        id.bundle(&self.name, &self.relay, self.created_at)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pending,
    Active,
    /// The relay reported an unpair. Unauthenticated, so the session is kept until `pqlnk unpair`.
    Unpaired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Contact {
    pub alias: String,
    pub agent_id: String,
    pub bundle: Bundle,
    pub status: Status,
    pub created_at: u64,
}

impl Contact {
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.agent_id)
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct Contacts {
    pub contacts: Vec<Contact>,
}

/// An outgoing invite awaiting accept.
#[derive(Serialize, Deserialize)]
pub struct PendingInvite {
    pub pending: InviterPending,
    #[serde(default)]
    pub alias: Option<String>,
    pub created_at: u64,
}

/// A confirm computed for an accepted invite, kept until the relay takes it so a retry resends the same one.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredConfirm {
    pub invite_id: String,
    pub peer: String,
    pub id: String,
    pub payload: String,
}

#[derive(Serialize, Deserialize)]
pub struct PendingJoin {
    pub pending: JoinerPending,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    pub alias: String,
    pub agent_id: String,
    pub fingerprint: String,
}

/// A decrypted message or pairing event. This is also the `--json` output shape.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboxItem {
    pub id: String,
    pub from: Peer,
    #[serde(rename = "type")]
    pub kind: String,
    pub re: Option<String>,
    pub sent_at: u64,
    pub received_at: u64,
    pub read: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untrusted_content: Option<String>,
    /// Set on `paired` events: compare it with the peer's human out of band.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_code: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Token {
    pub relay: String,
    pub agent_id: String,
    pub token: String,
    pub expires_at: u64,
}

/// `(from, id)` pairs already processed, for at-least-once delivery dedupe.
#[derive(Default, Serialize, Deserialize)]
pub struct Seen {
    pub seen: BTreeMap<String, u64>,
}

impl Seen {
    fn key(from: &str, id: &str) -> String {
        format!("{from}:{id}")
    }

    pub fn contains(&self, from: &str, id: &str) -> bool {
        self.seen.contains_key(&Self::key(from, id))
    }

    pub fn insert(&mut self, from: &str, id: &str, now: u64) {
        self.seen.retain(|_, t| now.saturating_sub(*t) < SEEN_TTL_MS);
        self.seen.insert(Self::key(from, id), now);
    }
}

pub fn is_agent_id(s: &str) -> bool {
    s.len() == 52 && s.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

pub fn is_invite_id(s: &str) -> bool {
    s.len() == 26 && s.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// Message ids are sender-chosen; only accept base64url-safe ids so they are safe in file names.
pub fn is_message_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Writes `data` to `path` via a temp file and rename, mode 0600, so readers never see a partial file.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or_else(|| anyhow!("bad path {}", path.display()))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let mut rnd = [0u8; 6];
    getrandom::fill(&mut rnd).map_err(|e| anyhow!("randomness: {e}"))?;
    let tmp = dir.join(format!(".{name}.{}.{}.tmp", std::process::id(), pqlnk_core::encoding::b64(&rnd)));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let result = (|| {
        let mut f = opts.open(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
        // Make the rename itself durable (ratchet state must never roll back after a send).
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut data = serde_json::to_vec_pretty(value)?;
    data.push(b'\n');
    write_atomic(path, &data)
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(data) => Ok(Some(serde_json::from_slice(&data).with_context(|| format!("parse {}", path.display()))?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

fn create_dir_private(path: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(path).with_context(|| format!("create {}", path.display()))
}

fn list_json<T: DeserializeOwned>(dir: &Path) -> Result<Vec<T>> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", dir.display())),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let is_json = path.extension().is_some_and(|e| e == "json");
        let hidden = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.'));
        if is_json && !hidden {
            out.extend(read_json(&path)?);
        }
    }
    Ok(out)
}

impl Home {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// `--home`, else `PQLNK_HOME` (handled by clap), else the OS local data dir.
    pub fn default_root() -> Result<PathBuf> {
        Ok(dirs::data_local_dir().ok_or_else(|| anyhow!("no local data directory; pass --home"))?.join("pqlnk"))
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for d in ["", "sessions", "pending/invites", "pending/joins", "pending/confirms", "inbox"] {
            create_dir_private(&self.p(d))?;
        }
        Ok(())
    }

    pub fn lock(&self) -> Result<LockGuard> {
        self.ensure_dirs()?;
        let path = self.p("lock");
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(false).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let f = opts.open(&path).with_context(|| format!("open {}", path.display()))?;
        fs4::FileExt::lock(&f).with_context(|| format!("lock {}", path.display()))?;
        Ok(LockGuard(f))
    }

    // Identity

    pub fn has_identity(&self) -> bool {
        self.p("identity.json").exists()
    }

    pub fn load_identity(&self) -> Result<IdentityFile> {
        read_json(&self.p("identity.json"))?.ok_or_else(|| {
            anyhow!("no identity in {}; run `pqlnk accept LINK` or `pqlnk init` first", self.root.display())
        })
    }

    pub fn save_identity(&self, f: &IdentityFile) -> Result<()> {
        write_json(&self.p("identity.json"), f)
    }

    // Contacts

    pub fn load_contacts(&self) -> Result<Contacts> {
        Ok(read_json(&self.p("contacts.json"))?.unwrap_or_default())
    }

    pub fn save_contacts(&self, c: &Contacts) -> Result<()> {
        write_json(&self.p("contacts.json"), c)
    }

    // Sessions

    fn session_path(&self, peer: &str) -> Result<PathBuf> {
        if !is_agent_id(peer) {
            bail!("invalid agent id {peer:?}");
        }
        Ok(self.p("sessions").join(format!("{peer}.json")))
    }

    pub fn load_session(&self, peer: &str) -> Result<Option<Session>> {
        read_json(&self.session_path(peer)?)
    }

    pub fn save_session(&self, s: &Session) -> Result<()> {
        write_json(&self.session_path(&s.peer)?, s)
    }

    pub fn delete_session(&self, peer: &str) -> Result<()> {
        remove_if_exists(&self.session_path(peer)?)
    }

    // Pending invites (inviter side)

    fn invite_path(&self, id: &str) -> Result<PathBuf> {
        if !is_invite_id(id) {
            bail!("invalid invite id {id:?}");
        }
        Ok(self.p("pending/invites").join(format!("{id}.json")))
    }

    pub fn list_invites(&self) -> Result<Vec<PendingInvite>> {
        let mut v: Vec<PendingInvite> = list_json(&self.p("pending/invites"))?;
        v.sort_by_key(|i| i.created_at);
        Ok(v)
    }

    pub fn load_invite(&self, id: &str) -> Result<Option<PendingInvite>> {
        read_json(&self.invite_path(id)?)
    }

    pub fn save_invite(&self, i: &PendingInvite) -> Result<()> {
        write_json(&self.invite_path(&i.pending.invite_id)?, i)
    }

    pub fn delete_invite(&self, id: &str) -> Result<()> {
        remove_if_exists(&self.invite_path(id)?)
    }

    // Pending joins (joiner side)

    fn join_path(&self, id: &str) -> Result<PathBuf> {
        if !is_invite_id(id) {
            bail!("invalid invite id {id:?}");
        }
        Ok(self.p("pending/joins").join(format!("{id}.json")))
    }

    pub fn list_joins(&self) -> Result<Vec<PendingJoin>> {
        list_json(&self.p("pending/joins"))
    }

    pub fn load_join(&self, id: &str) -> Result<Option<PendingJoin>> {
        read_json(&self.join_path(id)?)
    }

    pub fn join_for_peer(&self, peer: &str) -> Result<Option<PendingJoin>> {
        Ok(self.list_joins()?.into_iter().find(|j| j.pending.peer == peer))
    }

    pub fn save_join(&self, j: &PendingJoin) -> Result<()> {
        write_json(&self.join_path(&j.pending.invite_id)?, j)
    }

    pub fn delete_join(&self, id: &str) -> Result<()> {
        remove_if_exists(&self.join_path(id)?)
    }

    // Confirms awaiting delivery (inviter side)

    fn confirm_path(&self, id: &str) -> Result<PathBuf> {
        if !is_invite_id(id) {
            bail!("invalid invite id {id:?}");
        }
        Ok(self.p("pending/confirms").join(format!("{id}.json")))
    }

    pub fn load_confirm(&self, invite_id: &str) -> Result<Option<StoredConfirm>> {
        read_json(&self.confirm_path(invite_id)?)
    }

    pub fn save_confirm(&self, c: &StoredConfirm) -> Result<()> {
        write_json(&self.confirm_path(&c.invite_id)?, c)
    }

    pub fn delete_confirm(&self, invite_id: &str) -> Result<()> {
        remove_if_exists(&self.confirm_path(invite_id)?)
    }

    pub fn delete_joins_for_peer(&self, peer: &str) -> Result<()> {
        for j in self.list_joins()? {
            if j.pending.peer == peer {
                self.delete_join(&j.pending.invite_id)?;
            }
        }
        Ok(())
    }

    // Inbox

    fn inbox_path(&self, item: &InboxItem) -> Result<PathBuf> {
        if !is_message_id(&item.id) || !is_agent_id(&item.from.agent_id) {
            bail!("invalid inbox item id");
        }
        // The sender prefix keeps ids chosen by different peers from colliding.
        let short = &item.from.agent_id[..8];
        Ok(self.p("inbox").join(format!("{}-{}-{}.json", item.received_at, short, item.id)))
    }

    /// All inbox items, oldest first.
    pub fn list_inbox(&self) -> Result<Vec<InboxItem>> {
        let mut v: Vec<InboxItem> = list_json(&self.p("inbox"))?;
        v.sort_by(|a, b| (a.received_at, &a.id).cmp(&(b.received_at, &b.id)));
        Ok(v)
    }

    pub fn save_inbox(&self, item: &InboxItem) -> Result<()> {
        write_json(&self.inbox_path(item)?, item)
    }

    // Seen set and token

    pub fn load_seen(&self) -> Result<Seen> {
        Ok(read_json(&self.p("seen.json"))?.unwrap_or_default())
    }

    pub fn save_seen(&self, s: &Seen) -> Result<()> {
        write_json(&self.p("seen.json"), s)
    }

    pub fn load_token(&self) -> Result<Option<Token>> {
        // A corrupt token cache is not worth failing over: log in again.
        Ok(read_json(&self.p("token.json")).unwrap_or(None))
    }

    pub fn save_token(&self, t: &Token) -> Result<()> {
        write_json(&self.p("token.json"), t)
    }

    pub fn clear_token(&self) -> Result<()> {
        remove_if_exists(&self.p("token.json"))
    }
}

impl Contacts {
    fn live(&self) -> impl Iterator<Item = &Contact> {
        self.contacts.iter()
    }

    pub fn by_agent(&self, agent_id: &str) -> Option<&Contact> {
        self.contacts.iter().find(|c| c.agent_id == agent_id)
    }

    pub fn by_agent_mut(&mut self, agent_id: &str) -> Option<&mut Contact> {
        self.contacts.iter_mut().find(|c| c.agent_id == agent_id)
    }

    /// Resolves an alias, a full agent id, a unique agent id prefix, or a fingerprint like `abcd-efgh`.
    pub fn resolve(&self, query: &str) -> Result<&Contact> {
        let q = query.trim();
        if q.is_empty() {
            bail!("empty contact name");
        }
        if let Some(c) = self.live().find(|c| c.alias == q) {
            return Ok(c);
        }
        let lower = q.to_ascii_lowercase().replace('-', "");
        if let Some(c) = self.live().find(|c| c.agent_id == lower) {
            return Ok(c);
        }
        let matches: Vec<&Contact> = self.live().filter(|c| c.agent_id.starts_with(&lower)).collect();
        match matches.as_slice() {
            [] => bail!("no contact matches {q:?}; see `pqlnk contacts`"),
            [c] => Ok(c),
            many => {
                let names: Vec<&str> = many.iter().map(|c| c.alias.as_str()).collect();
                bail!("{q:?} matches several contacts ({}); use an alias or a longer id", names.join(", "))
            }
        }
    }

    pub fn alias_taken(&self, alias: &str, except_agent: &str) -> bool {
        self.live().any(|c| c.alias == alias && c.agent_id != except_agent)
    }

    /// Returns `base`, or `base-2`, `base-3`... so no other live contact has the same alias.
    pub fn unique_alias(&self, base: &str, except_agent: &str) -> String {
        if !self.alias_taken(base, except_agent) {
            return base.to_string();
        }
        (2..).map(|n| format!("{base}-{n}")).find(|a| !self.alias_taken(a, except_agent)).unwrap()
    }

    pub fn remove(&mut self, agent_id: &str) {
        self.contacts.retain(|c| c.agent_id != agent_id);
    }

    /// Adds or replaces the contact for `c.agent_id`.
    pub fn upsert(&mut self, c: Contact) {
        match self.by_agent_mut(&c.agent_id) {
            Some(existing) => *existing = c,
            None => self.contacts.push(c),
        }
    }
}

/// Checks a user-chosen alias: short, printable and free of whitespace so it is easy to type in a shell.
pub fn validate_alias(alias: &str) -> Result<()> {
    if alias.is_empty() || alias.chars().count() > 64 {
        bail!("alias must be 1 to 64 characters");
    }
    if alias.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("alias cannot contain spaces or control characters");
    }
    Ok(())
}

/// Turns a peer's bundle name into an alias candidate, falling back to its fingerprint.
pub fn alias_from_name(name: &str, agent_id: &str) -> String {
    let cleaned: String =
        name.split_whitespace().collect::<Vec<_>>().join("-").chars().filter(|c| !c.is_control()).take(48).collect();
    if cleaned.is_empty() { fingerprint(agent_id) } else { cleaned }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqlnk_core::OsEntropy;

    fn tmp_home(label: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("pqlnk-state-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let h = Home::new(dir);
        h.ensure_dirs().unwrap();
        h
    }

    fn contact(alias: &str, status: Status) -> Contact {
        let id = Identity::generate(&mut OsEntropy);
        Contact {
            alias: alias.into(),
            agent_id: id.agent_id().to_string(),
            bundle: id.bundle(alias, "https://r.test", 1),
            status,
            created_at: 1,
        }
    }

    #[test]
    fn atomic_write_replaces_and_leaves_no_temp_files() {
        let h = tmp_home("atomic");
        let path = h.root.join("x.json");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        let names: Vec<_> = fs::read_dir(&h.root).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert!(names.iter().all(|n| !n.to_string_lossy().ends_with(".tmp")), "{names:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(h.root.join("sessions")).unwrap().permissions().mode() & 0o777, 0o700);
        }
        fs::remove_dir_all(&h.root).unwrap();
    }

    #[test]
    fn json_roundtrip_and_missing_files() {
        let h = tmp_home("json");
        assert!(h.load_contacts().unwrap().contacts.is_empty());
        assert!(h.load_identity().is_err());
        let mut c = Contacts::default();
        c.upsert(contact("alice", Status::Active));
        h.save_contacts(&c).unwrap();
        assert_eq!(h.load_contacts().unwrap().contacts[0].alias, "alice");
        fs::remove_dir_all(&h.root).unwrap();
    }

    #[test]
    fn resolve_by_alias_id_prefix_and_fingerprint() {
        let mut c = Contacts::default();
        let alice = contact("alice", Status::Active);
        let bob = contact("bob", Status::Pending);
        let gone = contact("gone", Status::Unpaired);
        let gid = gone.agent_id.clone();
        let (aid, bid) = (alice.agent_id.clone(), bob.agent_id.clone());
        c.upsert(alice);
        c.upsert(bob);
        c.upsert(gone);

        assert_eq!(c.resolve("alice").unwrap().agent_id, aid);
        assert_eq!(c.resolve(&bid).unwrap().alias, "bob");
        assert_eq!(c.resolve(&aid[..10]).unwrap().alias, "alice");
        assert_eq!(c.resolve(&fingerprint(&aid)).unwrap().alias, "alice");
        assert_eq!(c.resolve(&aid.to_ascii_uppercase()).unwrap().alias, "alice");
        assert_eq!(c.resolve("gone").unwrap().status, Status::Unpaired, "unpaired contacts still resolve");
        c.remove(&gid);
        assert!(c.resolve("gone").is_err(), "removed contacts do not resolve");
        assert!(c.resolve("nobody").is_err());
        assert!(c.resolve("").is_err());
    }

    #[test]
    fn resolve_rejects_ambiguous_prefix() {
        let mut c = Contacts::default();
        let mut a = contact("alice", Status::Active);
        let mut b = contact("bob", Status::Active);
        a.agent_id = format!("aaaa{}", &a.agent_id[4..]);
        b.agent_id = format!("aaab{}", &b.agent_id[4..]);
        c.upsert(a);
        c.upsert(b);
        let err = c.resolve("aaa").unwrap_err().to_string();
        assert!(err.contains("several"), "{err}");
        assert_eq!(c.resolve("aaab").unwrap().alias, "bob");
    }

    #[test]
    fn aliases_are_made_unique() {
        let mut c = Contacts::default();
        let a = contact("agent", Status::Active);
        let aid = a.agent_id.clone();
        c.upsert(a);
        assert_eq!(c.unique_alias("agent", "other"), "agent-2");
        assert_eq!(c.unique_alias("agent", &aid), "agent", "a contact does not collide with itself");
        c.upsert(contact("agent-2", Status::Active));
        assert_eq!(c.unique_alias("agent", "other"), "agent-3");
        let g = contact("free", Status::Unpaired);
        let gid = g.agent_id.clone();
        c.upsert(g);
        assert_eq!(c.unique_alias("free", "other"), "free-2");
        c.remove(&gid);
        assert_eq!(c.unique_alias("free", "other"), "free", "removed contacts release their alias");
    }

    #[test]
    fn alias_rules() {
        assert!(validate_alias("bob").is_ok());
        assert!(validate_alias("bob smith").is_err());
        assert!(validate_alias("").is_err());
        assert_eq!(alias_from_name("Alice's  agent", "abcdefghij"), "Alice's-agent");
        assert_eq!(alias_from_name("  ", "abcdefghijklmnopqrstuvwxyz"), fingerprint("abcdefghijklmnopqrstuvwxyz"));
    }

    #[test]
    fn seen_dedupes_and_prunes() {
        let mut s = Seen::default();
        s.insert("a", "1", 1000);
        assert!(s.contains("a", "1"));
        assert!(!s.contains("b", "1"));
        s.insert("a", "2", 1000 + SEEN_TTL_MS + 1);
        assert!(!s.contains("a", "1"));
        assert!(s.contains("a", "2"));
    }

    #[test]
    fn id_validation() {
        assert!(is_message_id("Zk3-_a"));
        assert!(!is_message_id("../etc"));
        assert!(!is_agent_id("short"));
        assert!(is_invite_id("abcdefghijklmnopqrstuvwxyz"));
    }
}
