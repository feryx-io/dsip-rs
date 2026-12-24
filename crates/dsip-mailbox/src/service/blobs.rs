//! The blobs this mailbox holds: the files, whose each is, how much each identity and the service have, and the requests
//! that put them here and take them out.
//!
//! Spec: M§5.6 (upload), M§8.4 (fetch by hash; rule 6, a member mailbox's own copy; "How long a ratchet tree is kept"),
//! M§4.4 (the quota is the owner's: its items and its blobs).
//! Impl: one file per SHA-256, held for each identity that uploaded it or whose items name it. Each of them is charged its
//! size, though it is stored once: what one identity has left must not say whether another has a blob. A hold ends by
//! itself only for a ratchet tree, and only when its own identity named the blob as one.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Digest as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;

use dsip_core::envelope;
use dsip_transport::limits::Rate;
use dsip_transport::outbound::{destination, Addresses, Client, Places};
use dsip_transport::resolver::Fetches;
use dsip_transport::now_s;

use super::{fetch_documents, hex, is_sha256, Service, RETRY_FIRST_S, RETRY_MAX_S};
use crate::kept::KeptMap;
use crate::verify::delegated_identity;
use crate::{http, wire};

/// The time a blob, or a ratchet tree, has to arrive from another host. Impl: 16 MiB, the default largest, at 1 Mbit/s;
/// what does not arrive in that time is tried again as from a host that did not answer.
const FETCH_TIME: Duration = Duration::from_secs(150);
/// Fetches under way at once, and to one host. Impl: each may hold a blob of the largest size in memory; eight are 128 MiB
/// at the defaults, and one host that answers slowly leaves six places to the others.
const FETCHES: (usize, usize) = (8, 2);
/// Fetches that wait for a place; past it one is tried again later.
const FETCHES_WAITING: usize = 64;
/// How long a copy waits for a place before it is tried again later, and how long a deposit waits for the tree it names.
const PLACE_WAIT: (Duration, Duration) = (Duration::from_secs(60), Duration::from_secs(5));
/// Copies one identity may have waiting to be tried again. Impl: a message has 16 blobs at the most, so these are the
/// attachments of 64 messages whose sender's mailbox is away. Past it a blob stays where its item says it is.
const COPIES_WAITING: usize = 1_024;
/// The longest a copy may take, its waits included, seconds.
pub(super) const COPY_MOST_S: i64 = 300;
/// How long a transfer may stand still in either direction.
const STILL: Duration = Duration::from_secs(30);
/// The slowest upload that is waited for, bytes a second, besides a minute. Impl: a tenth of a poor mobile uplink.
const SLOWEST: u64 = 8_192;

/// A blob held here.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Held {
    pub(super) size: i64,
    /// The identities it is held for; for each, when a deposit last named it, if that identity named it as a ratchet tree.
    /// None at all: a blob from before this was kept, which stays.
    pub(super) owners: BTreeMap<String, Option<i64>>,
}

/// Bytes set aside for blobs on their way, by identity.
type Reservations = Arc<StdMutex<HashMap<String, i64>>>;

/// Bytes set aside for one blob, given back when it is dropped.
#[derive(Debug)]
pub(super) struct Reserved {
    of: Reservations,
    owner: String,
    size: i64,
}

impl Drop for Reserved {
    fn drop(&mut self) {
        let mut of = self.of.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = of.get_mut(&self.owner) {
            *n -= self.size;
            if *n <= 0 {
                of.remove(&self.owner);
            }
        }
    }
}

/// The index of the blob directory.
#[derive(Debug)]
pub(super) struct Blobs {
    dir: PathBuf,
    pub(super) held: KeptMap<String, Held>,
    used: HashMap<String, i64>,
    total: i64,
    reserved: Reservations,
    /// The most bytes of blobs in all; 0: no bound.
    disk_bytes: i64,
    /// Being copied here now, by identity and hash.
    copying: HashSet<(String, String)>,
    pub(super) places: Arc<Places>,
}

impl Blobs {
    /// The blobs in `dir`, as files: whose they are is loaded after ([`Blobs::load`]). What an upload or a copy left when
    /// the service stopped is removed.
    pub(super) fn open(dir: PathBuf, disk_bytes: i64) -> std::io::Result<Blobs> {
        std::fs::create_dir_all(&dir)?;
        let mut b = Blobs { dir, held: KeptMap::default(), used: HashMap::new(), total: 0, reserved: Reservations::default(), disk_bytes,
            copying: HashSet::new(), places: Arc::new(Places::new(FETCHES.0, FETCHES.1, FETCHES_WAITING)) };
        for e in std::fs::read_dir(&b.dir)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(meta) = e.metadata() else { continue };
            if is_sha256(&name) && meta.is_file() {
                b.total += meta.len() as i64;
                b.held.load(name, Held { size: meta.len() as i64, owners: BTreeMap::new() });
            } else if name.ends_with(".part") {
                let _ = std::fs::remove_file(e.path());
            }
        }
        Ok(b)
    }

    /// Whose a blob is, as it was saved. One whose file is gone is not held.
    pub(super) fn load(&mut self, sha: &str, owners: BTreeMap<String, Option<i64>>) {
        let sha = sha.to_string();
        match self.held.quietly(&sha) {
            Some(h) => {
                for o in owners.keys() {
                    *self.used.entry(o.clone()).or_default() += h.size;
                }
                h.owners = owners;
            }
            None => self.held.mark(&sha),
        }
    }

    pub(super) fn path(&self, sha: &str) -> PathBuf {
        self.dir.join(sha)
    }

    pub(super) fn has(&self, sha: &str) -> bool {
        self.held.contains_key(sha)
    }

    /// Whether `owner` may count on the blob being here: it is held for it, or for nobody in particular.
    pub(super) fn has_for(&self, sha: &str, owner: &str) -> bool {
        self.held.get(sha).is_some_and(|h| h.owners.is_empty() || h.owners.contains_key(owner))
    }

    /// Bytes of the blobs held for `owner`, and of those on their way.
    pub(super) fn used(&self, owner: &str) -> i64 {
        let reserved = self.reserved.lock().unwrap_or_else(|e| e.into_inner()).get(owner).copied().unwrap_or(0);
        self.used.get(owner).copied().unwrap_or(0) + reserved
    }

    /// The most bytes there may be; 0: no bound.
    pub(super) fn disk_bytes(&self) -> i64 {
        self.disk_bytes
    }

    /// Bytes on disk.
    pub(super) fn total(&self) -> i64 {
        self.total
    }

    /// Whether `size` more bytes fit on the disk set aside for blobs, with those on their way.
    pub(super) fn fits(&self, size: i64) -> bool {
        let reserved: i64 = self.reserved.lock().unwrap_or_else(|e| e.into_inner()).values().sum();
        self.disk_bytes <= 0 || self.total + reserved + size <= self.disk_bytes
    }

    fn reserve(&self, owner: &str, size: i64) -> Reserved {
        *self.reserved.lock().unwrap_or_else(|e| e.into_inner()).entry(owner.to_string()).or_default() += size;
        Reserved { of: self.reserved.clone(), owner: owner.to_string(), size }
    }

    /// The blob `sha` is on disk, `size` bytes, and held for `owner`.
    pub(super) fn hold(&mut self, sha: &str, size: i64, owner: &str) {
        let sha = sha.to_string();
        if !self.held.contains_key(&sha) {
            self.total += size;
            self.held.insert(sha.clone(), Held { size, owners: BTreeMap::new() });
        }
        let h = self.held.get_mut(&sha).expect("held");
        if let std::collections::btree_map::Entry::Vacant(e) = h.owners.entry(owner.to_string()) {
            e.insert(None);
            *self.used.entry(owner.to_string()).or_default() += h.size;
        }
    }

    /// Have the file of `sha`: it is here, or `written` becomes it.
    fn take(&self, sha: &str, written: Option<Partial>) -> bool {
        let keep = |p: Partial| p.keep(&self.path(sha)).map_err(|e| tracing::warn!("keeping blob {sha}: {e}")).is_ok();
        self.has(sha) || written.is_some_and(keep)
    }

    /// `sha` is no longer held for `owner`; with the last hold goes the file. Whether it went.
    pub(super) fn let_go(&mut self, sha: &str, owner: &str) -> bool {
        let sha = sha.to_string();
        if !self.held.get(&sha).is_some_and(|h| h.owners.contains_key(owner)) {
            return false;
        }
        let h = self.held.get_mut(&sha).expect("held");
        h.owners.remove(owner);
        let (size, last) = (h.size, h.owners.is_empty());
        if let Some(n) = self.used.get_mut(owner) {
            *n -= size;
            if *n <= 0 {
                self.used.remove(owner);
            }
        }
        if last {
            self.held.remove(&sha);
            self.total -= size;
            let _ = std::fs::remove_file(self.dir.join(&sha));
        }
        last
    }

    /// Everything held for `owner` goes. Returns how many files went.
    pub(super) fn release(&mut self, owner: &str) -> usize {
        let of: Vec<String> = self.held.iter().filter(|(_, h)| h.owners.contains_key(owner)).map(|(sha, _)| sha.clone()).collect();
        of.iter().filter(|sha| self.let_go(sha, owner)).count()
    }

    /// `by` named `sha` as a ratchet tree at `now`: from then on its own hold is a tree's, which ends. A hold that is one
    /// already lasts from now, whoever names the tree (M§8.4: "since a deposit last named it").
    pub(super) fn named_as_tree(&mut self, sha: &str, by: &str, now: i64) {
        let sha = sha.to_string();
        // to the minute is enough of a retention of days, and most frames then change nothing
        let stale = |at: &Option<i64>, who: &str| match at {
            Some(at) => now - at >= 60,
            None => who == by,
        };
        if self.held.get(&sha).is_some_and(|h| h.owners.iter().any(|(who, at)| stale(at, who))) {
            for (who, at) in self.held.get_mut(&sha).expect("held").owners.iter_mut() {
                if stale(at, who) {
                    *at = Some(now);
                }
            }
        }
    }

    /// The tree holds whose retention has passed, by hash and identity.
    pub(super) fn ended(&self, now: i64, retention: i64) -> Vec<(String, String)> {
        self.held.iter()
            .flat_map(|(sha, h)| h.owners.iter().filter(|(_, at)| at.is_some_and(|at| now - at >= retention)).map(move |(who, _)| (sha.clone(), who.clone())))
            .collect()
    }

    /// Every entry is to be saved: a state an earlier release wrote.
    pub(super) fn all_changed(&mut self) {
        for sha in self.held.keys().cloned().collect::<Vec<_>>() {
            self.held.mark(&sha);
        }
    }
}

/// Where an upload or a copy is written until it is whole; removed when it is dropped before that.
struct Partial(PathBuf);

impl Partial {
    /// A new file in `dir`. No two are the same, so two uploads of one blob do not write into each other.
    fn new(dir: &Path) -> std::io::Result<(Partial, std::fs::File)> {
        let path = dir.join(format!(".{:032x}.part", rand::random::<u128>()));
        let file = std::fs::File::create(&path)?;
        Ok((Partial(path), file))
    }

    /// It is whole: `file`, its contents, is on the disk before this returns.
    async fn whole(self, file: std::fs::File) -> std::io::Result<Partial> {
        tokio::task::spawn_blocking(move || file.sync_all().map(|()| self)).await.map_err(std::io::Error::other)?
    }

    /// Make it the blob at `to`, on the disk before this returns. Done with the service locked, in one step with saying whose
    /// the blob is: until then another that lets go of the same blob would take the file away.
    fn keep(self, to: &Path) -> std::io::Result<()> {
        std::fs::rename(&self.0, to)?;
        to.parent().map_or(Ok(()), |dir| std::fs::File::open(dir)?.sync_all())
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Service {
    /// Bytes counted against `identity`'s quota: its items, its blobs and those on their way (M§4.4).
    pub(super) fn used_by(&self, identity: &str) -> i64 {
        self.owned.get(identity).map_or(0, |o| o.mailbox.used_bytes()) + self.blobs.used(identity)
    }

    /// The owner's machine counts its items; tell it how much of the quota its blobs leave them.
    pub(super) fn requota(&mut self, identity: &str) {
        let left = (self.quota_bytes - self.blobs.used(identity)).max(0);
        if let Some(o) = self.owned.get_mut(identity) {
            o.mailbox.quietly().set_quota(Some(left));
        }
    }

    /// Room for a blob of `size` for `owner`, in its quota and on the disk; `None` when there is none.
    fn room_for(&self, owner: &str, size: i64) -> Option<Reserved> {
        (self.used_by(owner) + size <= self.quota_bytes && self.blobs.fits(size)).then(|| self.blobs.reserve(owner, size))
    }

    /// Put off copying `entry` for `owner` until `delay` seconds from now.
    fn copy_later(&mut self, owner: &str, entry: &Value, attempt: i64, delay: i64) {
        let key = (owner.to_string(), entry["sha256"].as_str().unwrap_or("").to_string());
        let of = (key.0.clone(), String::new())..;
        if !self.replicate_later.contains_key(&key) && self.replicate_later.range(of).take_while(|((o, _), _)| *o == key.0).count() >= COPIES_WAITING {
            tracing::info!("not replicating {}: {COPIES_WAITING} others of {owner} wait to be tried again", entry["uri"]);
            return;
        }
        self.replicate_later.insert(key, (entry.clone(), attempt, now_s() + delay));
    }

    /// End the holds of ratchet trees this mailbox no longer has to keep, as the pinned `tree_retain` decides.
    ///
    /// Spec: M§8.4 "How long a ratchet tree is kept" (2.0, spec-gap 211) — a tree no stored item names is deleted once
    /// `blob_retention_s` has passed since a deposit last named it, and then no longer counts against a quota.
    /// Impl: only the hold of an identity that named the blob as a `ratchet_tree_blob` ends here; a content blob stays until
    /// its owner goes (spec-gap 130). An item still being fanned out counts as stored, and so does one that names the blob
    /// in its manifest.
    pub(super) fn drop_old_trees(&mut self, now: i64) {
        let ended = self.blobs.ended(now, self.blob_retention);
        let mut changed = false;
        for (sha, owner) in ended {
            let named = self.owned.get(&owner).is_some_and(|o| o.store.names_blob(&sha)) || self.hosting.names_blob(&sha);
            let named_at = self.blobs.held.get(&sha).and_then(|h| h.owners.get(&owner).copied().flatten());
            let v = dsip_messaging::mailbox::tree_retain(&json!({"now": now, "named_at": named_at, "named_by_item": named,
                "blob_retention_s": self.blob_retention}));
            if v["keep"] == json!(true) {
                continue;
            }
            changed = true;
            if self.blobs.let_go(&sha, &owner) {
                tracing::info!("ratchet tree {sha}: no item names it and its retention has passed: deleted");
            }
            self.requota(&owner);
        }
        if changed {
            self.persist();
        }
    }
}

/// HTTPS for the blobs and ratchet trees other hosts have, trusting the service's `--ca`, read when used (it may be
/// written after startup, as for peer connections).
pub(super) fn client(ca: Option<&Path>, addresses: Addresses) -> Option<Client> {
    let roots = match ca {
        Some(ca) => reqwest::Certificate::from_pem_bundle(&std::fs::read(ca).ok()?).ok()?,
        None => vec![],
    };
    Client::new(addresses, FETCH_TIME, &roots).ok()
}

/// One blob request: `PUT` authorized by a `blob-put` envelope, or `GET` by hash (M§5.6, M§8.4).
pub(super) async fn blob_request<S: AsyncRead + AsyncWrite + Unpin>(mut req: http::Request<S>, service: Arc<Mutex<Service>>) -> super::Result<()> {
    if req.method == "OPTIONS" {
        return Ok(http::preflight(&mut req.stream).await?); // a browser's CORS preflight before a PUT with Authorization
    }
    let Some(sha) = req.path.strip_prefix(http::BLOB_PATH).map(String::from) else {
        return Ok(http::respond(&mut req.stream, 404, "text/plain", b"not found").await?);
    };
    match req.method.as_str() {
        "GET" => {
            let path = {
                let mut st = service.lock().await;
                let stored = is_sha256(&sha) && st.blobs.has(&sha);
                let verdict = dsip_messaging::mailbox::blob_get(&json!({"path_sha256": sha, "stored": if stored { vec![&sha] } else { vec![] }}));
                let found = verdict["status"] == 200;
                st.stats.blob("GET", if found { 200 } else { 404 });
                found.then(|| st.blobs.path(&sha))
            };
            // the file may go between the two: it is then as if it had gone before
            match path.and_then(|p| std::fs::File::open(p).ok()) {
                Some(file) => http::respond_file(&mut req.stream, file, STILL).await?,
                None => http::respond(&mut req.stream, 404, "text/plain", b"not found").await?,
            }
            Ok(())
        }
        "PUT" => put(req, sha, service).await,
        _ => Ok(http::respond(&mut req.stream, 405, "text/plain", b"method not allowed").await?),
    }
}

/// `PUT {blob_endpoint}/{sha256}` (M§5.6): what can be decided without the body is decided before it is read (413, 507), and
/// the body goes to the disk as it comes.
async fn put<S: AsyncRead + AsyncWrite + Unpin>(mut req: http::Request<S>, sha: String, service: Arc<Mutex<Service>>) -> super::Result<()> {
    let now = now_s();
    let credential = req.header("authorization").and_then(|h| h.strip_prefix("DSIP ")).and_then(|c| super::compact(c.trim()));
    if let Some(env) = &credential {
        fetch_documents(&service, &env.frame(), &mut Fetches::of_request()).await;
    }
    // The credential: the full envelope pipeline, the device's delegation, the message rules (M§5.1).
    let (authorization, mbx, stored, room, dir) = {
        let mut st = service.lock().await;
        let resolver = st.resolver();
        let auth = credential.as_ref().and_then(|env| {
            let ctx = st.ctx(&resolver, &[env]);
            let ver = envelope::verify(env, &ctx, None).ok()?;
            if ver.msg_type() != "blob-put" || dsip_messaging::checks::check_message(&ver.payload)["verdict"] != "accept" {
                return None;
            }
            let identity = delegated_identity(&ver, &ctx)?;
            Some(json!({"identity": identity, "payload": ver.payload}))
        });
        let identity = auth.as_ref().and_then(|a| a["identity"].as_str()).unwrap_or("").to_string();
        let mut stored = false;
        let mut room = None;
        if let Some(a) = &auth {
            st.seen.insert(a["payload"]["id"].as_str().unwrap_or(""), now, now);
            // M§14.3: an upload is one of the deposits its device and its identity may make
            let device = a["payload"]["from"].as_str().unwrap_or("");
            let over = match st.rate(device, &identity) {
                Rate::Within => None,
                Rate::Over(wait) => Some(wait),
                Rate::FarOver => Some(60),
            };
            if let Some(wait) = over {
                let fields = json!({"reason": "transport.rate-limited", "in_reply_to": a["payload"]["id"], "retry_after": wait});
                let env = wire::message(&st.key, "error", device, now, wire::TTL_S, fields);
                st.stats.blob("PUT", 429);
                st.stats.refused("transport.rate-limited", "");
                drop(st);
                return Ok(http::respond(&mut req.stream, 429, "application/json", env.frame().as_bytes()).await?);
            }
            // Impl (spec-gap 99): the quota covers the owner's items and its blobs. One the mailbox has already, for
            // another, is this owner's too from now on, and is counted
            let size = a["payload"]["size"].as_i64().unwrap_or(0).max(0);
            stored = is_sha256(&sha) && st.blobs.has_for(&sha, &identity);
            if !stored && st.serves(&identity) && size <= st.max_blob_bytes {
                room = st.room_for(&identity, size);
                stored = room.is_some() && is_sha256(&sha) && st.blobs.has(&sha);
            }
        }
        // no room: whatever leaves none, the machine is shown a quota that is used up
        let used = if stored || room.is_some() { 0 } else { st.quota_bytes };
        let mbx = json!({"did": st.key.did(), "serves": st.serves(&identity).then_some(&identity).into_iter().collect::<Vec<_>>(),
            "max_blob_bytes": st.max_blob_bytes, "quota_bytes": st.quota_bytes, "used_bytes": used});
        (auth.unwrap_or(Value::Null), mbx, stored, room, st.blobs.dir.clone())
    };
    let stored_list = if stored { vec![sha.clone()] } else { vec![] };
    let ask = |size: Value, hash: Value| {
        dsip_messaging::mailbox::blob_put(&json!({"mailbox": mbx, "authorization": authorization, "stored": stored_list,
            "request": {"path_sha256": sha, "body_size": size, "body_sha256": hash}}))
    };
    let pre = ask(authorization["payload"]["size"].clone(), authorization["payload"]["sha256"].clone());
    let identity = authorization["identity"].as_str().unwrap_or("").to_string();
    let mut written = None;
    let verdict = if pre["status"].as_i64().is_some_and(|s| s >= 400) {
        pre
    } else {
        let declared = authorization["payload"]["size"].as_u64().unwrap_or(0);
        let length: Option<u64> = req.header("content-length").and_then(|v| v.parse().ok());
        let (partial, mut file) = Partial::new(&dir)?;
        let (mut hash, mut size) = (sha2::Sha256::new(), 0u64);
        if length == Some(declared) {
            let reading = http::read_body(&mut req, declared, STILL, |piece| {
                hash.update(piece);
                size += piece.len() as u64;
                if stored { Ok(()) } else { file.write_all(piece) }
            });
            let time = Duration::from_secs(60 + declared / SLOWEST);
            tokio::time::timeout(time, reading).await.map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        }
        let v = ask(json!(size), json!(hex(&hash.finalize())));
        if v["status"] == 201 {
            written = Some(partial.whole(file).await?);
        }
        v
    };
    let mut st = service.lock().await;
    let to = authorization["payload"]["from"].as_str().unwrap_or("").to_string();
    let mut status = verdict["status"].as_u64().unwrap_or(500) as u16;
    let mut saved = true;
    if verdict.get("accepted").is_some() {
        // spec-gap 130: whose blob it is, so a release deletes it
        drop(room);
        // Impl: not when the identity was released meanwhile, nor when the blob was here before the body came and has gone
        // since: it is uploaded again
        saved = st.serves(&identity) && st.blobs.take(&sha, written);
        if saved {
            let size = authorization["payload"]["size"].as_i64().unwrap_or(0);
            let new = !st.blobs.has_for(&sha, &identity);
            st.blobs.hold(&sha, size, &identity);
            saved = st.persist();
            if !saved && new {
                st.blobs.let_go(&sha, &identity);
            }
            st.requota(&identity);
            if saved && verdict["status"] == 201 {
                tracing::info!("stored blob {sha} ({size} bytes) for {identity}");
            }
        }
    }
    let env = match verdict.get("accepted").filter(|_| saved) {
        Some(a) => {
            let mut extra = json!({});
            if a.get("duplicate").is_some() {
                extra["duplicate"] = json!(true);
            }
            wire::accepted(&st.key, &to, now, a["in_reply_to"].as_str().unwrap_or(""), extra)
        }
        None => {
            // Spec: M§9.3 (spec-gap 99) — what cannot be made durable is refused as what does not fit is
            let reason = if saved { verdict["reason"].as_str().unwrap_or("policy.blocked") } else { "mailbox.quota-exceeded" };
            if !saved {
                status = 507;
            }
            tracing::info!("blob PUT {sha} refused: {status} {reason}");
            wire::error(&st.key, &to, now, authorization["payload"]["id"].as_str(), reason, None)
        }
    };
    st.stats.blob("PUT", status);
    drop(st);
    Ok(http::respond(&mut req.stream, status, "application/json", env.frame().as_bytes()).await?)
}

/// Replicate one manifest blob into this mailbox, as the pinned decision says (M§8.4 rule 6, spec-gap 65).
///
/// Impl: only a blob an item of the owner still names, within its quota and the disk, on a host that is asked
/// ([`dsip_transport::outbound`]): a public address unless the operator allows others, no redirects, and no more read than
/// the entry says it has. One that does not fit stays where its item says it is.
pub(super) async fn replicate_blob(service: Arc<Mutex<Service>>, owner: String, entry: Value, attempt: i64) {
    let sha = entry["sha256"].as_str().unwrap_or("").to_string();
    let size = entry["size"].as_i64().unwrap_or(-1);
    if !is_sha256(&sha) || size < 0 {
        return;
    }
    let uri = entry["uri"].as_str().unwrap_or("").to_string();
    let copy = (owner.clone(), sha.clone());
    let (room, client, places, dir) = {
        let mut st = service.lock().await;
        if st.blobs.copying.contains(&copy) {
            return;
        }
        // whatever comes of it, it is not waiting any more; it is put back below when it is to be tried again
        let waiting = st.replicate_later.remove(&copy).is_some();
        let Some(o) = st.owned.get(&owner).filter(|o| o.store.names_blob(&sha)) else { return };
        let stored = if st.blobs.has_for(&sha, &owner) { vec![&sha] } else { vec![] };
        let d = dsip_messaging::mailbox::blob_replicate(&json!({"mode": o.mailbox.mode(), "max_blob_bytes": st.max_blob_bytes,
            "stored": stored, "entry": entry, "attempt": attempt}));
        if d["action"] != "fetch" {
            if d["reason"] != "stored" {
                tracing::info!("not replicating {uri}: {}", d["reason"]);
            }
            return;
        }
        let Some(room) = st.room_for(&owner, size) else {
            tracing::info!("not replicating {uri}: no room for {size} bytes of {owner}");
            return;
        };
        if let Some(held) = st.blobs.held.get(&sha).filter(|h| h.size == size).map(|h| h.size) {
            drop(room); // here already, for another: this owner's too from now on
            st.blobs.hold(&sha, held, &owner);
            st.requota(&owner);
            st.persist();
            return;
        }
        let Some(client) = client(st.ca.as_deref(), st.addresses) else {
            // the certificates cannot be read now: not an attempt, no host was asked
            tracing::warn!("not replicating {uri} now: --ca cannot be read (again in {RETRY_MAX_S}s)");
            drop(room);
            st.copy_later(&owner, &entry, attempt, RETRY_MAX_S);
            st.persist();
            return;
        };
        st.blobs.copying.insert(copy.clone());
        if waiting {
            st.replicate_later.insert(copy.clone(), (entry.clone(), attempt, now_s() + COPY_MOST_S)); // for a restart meanwhile
        }
        st.requota(&owner);
        (room, client, st.blobs.places.clone(), st.blobs.dir.clone())
    };
    let place = places.take(&destination(&uri), PLACE_WAIT.0).await;
    let waited = place.is_none();
    let fetched = match &place {
        Some(_) => client.get(&uri, size as usize).await.map_err(|e| tracing::info!("replicating {uri}: {e}")).ok(),
        None => None,
    };
    drop(place);
    let f = match &fetched {
        Some(body) => json!({"status": 200, "sha256": super::hex_sha256(body), "size": body.len()}),
        None => json!({"status": 0}),
    };
    let d = dsip_messaging::mailbox::blob_replicate(&json!({"entry": entry, "fetched": f, "attempt": attempt}));
    let store = d["action"] == "store";
    let mut written = None;
    if let Some(body) = fetched.as_ref().filter(|_| store) {
        written = match Partial::new(&dir).and_then(|(p, mut file)| file.write_all(body).map(|()| (p, file))) {
            Ok((p, file)) => p.whole(file).await.ok(),
            Err(_) => None,
        };
    }
    let mut st = service.lock().await;
    st.blobs.copying.remove(&copy);
    st.replicate_later.remove(&copy);
    drop(room);
    if store {
        // spec-gap 130: replicated for this owner, deleted with it
        if !st.owned.get(&owner).is_some_and(|o| o.store.names_blob(&sha)) {
            tracing::info!("not replicating {uri}: no item names it any more");
        } else if st.blobs.take(&sha, written) {
            st.blobs.hold(&sha, size, &owner);
            tracing::info!("replicated blob {sha} ({size} bytes) from {uri}");
        } else {
            // the disk did not take it: not the host's doing
            st.copy_later(&owner, &entry, attempt, RETRY_MAX_S);
            tracing::info!("not replicating {uri} now: it could not be written (again in {RETRY_MAX_S}s)");
        }
    } else if waited {
        // no place in time: not an attempt, the host was not asked
        st.copy_later(&owner, &entry, attempt, RETRY_MAX_S);
        tracing::info!("not replicating {uri} now: too many others are under way (again in {RETRY_MAX_S}s)");
    } else if d["retry"] == json!(true) {
        // spec-gap 67: the origin had nothing to serve just now; try again, with the fan-out backoff
        let delay = (RETRY_FIRST_S * (1 << (attempt - 1).clamp(0, 4))).min(RETRY_MAX_S);
        st.copy_later(&owner, &entry, attempt + 1, delay);
        tracing::info!("not replicating {uri}: {} (attempt {attempt}, again in {delay}s)", d["reason"]);
    } else {
        tracing::info!("not replicating {uri}: {}", d["reason"]);
    }
    st.requota(&owner);
    st.persist();
}

/// Fetch the ratchet tree a `ratchet_tree_blob` names from its `uri`: the bytes, when they are the reference's. As
/// [`replicate_blob`], of what a host may be and send.
///
/// Spec: M§6.4 — the `sha256` and `size` are verified before the tree is given to MLS.
/// Impl: one attempt. The profile has a fetch that finds nothing tried again as for a content blob; a hub answers
/// the deposit now, as it answers a GroupInfo it cannot read, and the depositor deposits again (spec-gap 129 for a
/// group that moves here).
pub(super) async fn fetch_tree(client: &Client, places: &Places, blob: &Value, max: i64) -> Option<Vec<u8>> {
    let uri = blob["uri"].as_str()?;
    let size = blob["size"].as_i64().filter(|s| (0..=max).contains(s))? as usize;
    let _place = places.take(&destination(uri), PLACE_WAIT.1).await?;
    match client.get(uri, size).await {
        Ok(body) if super::is_blob(blob, &body) => Some(body),
        Ok(_) => {
            tracing::info!("ratchet tree {uri}: not the bytes its reference names");
            None
        }
        Err(e) => {
            tracing::info!("ratchet tree {uri}: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("dsip-mailbox-blobs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[tokio::test]
    async fn a_host_with_no_public_address_is_not_connected_to() {
        let here = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        here.set_nonblocking(true).unwrap();
        let port = here.local_addr().unwrap().port();
        let blob = json!({"uri": format!("https://localhost:{port}/blobs/{}", "a".repeat(64)), "sha256": "a".repeat(64), "size": 10});
        let places = Places::new(1, 1, 1);
        assert!(fetch_tree(&client(None, Addresses::Public).unwrap(), &places, &blob, 100).await.is_none());
        let key = dsip_core::keys::KeyPair::generate();
        let params = dsip_transport::conn::ConnectParams { url: format!("wss://localhost:{port}/dsip"), tls: None, device: &key, on_behalf_of: None,
            delegations: vec![], revocations: vec![], supported: dsip_core::version::Supported::all_known() };
        let (documents, mut seen) = (dsip_core::did::StaticResolver::default(), dsip_transport::verify::SeenIds::default());
        assert!(dsip_transport::conn::Connection::connect_to(Addresses::Public, &params, &documents, &mut seen).await.is_err());
        assert_eq!(here.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock, "nobody came");
    }

    #[test]
    fn a_blob_is_counted_for_each_it_is_held_for_and_goes_with_the_last() {
        let d = dir("held");
        let mut b = Blobs::open(d.clone(), 100).unwrap();
        let sha = "a".repeat(64);
        std::fs::write(b.path(&sha), [0; 40]).unwrap();
        for who in ["a", "b", "a"] {
            b.hold(&sha, 40, who);
        }
        assert_eq!((b.used("a"), b.used("b"), b.used("c"), b.total()), (40, 40, 0, 40));
        let room = b.reserve("c", 60);
        assert_eq!((b.used("c"), b.fits(1)), (60, false));
        drop(room);
        assert!(b.fits(60) && !b.fits(61));
        assert!(!b.let_go(&sha, "c") && !b.let_go(&sha, "a") && b.path(&sha).exists());
        assert_eq!((b.has_for(&sha, "a"), b.has_for(&sha, "b"), b.used("a")), (false, true, 0));
        assert_eq!(b.release("b"), 1);
        assert_eq!((b.path(&sha).exists(), b.total()), (false, 0));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_the_hold_of_an_identity_that_named_the_blob_as_a_tree_ends_by_itself() {
        let d = dir("tree");
        let mut b = Blobs::open(d.clone(), 0).unwrap();
        let sha = "b".repeat(64);
        b.hold(&sha, 1, "owner");
        b.hold(&sha, 1, "uploader");
        b.named_as_tree(&sha, "stranger", 1000);
        assert!(b.ended(1_000_000, 10).is_empty(), "a stranger's word schedules nothing");
        b.named_as_tree(&sha, "uploader", 1000);
        assert_eq!(b.ended(1010, 10), [(sha.clone(), "uploader".to_string())]);
        b.named_as_tree(&sha, "stranger", 1060);
        assert!(b.ended(1069, 10).is_empty(), "a tree lasts from when it was last named, by anyone");
        assert_eq!(b.ended(1070, 10).len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn what_a_stopped_transfer_left_is_removed_and_a_blob_of_nobody_is_kept_and_counted() {
        let d = dir("left");
        std::fs::create_dir_all(&d).unwrap();
        let sha = "c".repeat(64);
        std::fs::write(d.join(&sha), [0; 7]).unwrap();
        for left in [format!(".{sha}.part"), format!("{sha}.part"), ".0123.part".into()] {
            std::fs::write(d.join(left), "x").unwrap();
        }
        let b = Blobs::open(d.clone(), 0).unwrap();
        assert_eq!((std::fs::read_dir(&d).unwrap().count(), b.total(), b.has_for(&sha, "anyone")), (1, 7, true));
        let (p, _file) = Partial::new(&d).unwrap();
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 2);
        drop(p);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }
}
