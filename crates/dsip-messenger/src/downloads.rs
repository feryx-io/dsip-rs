//! What the messenger downloads: attachments and ratchet trees, from addresses that are mostly somebody else's words.
//! How much is read, for how long, from which addresses, and which attachments are fetched without being asked for.
//!
//! Spec: M§8.4 (rule 2: a sender stores a blob at its own mailbox; rule 5: `{blob_endpoint}/{sha256}`; rule 6: a member's
//! mailbox takes a copy, its devices fetch from there and fall back to the content's `uri`; rule 7: size and SHA-256
//! checked before decrypting; "Fetching", spec-gap 106), M§6.4 (ratchet trees). The bounds are this implementation's.
//! Impl: a download is a task of its own, so that a source that answers slowly holds up nothing else the host does; what
//! it came to is taken up by [`crate::Messenger::tick`] and [`crate::Messenger::settle`].

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use dsip_messaging_device::blob::{self, Tried};
use dsip_transport::outbound::{destination, Addresses, Client, Failure, Places};

/// Which attachments are fetched as they arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Start {
    /// Those this identity's own mailbox has, in a conversation with somebody known: one the user has dealt with
    /// ([`crate::Engine::has_dealt_with`], [`crate::Host::knows`]), or one this identity has written in, and within
    /// [`Downloads::unasked_blob_bytes`] and [`Downloads::unasked_day_bytes`]. Any other waits
    /// ([`crate::Output::BlobWaits`]) until the host asks for it ([`crate::Messenger::fetch_blob`]).
    ///
    /// Impl: the default. The sender writes the `uri`, and nothing says how a device would know that it is at the sender's
    /// mailbox (M§8.4 rule 2): fetching it tells a host of the sender's choosing where and when this person reads. The hub
    /// of the conversation is such a host too: a member chose it (M§7.4, M§15.3), and this device's deposits go through its
    /// own mailbox so that a hub never sees its address (M§15.1). This identity's mailbox is asked for its copy (rule 5)
    /// whether or not the item names one yet, and again while it may still be taking it (rule 6).
    #[default]
    OwnMailbox,
    /// Every one, from the sources the item and the content name (M§8.4 "Fetching"): for a tool or a service that has
    /// nobody to ask.
    Everything,
}

/// The bounds of what a messenger downloads ([`crate::Messenger::with_downloads`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Downloads {
    /// Which attachments are fetched as they arrive.
    pub start: Start,
    /// The addresses a source may have that somebody else named. This identity's own mailbox may be anywhere: it is the
    /// user's setting. Default: [`Addresses::Public`]. A deployment on a private network, and a test on this machine, says
    /// [`Addresses::Any`].
    pub addresses: Addresses,
    /// The largest attachment fetched, bytes as stored (encrypted). One that declares more is given up without a request,
    /// asked for or not. Default: 104,857,600.
    ///
    /// Impl: the `max_blob_bytes` of the profile's example mailbox (M§4.3), so what such a mailbox takes a native client
    /// can open; the longest recording of M§8.4 has 22.5 MB. An attachment is held in memory twice while it is opened: a
    /// host with little memory sets less.
    pub max_blob_bytes: u64,
    /// The largest attachment fetched without being asked for ([`Start::OwnMailbox`]); a larger one waits. Default:
    /// 26,214,400, which takes the longest recording of M§8.4.
    pub unasked_blob_bytes: u64,
    /// How much is fetched without being asked for while this much was written to the media folder within a day; past it an
    /// attachment waits, so that nobody fills the disk by sending. Default: 262,144,000.
    ///
    /// Impl: counted from the files there, so it holds over restarts and for all conversations together, and what the user
    /// asked for counts too.
    pub unasked_day_bytes: u64,
    /// The largest ratchet tree fetched. Default: 33,554,432. Impl: about 20 KB a leaf, so some 1,600 devices; a mailbox
    /// at its default takes half of that.
    pub max_tree_bytes: u64,
}

impl Default for Downloads {
    fn default() -> Downloads {
        Downloads { start: Start::default(), addresses: Addresses::Public, max_blob_bytes: 104_857_600, unasked_blob_bytes: 26_214_400,
                    unasked_day_bytes: 262_144_000, max_tree_bytes: 33_554_432 }
    }
}

/// Downloads under way at once.
pub const CONCURRENT: usize = 3;
/// Of those, the ones from one host: one that answers slowly does not hold every place.
pub const PER_HOST: usize = 2;
/// Downloads waiting for a place at once; past it one is put off, which counts as no attempt.
const WAITING: usize = 1024;
/// How long one waits for a place before it is put off.
const PLACE_WAIT: Duration = Duration::from_secs(600);

/// How long a transfer of `size` bytes may take, the answer's beginning included: 30 s, and a second for every 125,000
/// bytes (1 Mbit/s, the rate M§8.4 reckons a recording at).
pub fn time_for(size: u64) -> Duration {
    Duration::from_secs(30 + size / 125_000)
}

/// Why nothing came of asking a source.
#[derive(Debug)]
pub(crate) enum Miss {
    /// There was no place for the request: it was not made.
    Busy,
    /// Not done within so many seconds.
    Slow(u64),
    Failed(Failure),
}

impl std::fmt::Display for Miss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Miss::Busy => f.write_str("too many downloads are under way"),
            Miss::Slow(s) => write!(f, "not done within {s} s"),
            Miss::Failed(e) => e.fmt(f),
        }
    }
}

impl Miss {
    /// As the pinned decision takes it (M§8.4 "Fetching", spec-gap 106). Impl: an answer longer than the reference says is
    /// other bytes, and an address that is not asked is not asked next time either: neither is tried again. The rest may
    /// have something to serve later, a redirect among it, and is tried as often as the decision says.
    pub(crate) fn tried(&self, uri: &str) -> Tried {
        blob::tried(uri, match self {
            Miss::Failed(Failure::TooLong(_) | Failure::Url(_)) => 200,
            Miss::Failed(Failure::Status(s)) => *s,
            Miss::Failed(Failure::Exchange(_)) | Miss::Slow(_) | Miss::Busy => 0,
        }, None)
    }
}

/// The clients downloads go over, and the places they share.
#[derive(Clone)]
pub(crate) struct Fetcher {
    /// For this identity's own mailbox, wherever it is.
    home: Client,
    /// For every address somebody else named.
    others: Client,
    places: Arc<Places>,
}

impl Fetcher {
    pub(crate) fn new(d: &Downloads, ca: Option<&Path>) -> crate::Result<Fetcher> {
        let roots = match ca {
            Some(ca) => reqwest::Certificate::from_pem_bundle(&std::fs::read(ca)?)?,
            None => vec![],
        };
        // each transfer has its own time ([`time_for`]); this is only the longest any may have
        let longest = time_for(d.max_blob_bytes.max(d.max_tree_bytes)).max(Duration::from_secs(3600));
        Ok(Fetcher {
            home: Client::new(Addresses::Any, longest, &roots)?,
            others: Client::new(d.addresses, longest, &roots)?,
            places: Arc::new(Places::new(CONCURRENT, PER_HOST, WAITING)),
        })
    }

    /// The `size` bytes at `uri`: no more is read than that.
    pub(crate) async fn get(&self, uri: &str, home: bool, size: u64) -> Result<Vec<u8>, Miss> {
        let client = if home { &self.home } else { &self.others };
        client.url(uri).map_err(Miss::Failed)?;
        let _place = self.places.take(&destination(uri), PLACE_WAIT).await.ok_or(Miss::Busy)?;
        let time = time_for(size);
        match tokio::time::timeout(time, client.get(uri, usize::try_from(size).unwrap_or(usize::MAX))).await {
            Ok(r) => r.map_err(Miss::Failed),
            Err(_) => Err(Miss::Slow(time.as_secs())),
        }
    }

    /// `PUT body` at this identity's own mailbox: the status, and the answer's text.
    ///
    /// Impl: the answer is one signed envelope, never over the envelope cap (§13.2).
    pub(crate) async fn put(&self, uri: &str, authorization: &str, body: Vec<u8>) -> Result<(u16, String), String> {
        let time = time_for(body.len() as u64);
        let put = self.home.put(uri, authorization, body, dsip_core::WS_MAX_ENVELOPE_BYTES);
        let (status, answer) = tokio::time::timeout(time, put).await.map_err(|_| Miss::Slow(time.as_secs()).to_string())?.map_err(|e| e.to_string())?;
        Ok((status, String::from_utf8_lossy(&answer).into_owned()))
    }
}

/// One address an attachment is fetched from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Source {
    pub uri: String,
    /// It is at this identity's own mailbox.
    pub home: bool,
    /// Our mailbox's copy, which the item does not name: whether there is one is found by asking.
    pub guessed: bool,
}

/// What a device knows of the conversation an attachment came in.
#[derive(Debug, Clone, Default)]
pub(crate) struct Place {
    /// The addresses of this identity's own mailbox: its URI and its blob endpoint.
    pub own: Vec<String>,
    /// That endpoint, once the mailbox said it.
    pub blob_endpoint: Option<String>,
    /// There is somebody known in it.
    pub known: bool,
}

/// Where the blob of `object` is fetched from now, in order, and whether there are sources that wait to be asked for.
///
/// Spec: M§8.4 rules 5 and 6: this identity's mailbox's copy first, then the content's own `uri`.
pub(crate) fn sources(start: Start, asked: bool, object: &Value, manifest: &Value, at: &Place) -> (Vec<Source>, bool) {
    let same = |a: &str, b: &str| !destination(a).is_empty() && destination(a) == destination(b);
    let home = |uri: &str| at.own.iter().any(|o| same(o, uri));
    let named: Vec<Source> = blob::sources(object, manifest).into_iter().map(|uri| Source { home: home(&uri), uri, guessed: false }).collect();
    if start == Start::Everything {
        return (named, false);
    }
    let sha = object["blob"]["sha256"].as_str().filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let mut all = named;
    if let (Some(endpoint), Some(sha)) = (&at.blob_endpoint, sha) {
        let copy = format!("{}/{sha}", endpoint.trim_end_matches('/'));
        if !all.iter().any(|s| s.uri == copy) {
            all.insert(0, Source { uri: copy, home: true, guessed: true });
        }
    }
    if asked {
        return (all, false);
    }
    if !at.known {
        return (vec![], true);
    }
    let (now, wait): (Vec<Source>, Vec<Source>) = all.into_iter().partition(|s| s.home);
    (now, !wait.is_empty())
}

/// The bytes written to files in `dir` within the last day.
pub(crate) fn written_today(dir: &Path) -> u64 {
    let Ok(files) = std::fs::read_dir(dir) else { return 0 };
    files.flatten().filter_map(|f| f.metadata().ok()).filter(|m| m.is_file())
        // one from the future (the clock was set back) counts
        .filter(|m| m.modified().ok().and_then(|t| t.elapsed().ok()).is_none_or(|age| age < Duration::from_secs(86_400)))
        .map(|m| m.len()).sum()
}

/// Write `plain` to `path` in `dir`. On Unix both are their owner's alone: the attachment is no longer encrypted.
fn write(dir: &Path, path: &Path, plain: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        options.mode(0o600);
    }
    std::io::Write::write_all(&mut options.open(path)?, plain)
}

/// What the sources of an attachment came to.
#[derive(Default)]
pub(crate) struct Got {
    /// The sources that gave nothing, and why.
    pub rejected: Vec<(String, String)>,
    pub tried: Vec<Tried>,
    /// The file it was written to, the plaintext's SHA-256 and the source; or why it could not be written.
    pub opened: Option<Result<(PathBuf, String, String), String>>,
    /// A source was not asked, for want of a place.
    pub busy: bool,
}

/// Ask `sources` in turn for the blob of `object`, and open the first that is the content's into `dir`, as `name`.
///
/// Spec: M§8.4 rule 7: whichever source, the size and SHA-256 must match before it is decrypted.
pub(crate) async fn attachment(fetcher: Fetcher, sources: Vec<Source>, object: Value, dir: PathBuf, name: String) -> Got {
    let size = object["blob"]["size"].as_u64().unwrap_or(0);
    let mut got = Got::default();
    for Source { uri, home, guessed } in &sources {
        let why = match fetcher.get(uri, *home, size).await {
            Ok(stored) => match blob::open(&object, &stored) {
                Ok(plain) => {
                    let path = dir.join(name);
                    let written = write(&dir, &path, &plain);
                    got.opened = Some(written.map(|()| (path, dsip_mls::digest(&plain), uri.clone())).map_err(|e| e.to_string()));
                    return got;
                }
                Err(c) => {
                    // a 200 that is not the content's blob: other bytes (M§8.4 rule 7)
                    got.tried.push(blob::tried(uri, 200, Some(&stored)));
                    c.to_string()
                }
            },
            // no copy where the item names none says nothing of the sources it names, once those are asked too
            Err(Miss::Failed(Failure::Status(_))) if *guessed && sources.len() > 1 => continue,
            Err(miss) => {
                got.busy |= matches!(miss, Miss::Busy);
                got.tried.push(miss.tried(uri));
                miss.to_string()
            }
        };
        got.rejected.push((uri.clone(), why));
    }
    got
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn uris(s: &(Vec<Source>, bool)) -> (Vec<&str>, bool) {
        (s.0.iter().map(|s| s.uri.as_str()).collect(), s.1)
    }

    #[test]
    fn only_our_mailbox_is_asked_without_the_user() {
        let sha = "ab".repeat(32);
        let copy = format!("https://mine.example:9443/blobs/{sha}");
        let object = |uri: &str| json!({"blob": {"uri": uri, "sha256": sha, "size": 5}});
        let at = Place { own: vec!["wss://mine.example:9443/dsip".into()], blob_endpoint: Some("https://mine.example:9443/blobs/".into()), known: true };
        let (theirs, hub) = (object("https://theirs.example/b"), object("https://hub.example:443/b"));
        let auto = |o: &Value, m: &Value, at: &Place| sources(Start::OwnMailbox, false, o, m, at);
        // our mailbox's copy, whether or not the item names it; the sender's own address waits
        let s = auto(&theirs, &Value::Null, &at);
        assert_eq!((uris(&s), s.0[0].home, s.0[0].guessed), ((vec![copy.as_str()], true), true, true));
        let named = json!([{"uri": copy, "sha256": sha, "size": 5}]);
        assert_eq!((uris(&auto(&theirs, &named, &at)), auto(&theirs, &named, &at).0[0].guessed), ((vec![copy.as_str()], true), false));
        // so does the hub of the conversation: a member chose it
        assert_eq!(uris(&auto(&hub, &Value::Null, &at)), (vec![copy.as_str()], true));
        // another port is another service, and a manifest cannot make an address ours
        assert!(auto(&object("https://mine.example/b"), &Value::Null, &at).1);
        assert_eq!(uris(&auto(&theirs, &json!([{"uri": "https://else.example/b", "sha256": sha, "size": 5}]), &at)), (vec![copy.as_str()], true));
        // nobody known: nothing, not even from our mailbox
        assert_eq!(uris(&auto(&hub, &named, &Place { known: false, ..at.clone() })), (vec![], true));
        // asked for: every source, ours first. Everything: the pinned order, nothing guessed
        assert_eq!(uris(&sources(Start::OwnMailbox, true, &theirs, &Value::Null, &Place { known: false, ..at.clone() })), (vec![copy.as_str(), "https://theirs.example/b"], false));
        assert_eq!(uris(&sources(Start::Everything, false, &theirs, &Value::Null, &at)), (vec!["https://theirs.example/b"], false));
    }

    #[test]
    fn what_cannot_be_otherwise_next_time_is_not_tried_again() {
        let object = json!({"blob": {"sha256": "ab", "size": 5}});
        let decide = |m: Miss, attempt| blob::fetch_decision(&object, &[m.tried("https://a.example/b")], attempt);
        assert_eq!(decide(Miss::Failed(Failure::TooLong(5)), 1), blob::Fetch::GiveUp("mismatch".into()));
        assert_eq!(decide(Miss::Failed(Failure::Url("not a public address")), 1), blob::Fetch::GiveUp("mismatch".into()));
        for m in [Miss::Slow(30), Miss::Failed(Failure::Status(302)), Miss::Failed(Failure::Exchange("x".into()))] {
            assert_eq!(decide(m, 1), blob::Fetch::Retry);
        }
        assert_eq!(decide(Miss::Slow(30), 5), blob::Fetch::GiveUp("unavailable".into()), "a bounded number of times");
    }

    #[test]
    fn what_was_written_within_a_day_is_counted() {
        let dir = std::env::temp_dir().join(format!("dsip-written-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(written_today(&dir), 0, "no folder yet");
        write(&dir, &dir.join("a"), &[0; 30]).unwrap();
        write(&dir, &dir.join("old"), &[0; 500]).unwrap();
        let old = std::fs::File::options().write(true).open(dir.join("old")).unwrap();
        old.set_modified(std::time::SystemTime::now() - Duration::from_secs(90_000)).unwrap();
        assert_eq!(written_today(&dir), 30);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&dir), mode(&dir.join("a"))), (0o700, 0o600));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_time_grows_with_the_size() {
        assert_eq!((time_for(0).as_secs(), time_for(22_500_000).as_secs()), (30, 210));
        assert_eq!(Downloads::default().addresses, Addresses::Public);
    }
}
