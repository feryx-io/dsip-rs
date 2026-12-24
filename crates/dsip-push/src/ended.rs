//! The handles whose platform token the provider reported unknown: every later wake for one is answered
//! `wake.registration-ended`, after a restart too.
//!
//! Spec: W§5.3, §12.9 "What survives a restart" (2.0, spec-gap 235).
//! Impl: the file is written whole, apart from what the requests wait on: a wake reads the handles while they are
//! written, and those that ended meanwhile are written together.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

/// How long a handle that ended is remembered: as long as a registration that names it can last (W-Registration, 30
/// days). A registration made for it later has it end again at its first wake. Spec: W§5.3
pub const ENDED_KEPT_S: i64 = 2_592_000;
/// How many ended handles are remembered; past it the ones that ended first are forgotten.
pub const ENDED_MAX: usize = 100_000;

/// The handles that ended, and the file that keeps them.
#[derive(Debug, Default)]
pub(crate) struct Ended {
    path: Option<PathBuf>,
    /// By the SHA-256 of the handle, with when each ended; and how often this has changed.
    handles: Mutex<(HashMap<String, i64>, u64)>,
    /// The change the file holds.
    written: Mutex<u64>,
}

impl Ended {
    /// What the file at `path` holds; `None`: in memory only.
    pub(crate) fn open(path: Option<PathBuf>) -> Ended {
        let held = path.as_ref().map(|path| match std::fs::read(path).map(|b| serde_json::from_slice(&b)) {
            Ok(Ok(ended)) => ended,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Ok(Err(e)) => {
                tracing::warn!("{}: {e}; starting with no ended handles", path.display());
                HashMap::new()
            }
            Err(e) => {
                tracing::warn!("{}: {e}; starting with no ended handles", path.display());
                HashMap::new()
            }
        });
        Ended { path, handles: Mutex::new((held.unwrap_or_default(), 0)), written: Mutex::new(0) }
    }

    /// Whether `handle` ended.
    pub(crate) fn contains(&self, handle: &str, now: i64) -> bool {
        self.handles.lock().expect("ended").0.get(&name(handle)).is_some_and(|at| *at + ENDED_KEPT_S > now)
    }

    /// `handle` ended at `now`; [`Ended::write`] keeps it.
    pub(crate) fn insert(&self, handle: &str, now: i64) {
        let mut held = self.handles.lock().expect("ended");
        let (ended, changes) = &mut *held;
        ended.insert(name(handle), now);
        ended.retain(|_, at| *at + ENDED_KEPT_S > now);
        while ended.len() > ENDED_MAX {
            let Some(first) = ended.iter().min_by_key(|(_, at)| **at).map(|(k, _)| k.clone()) else { break };
            ended.remove(&first);
        }
        *changes += 1;
    }

    /// Write the file, unless another call has written these changes since. Blocks on the disk.
    pub(crate) fn write(&self) {
        let Some(path) = &self.path else { return };
        let asked = self.handles.lock().expect("ended").1;
        let mut written = self.written.lock().expect("written");
        if *written >= asked {
            return;
        }
        let (ended, changes) = self.handles.lock().expect("ended").clone();
        match serde_json::to_vec(&ended).map_err(std::io::Error::other).and_then(|b| dsip_transport::files::write_atomically(path, &b)) {
            Ok(()) => *written = changes,
            Err(e) => tracing::warn!("writing {}: {e}", path.display()),
        }
    }
}

/// What an ended handle is remembered by: its SHA-256, so that the file names no handle.
fn name(handle: &str) -> String {
    use sha2::Digest as _;
    dsip_core::b64::encode(&sha2::Sha256::digest(handle.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handle_that_ended_stays_ended_after_a_restart_for_as_long_as_a_registration_lasts() {
        let dir = std::env::temp_dir().join(format!("dsip-push-ended-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("ended.json");
        let start = || Ended::open(Some(file.clone()));
        let end = |e: &Ended, h: &str, now: i64| {
            e.insert(h, now);
            e.write();
        };
        end(&start(), "handle-1", 1_000);
        let e = start();
        assert!(e.contains("handle-1", 1_000) && !e.contains("handle-2", 1_000));
        assert!(!std::fs::read_to_string(&file).unwrap().contains("handle-1"), "the file names no handle");
        end(&e, "handle-2", 1_000 + ENDED_KEPT_S);
        let held = start().handles.into_inner().unwrap().0;
        assert_eq!(held.into_keys().collect::<Vec<_>>(), [name("handle-2")], "one no registration can name any more is forgotten");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn handles_that_end_together_are_written_together() {
        let dir = std::env::temp_dir().join(format!("dsip-push-ended-together-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let e = Ended::open(Some(dir.join("ended.json")));
        e.insert("handle-1", 1_000);
        e.insert("handle-2", 1_000);
        e.write();
        let first = std::fs::metadata(dir.join("ended.json")).unwrap().modified().unwrap();
        e.write();
        assert_eq!(*e.written.lock().unwrap(), 2);
        assert_eq!(std::fs::metadata(dir.join("ended.json")).unwrap().modified().unwrap(), first, "nothing new to write");
        let _ = std::fs::remove_dir_all(dir);
    }
}
