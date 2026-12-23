//! Files a process replaces while it runs and reads again when it starts: a crash leaves the old file or the new one.
//!
//! Spec: none (infrastructure). What is kept in them, and for how long, is their owners' (§12.9 "What survives a
//! restart", 2.0, DSIP spec-gap 235).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

/// Replace `path` with `bytes` so that a crash leaves either the old file or the new one: write a sibling temporary
/// file, sync it, rename it over the target, and sync the directory.
pub fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    replace(path, bytes, &mut std::fs::File::create(path.with_extension("tmp"))?)
}

/// [`write_atomically`], the file readable by its owner alone (Unix; elsewhere the folder's own protection): a secret's.
pub fn write_atomically_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp); // a left-over one keeps the mode it has
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    replace(path, bytes, &mut o.open(&tmp)?)
}

fn replace(path: &Path, bytes: &[u8], f: &mut std::fs::File) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// A small file replaced often, off the caller's thread: each [`Kept::put`] returns at once, the newest content is
/// written, and dropping it waits for the last write.
#[derive(Debug)]
pub struct Kept {
    tx: Option<mpsc::Sender<Vec<u8>>>,
    writer: Option<std::thread::JoinHandle<()>>,
}

impl Kept {
    /// Keep `path`.
    pub fn at(path: PathBuf) -> Kept {
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let writer = std::thread::spawn(move || {
            while let Ok(mut bytes) = rx.recv() {
                while let Ok(newer) = rx.try_recv() {
                    bytes = newer;
                }
                if let Err(e) = write_atomically(&path, &bytes) {
                    tracing::warn!("writing {}: {e}", path.display());
                }
            }
        });
        Kept { tx: Some(tx), writer: Some(writer) }
    }

    /// Replace the content with `bytes`.
    pub fn put(&self, bytes: Vec<u8>) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(bytes);
        }
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.tx = None; // the writer ends once it has written what it was given
        if let Some(w) = self.writer.take() {
            let _ = w.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_content_put_is_in_the_file_once_dropped() {
        let dir = std::env::temp_dir().join(format!("dsip-kept-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("seen.json");
        let kept = Kept::at(path.clone());
        for n in 0..50 {
            kept.put(n.to_string().into_bytes());
        }
        drop(kept);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "49");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temporary file is left");
        let _ = std::fs::remove_dir_all(dir);
    }
}
