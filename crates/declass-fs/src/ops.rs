// SPDX-License-Identifier: GPL-3.0-or-later
//! Guarded reads and all-or-nothing writes.

use crate::error::FsError;
use crate::pinned::PinnedParent;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// What the writer expects the target to be before replacing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Precondition {
    /// No check (the caller accepts any current content).
    Any,
    /// The target must not exist.
    Absent,
    /// The target must currently hash to this digest.
    Sha256(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteReceipt {
    /// Digest before the write (`None` if the file did not exist).
    pub before: Option<String>,
    pub after: String,
    /// Content before the write, for rollback.
    pub before_bytes: Option<Vec<u8>>,
}

/// Reads a regular file under `root` without following links. `max` caps the size.
pub fn read_file(root: &Path, rel: &Path, max: u64) -> Result<Vec<u8>, FsError> {
    let pinned = PinnedParent::open(root, rel, false)?;
    let file = pinned.open_read()?;
    let mut out = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| FsError::io("read", pinned.path(), e))?;
    if out.len() as u64 > max {
        return Err(FsError::io(
            "read",
            pinned.path(),
            format!("file exceeds {max} bytes"),
        ));
    }
    Ok(out)
}

/// Reads if present.
pub fn read_optional(root: &Path, rel: &Path, max: u64) -> Result<Option<Vec<u8>>, FsError> {
    Ok(image(root, rel, max)?.map(|i| i.bytes))
}

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Bytes and permission bits read from the same file descriptor.
#[derive(Debug, PartialEq, Eq)]
pub struct Image {
    pub bytes: Vec<u8>,
    pub mode: u32,
}

fn read_image(pinned: &PinnedParent, max: u64) -> Result<Option<Image>, FsError> {
    if pinned.file_type()?.is_none() {
        return Ok(None);
    }
    let file = pinned.open_read()?;
    let mode = file
        .metadata()
        .map_err(|e| FsError::io("inspect", pinned.path(), e))?
        .permissions()
        .mode()
        & 0o7777;
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| FsError::io("read", pinned.path(), e))?;
    if bytes.len() as u64 > max {
        return Err(FsError::io(
            "read",
            pinned.path(),
            format!("file exceeds {max} bytes"),
        ));
    }
    Ok(Some(Image { bytes, mode }))
}

/// Only actual absence counts as absence. Other inspection errors block rollback.
pub fn image(root: &Path, rel: &Path, max: u64) -> Result<Option<Image>, FsError> {
    match PinnedParent::open(root, rel, false) {
        Ok(parent) => read_image(&parent, max),
        Err(FsError::Io { errno: Some(n), .. }) if n == rustix::io::Errno::NOENT.raw_os_error() => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// A replacement staged in the pinned parent. The journal can durably record
/// the pre-image and actual creation mode (including umask) before publication.
pub struct PreparedWrite {
    parent: PinnedParent,
    temp: OsString,
    original: Option<Image>,
    mode: u32,
    published: bool,
}

impl Drop for PreparedWrite {
    fn drop(&mut self) {
        if !self.published {
            self.parent.remove_temp(&self.temp);
        }
    }
}

enum Mode {
    Create(u32),
    Restore(u32),
}

impl PreparedWrite {
    pub fn stage(
        root: &Path,
        rel: &Path,
        bytes: &[u8],
        pre: &Precondition,
        mode: u32,
        max: u64,
    ) -> Result<Self, FsError> {
        Self::prepare(root, rel, bytes, pre, Mode::Create(mode), max)
    }
    fn prepare(
        root: &Path,
        rel: &Path,
        bytes: &[u8],
        pre: &Precondition,
        mode: Mode,
        max: u64,
    ) -> Result<Self, FsError> {
        let parent = PinnedParent::open(root, rel, true)?;
        let original = read_image(&parent, max)?;
        match (pre, &original) {
            (Precondition::Any, _) | (Precondition::Absent, None) => {}
            (Precondition::Absent, Some(_)) => {
                return Err(FsError::Exists(rel.display().to_string()));
            }
            (Precondition::Sha256(expected), old) => {
                let actual = old.as_ref().map(|i| sha256_hex(&i.bytes));
                if actual.as_ref() != Some(expected) {
                    return Err(FsError::Precondition {
                        path: rel.display().to_string(),
                        expected: expected.clone(),
                        actual: actual.unwrap_or_else(|| "absent".into()),
                    });
                }
            }
        }
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temp = OsString::from(format!(".declass-tmp-{}-{n}", std::process::id()));
        let (create, exact) = match mode {
            Mode::Restore(bits) => (0o600, Some(bits)),
            Mode::Create(bits) => match &original {
                Some(old) => (0o600, Some(old.mode)),
                None => (bits & 0o777, None),
            },
        };
        let mut file = parent.create_temp(&temp, create)?;
        let mut staged = Self {
            parent,
            temp,
            original,
            mode: 0,
            published: false,
        };
        let path = staged.parent.path();
        crate::fault::write_all(&mut file, "atomic write", path, bytes)
            .map_err(|e| FsError::io("write", path, e))?;
        // A replacement inherits ordinary permissions regardless of umask.
        // Never copy set-id or other special bits to a new inode.
        if let Some(bits) = exact {
            file.set_permissions(std::fs::Permissions::from_mode(bits & 0o777))
                .map_err(|e| FsError::io("set permissions", path, e))?;
        }
        staged.mode = file
            .metadata()
            .map_err(|e| FsError::io("inspect", path, e))?
            .permissions()
            .mode()
            & 0o777;
        file.sync_all().map_err(|e| FsError::io("sync", path, e))?;
        Ok(staged)
    }

    pub fn before(&self) -> Option<&Image> {
        self.original.as_ref()
    }
    pub fn mode(&self) -> u32 {
        self.mode
    }
    pub fn published(&self) -> bool {
        self.published
    }

    /// Retry only the directory sync if the rename already happened.
    pub fn publish(&mut self) -> Result<(), FsError> {
        if !self.published {
            check_image(&self.parent, self.original.as_ref())?;
            self.parent.rename_into_place(&self.temp)?;
            self.published = true;
        }
        self.parent.sync()
    }

    pub fn receipt(mut self, bytes: &[u8]) -> WriteReceipt {
        WriteReceipt {
            before: self.original.as_ref().map(|i| sha256_hex(&i.bytes)),
            after: sha256_hex(bytes),
            before_bytes: self.original.take().map(|i| i.bytes),
        }
    }
}

fn check_image(parent: &PinnedParent, expected: Option<&Image>) -> Result<(), FsError> {
    let max = expected.map_or(0, |i| i.bytes.len() as u64);
    if read_image(parent, max)?.as_ref() != expected {
        return Err(FsError::io(
            "replace",
            parent.path(),
            "file or permissions changed since inspection",
        ));
    }
    Ok(())
}

/// Recheck the inspected version immediately before removal or replacement.
pub fn restore_checked(
    root: &Path,
    rel: &Path,
    expected: Option<&Image>,
    before: Option<&Image>,
) -> Result<(), FsError> {
    if let Some(before) = before {
        let mut stage = PreparedWrite::prepare(
            root,
            rel,
            &before.bytes,
            &Precondition::Any,
            Mode::Restore(before.mode),
            expected.map_or(0, |i| i.bytes.len() as u64),
        )?;
        if stage.before() != expected {
            return Err(FsError::io(
                "restore",
                rel,
                "file or permissions changed since inspection",
            ));
        }
        stage.publish()
    } else {
        let parent = PinnedParent::open(root, rel, false)?;
        check_image(&parent, expected)?;
        if expected.is_some() {
            parent.remove()?;
            parent.sync()?;
        }
        Ok(())
    }
}

/// Writes a regular file atomically, preserving ordinary mode bits on edits.
pub fn atomic_write(
    root: &Path,
    rel: &Path,
    bytes: &[u8],
    pre: &Precondition,
    mode: u32,
) -> Result<WriteReceipt, FsError> {
    let mut staged = PreparedWrite::stage(root, rel, bytes, pre, mode, u64::MAX)?;
    staged.publish()?;
    Ok(staged.receipt(bytes))
}

/// Removes a regular file under `root`.
pub fn remove_file(root: &Path, rel: &Path) -> Result<(), FsError> {
    let pinned = PinnedParent::open(root, rel, false)?;
    match pinned.file_type()? {
        Some(rustix::fs::FileType::RegularFile) => {}
        Some(rustix::fs::FileType::Symlink) => {
            return Err(FsError::Symlink(pinned.path().to_path_buf()));
        }
        Some(_) => return Err(FsError::NotAFile(rel.display().to_string())),
        None => return Ok(()),
    }
    pinned.remove()?;
    pinned.sync()
}

/// Restores a file to its pre-write state (`None` removes it).
pub fn restore(root: &Path, rel: &Path, before: Option<&[u8]>) -> Result<(), FsError> {
    match before {
        Some(bytes) => atomic_write(root, rel, bytes, &Precondition::Any, 0o644).map(|_| ()),
        None => remove_file(root, rel),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn root() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn writes_reads_and_checks_preconditions() {
        let d = root();
        let p = d.path().canonicalize().unwrap();
        let rel = PathBuf::from("src/new/file.txt");
        let r = atomic_write(&p, &rel, b"one", &Precondition::Absent, 0o644).unwrap();
        assert_eq!(r.before, None);
        assert_eq!(read_file(&p, &rel, 100).unwrap(), b"one");
        assert!(matches!(
            atomic_write(&p, &rel, b"x", &Precondition::Absent, 0o644),
            Err(FsError::Exists(_))
        ));
        let stale = Precondition::Sha256(sha256_hex(b"other"));
        assert!(matches!(
            atomic_write(&p, &rel, b"x", &stale, 0o644),
            Err(FsError::Precondition { .. })
        ));
        let r2 = atomic_write(&p, &rel, b"two", &Precondition::Sha256(r.after), 0o644).unwrap();
        assert_eq!(r2.before_bytes.as_deref(), Some(&b"one"[..]));
        restore(&p, &rel, r2.before_bytes.as_deref()).unwrap();
        assert_eq!(read_file(&p, &rel, 100).unwrap(), b"one");
        assert!(std::fs::read_dir(p.join("src/new")).unwrap().all(|e| {
            !e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".declass-tmp")
        }));
    }

    #[test]
    fn refuses_symlinks_on_the_path_and_at_the_leaf() {
        let d = root();
        let p = d.path().canonicalize().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink(outside.path(), p.join("linkdir")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), p.join("linkfile")).unwrap();
        assert!(matches!(
            read_file(&p, Path::new("linkdir/secret"), 10),
            Err(FsError::Symlink(_))
        ));
        assert!(matches!(
            read_file(&p, Path::new("linkfile"), 10),
            Err(FsError::Symlink(_))
        ));
        assert!(matches!(
            atomic_write(
                &p,
                Path::new("linkdir/secret"),
                b"x",
                &Precondition::Any,
                0o644
            ),
            Err(FsError::Symlink(_))
        ));
        assert_eq!(std::fs::read(outside.path().join("secret")).unwrap(), b"s");
    }

    #[test]
    fn paths_are_opened_only_as_they_are_spelled_on_disk() {
        // On a case-insensitive file system (macOS's default) every other
        // spelling below opens the same entry; on a case-sensitive one it
        // names nothing. Either way it never reads or replaces the file.
        let d = root();
        let p = d.path().canonicalize().unwrap();
        std::fs::create_dir_all(p.join("data")).unwrap();
        std::fs::create_dir_all(p.join("caf\u{e9}")).unwrap();
        std::fs::write(p.join("data/orders.csv"), b"8977066").unwrap();
        std::fs::write(p.join("caf\u{e9}/menu.txt"), b"8977066").unwrap();
        for other in [
            "DATA/orders.csv",
            "data/Orders.CSV",
            "cafe\u{301}/menu.txt",
            "CAF\u{c9}/menu.txt",
        ] {
            let rel = Path::new(other);
            assert!(read_file(&p, rel, 100).is_err(), "{other}");
            assert!(
                !matches!(read_optional(&p, rel, 100), Ok(Some(_))),
                "{other}"
            );
            let _ = atomic_write(&p, rel, b"replaced", &Precondition::Any, 0o644);
            assert!(remove_file(&p, rel).is_err() || !p.join(other).exists());
        }
        assert_eq!(
            read_file(&p, Path::new("data/orders.csv"), 100).unwrap(),
            b"8977066"
        );
        assert_eq!(
            read_file(&p, Path::new("caf\u{e9}/menu.txt"), 100).unwrap(),
            b"8977066"
        );
        // A new name is created as written.
        atomic_write(
            &p,
            Path::new("New/File.txt"),
            b"x",
            &Precondition::Absent,
            0o644,
        )
        .unwrap();
        assert_eq!(read_file(&p, Path::new("New/File.txt"), 10).unwrap(), b"x");
        let folds = p.join("NEW").exists();
        if folds {
            assert!(matches!(
                read_file(&p, Path::new("new/file.txt"), 10),
                Err(FsError::Spelling { .. })
            ));
        }
    }

    #[test]
    fn paths_resolve_to_the_spelling_their_folders_list() {
        // A name stored decomposed (NFD, as some macOS programs write it)
        // that git, and models, write composed (NFC); and other letter cases.
        let d = root();
        let p = d.path().canonicalize().unwrap();
        let (nfd, nfc) = ("donne\u{301}es", "donn\u{e9}es");
        std::fs::create_dir_all(p.join(nfd)).unwrap();
        std::fs::create_dir_all(p.join("data")).unwrap();
        std::fs::write(p.join(nfd).join("clients.csv"), b"secret").unwrap();
        std::fs::write(p.join("data/orders.csv"), b"8977066").unwrap();
        // macOS's default volumes fold both; others may fold neither.
        let folds = p.join("DATA").exists() && p.join(nfc).exists();
        let mut batch = crate::Spellings::new(&p);
        for (given, on_disk) in [
            (format!("{nfc}/clients.csv"), format!("{nfd}/clients.csv")),
            (format!("{nfd}/clients.csv"), format!("{nfd}/clients.csv")),
            ("DATA/Orders.csv".into(), "data/orders.csv".into()),
            ("data/orders.csv".into(), "data/orders.csv".into()),
            ("DATA/new/File.txt".into(), "data/new/File.txt".into()),
            ("fresh/File.txt".into(), "fresh/File.txt".into()),
        ] {
            let got = crate::resolve(&p, Path::new(&given)).unwrap();
            assert_eq!(batch.resolve(Path::new(&given)).unwrap(), got, "{given}");
            if folds {
                assert_eq!(got, PathBuf::from(&on_disk), "{given}");
            }
            // Whatever the file system: the path resolved opens what the path
            // given opens, spelled as listed, and only that spelling opens.
            if p.join(&given).is_file() {
                use std::os::unix::fs::MetadataExt;
                let ino = |q: &Path| std::fs::metadata(q).unwrap().ino();
                assert_eq!(ino(&p.join(&got)), ino(&p.join(&given)), "{given}");
                assert!(read_file(&p, &got, 100).is_ok(), "{given}");
                if got.as_path() != Path::new(&given) {
                    assert!(read_file(&p, Path::new(&given), 100).is_err(), "{given}");
                }
            } else {
                assert!(!p.join(&got).exists() || folds, "{given}");
            }
        }
    }

    #[test]
    fn paths_from_the_file_system_root_are_opened_as_written() {
        // The owner's own files (images, plans, skills) are named by absolute
        // paths and belong to no workspace: their folders are not listed (a
        // folder macOS's privacy controls let a program open but not list
        // stays usable), and their spelling is not checked.
        let d = root();
        let p = d.path().canonicalize().unwrap();
        std::fs::create_dir_all(p.join("Shared/notes")).unwrap();
        std::fs::write(p.join("Shared/notes/note.txt"), b"n").unwrap();
        let from_root = |rel: &str| {
            let abs = p.join(rel);
            read_file(Path::new("/"), abs.strip_prefix("/").unwrap(), 10)
        };
        assert_eq!(from_root("Shared/notes/note.txt").unwrap(), b"n");
        if p.join("SHARED").exists() {
            assert_eq!(from_root("SHARED/Notes/note.txt").unwrap(), b"n");
        }
    }

    #[test]
    fn a_name_changed_since_its_folder_was_listed_is_checked_again() {
        // The folder's listing is kept between reads; renaming an entry to
        // another spelling must not leave the old spelling accepted.
        let d = root();
        let p = d.path().canonicalize().unwrap();
        std::fs::create_dir_all(p.join("dir")).unwrap();
        for n in 0..50 {
            std::fs::write(p.join(format!("dir/f{n}.txt")), b"x").unwrap();
        }
        for n in 0..50 {
            let rel = PathBuf::from(format!("dir/f{n}.txt"));
            assert_eq!(read_file(&p, &rel, 10).unwrap(), b"x");
        }
        std::fs::rename(p.join("dir/f7.txt"), p.join("dir/F7.txt")).unwrap();
        assert!(read_file(&p, Path::new("dir/f7.txt"), 10).is_err());
        assert_eq!(read_file(&p, Path::new("dir/F7.txt"), 10).unwrap(), b"x");
        assert_eq!(read_file(&p, Path::new("dir/f8.txt"), 10).unwrap(), b"x");
    }

    #[test]
    fn size_cap_and_missing_files() {
        let d = root();
        let p = d.path().canonicalize().unwrap();
        std::fs::write(p.join("big"), vec![b'x'; 50]).unwrap();
        assert!(read_file(&p, Path::new("big"), 10).is_err());
        assert_eq!(read_optional(&p, Path::new("nope/none"), 10).unwrap(), None);
        remove_file(&p, Path::new("big")).unwrap();
        assert!(!p.join("big").exists());
    }

    #[test]
    fn replaces_with_the_original_ordinary_mode() {
        use std::os::unix::fs::PermissionsExt;
        let d = root();
        let p = d.path().canonicalize().unwrap();
        let rel = Path::new("script");
        for mode in [0o600, 0o644, 0o700, 0o755, 0o4755] {
            std::fs::write(p.join(rel), b"initial").unwrap();
            std::fs::set_permissions(p.join(rel), std::fs::Permissions::from_mode(mode)).unwrap();
            atomic_write(&p, rel, b"next", &Precondition::Any, 0o644).unwrap();
            assert_eq!(
                std::fs::metadata(p.join(rel)).unwrap().permissions().mode() & 0o7777,
                mode & 0o777
            );
            restore(&p, rel, Some(b"old")).unwrap();
            assert_eq!(
                std::fs::metadata(p.join(rel)).unwrap().permissions().mode() & 0o7777,
                mode & 0o777
            );
        }
    }

    #[test]
    fn a_staged_write_rechecks_the_target_before_publication() {
        let d = root();
        let ws = d.path().canonicalize().unwrap();
        let rel = Path::new("script");
        let mut staged =
            PreparedWrite::stage(&ws, rel, b"agent", &Precondition::Absent, 0o644, 100).unwrap();
        std::fs::write(ws.join(rel), b"operator").unwrap();
        assert!(staged.publish().is_err());
        assert!(!staged.published());
        drop(staged);
        assert_eq!(std::fs::read(ws.join(rel)).unwrap(), b"operator");
        assert_eq!(std::fs::read_dir(ws).unwrap().count(), 1);
    }
}
