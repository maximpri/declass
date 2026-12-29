// SPDX-License-Identifier: GPL-3.0-or-later
//! Live scratch must be on the customer-encrypted workspace. Seal a run
//! before removing its scratch. Never sweep an unrecognized or interrupted run.
use anyhow::{Result, ensure};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

fn check(id: &str) -> Result<()> {
    ensure!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "bad session"
    );
    Ok(())
}

pub(super) fn begin(ws: &Path, id: &str) -> Result<PathBuf> {
    check(id)?;
    let state = ws.join(".declass");
    for dir in [
        "tmp",
        "enterprise",
        "enterprise/active",
        "enterprise/sealed",
    ] {
        declass_fs::private::ensure_private_dir(&state.join(dir))?;
    }
    let root = state.join("enterprise/active");
    ensure!(
        fs::read_dir(&root)?.next().is_none(),
        "interrupted data requires recovery"
    );
    let run = root.join(id);
    fs::create_dir(&run)?;
    declass_fs::private::ensure_private_dir(&run)?;
    Ok(run)
}

// DCE1 + frames of u64 big-endian length, AES-256-GCM ciphertext and tag.
// Each plaintext frame is a u32 path length, UTF-8 relative path, and file
// contents. A final authenticated empty frame is mandatory. Each fresh run
// receives a unique key. An incomplete archive must never be retried with it.
fn frame(
    file: &mut File,
    key: &LessSafeKey,
    id: &str,
    index: u64,
    mut bytes: Vec<u8>,
) -> Result<()> {
    let nonce =
        Nonce::assume_unique_for_key((index as u128).to_be_bytes()[4..].try_into().unwrap());
    key.seal_in_place_append_tag(nonce, Aad::from(id.as_bytes()), &mut bytes)
        .map_err(|_| anyhow::anyhow!("seal failed"))?;
    file.write_all(&(bytes.len() as u64).to_be_bytes())?;
    file.write_all(&bytes)?;
    Ok(())
}

pub(super) fn seal(dir: &Path, id: &str, key: &str) -> Result<()> {
    check(id)?;
    ensure!(
        dir.file_name() == Some(id.as_ref()) && fs::symlink_metadata(dir)?.is_dir(),
        "unsafe run"
    );
    let key = LessSafeKey::new(
        UnboundKey::new(&aead::AES_256_GCM, &hex::decode(key)?)
            .map_err(|_| anyhow::anyhow!("invalid key"))?,
    );
    let root = dir.parent().unwrap().parent().unwrap().join("sealed");
    ensure!(fs::symlink_metadata(&root)?.is_dir(), "unsafe archive");
    let path = root.join(format!("{id}.dce"));
    let mut out = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    out.write_all(b"DCE1")?;
    let mut index = 0;
    let mut pending = vec![dir.to_path_buf()];
    while let Some(folder) = pending.pop() {
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                pending.push(path);
                continue;
            }
            ensure!(meta.is_file() && meta.nlink() == 1, "invalid scratch file");
            let relative = path.strip_prefix(dir)?;
            let name = relative
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("non-UTF8 name"))?;
            let data = declass_fs::read_file(dir, relative, 128 * 1024 * 1024)?;
            let mut body = (name.len() as u32).to_be_bytes().to_vec();
            body.extend_from_slice(name.as_bytes());
            body.extend_from_slice(&data);
            frame(&mut out, &key, id, index, body)?;
            index += 1;
        }
    }
    frame(&mut out, &key, id, index, vec![])?;
    out.sync_all()?;
    File::open(root)?.sync_all()?;
    fs::remove_dir_all(dir)?;
    Ok(())
}

pub(super) fn remove_expired(ws: &Path, ids: &[String]) -> Result<u64> {
    let mut count = 0;
    for id in ids {
        check(id)?;
    }
    let mut root = ws.to_path_buf();
    for part in [".declass", "enterprise", "sealed"] {
        root.push(part);
        match fs::symlink_metadata(&root) {
            Ok(m) => ensure!(m.is_dir(), "unsafe archive directory"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        }
    }
    for id in ids {
        let path = root.join(format!("{id}.dce"));
        match fs::symlink_metadata(&path) {
            Ok(m) => ensure!(m.is_file() && m.nlink() == 1, "unsafe archive"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
        fs::remove_file(path)?;
        count += 1;
    }
    Ok(count)
}
