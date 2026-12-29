// SPDX-License-Identifier: GPL-3.0-or-later
//! One process, one pinned reader, multiple owner updates.
use declass_network::{Channel, Policy, check, install, install_owner};

#[test]
fn new_decisions_follow_owner_grants_and_revocations_without_replacing_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("owner");
    let state = dir.path().join("state");
    let base = Policy::new(state.clone());
    let file = path.clone();
    let initial = base.clone();
    install_owner(base.clone(), path.clone(), move || {
        let mut policy = initial.clone();
        let raw = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
        policy.set(Channel::Frontier, raw.lines().map(str::to_owned).collect())?;
        Ok(policy)
    })
    .unwrap();
    let allowed = || check(Channel::Frontier, "api.z.ai", 443, "request").is_ok();
    assert!(!allowed());
    std::fs::write(&path, "api.z.ai:443").unwrap();
    assert!(std::thread::spawn(allowed).join().unwrap());
    assert!(check(Channel::Local, "api.z.ai", 443, "request").is_err());
    assert!(check(Channel::Frontier, "api.z.ai", 444, "request").is_err());
    assert!(install(base.clone()).is_err());
    assert!(
        install_owner(
            base.clone(),
            path.with_extension("other"),
            || unreachable!()
        )
        .is_err()
    );
    install_owner(base.clone(), path.clone(), || unreachable!()).unwrap();
    std::fs::write(&path, "").unwrap();
    assert!(!allowed());
    std::fs::write(&path, "api.z.ai:443\n*:443").unwrap();
    assert!(!allowed());
    std::fs::write(&path, "api.z.ai:443").unwrap();
    assert!(allowed());
    let mut managed = base;
    managed.bind("pinned", None);
    assert!(install_owner(managed, path, || unreachable!()).is_err());
    let log = std::fs::read_to_string(state.join("network-audit.jsonl")).unwrap();
    assert_eq!(log.lines().count(), 7);
}
