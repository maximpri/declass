// SPDX-License-Identifier: GPL-3.0-or-later
//! First-run discovery. A process or a file on disk is evidence to show the
//! owner, never permission to connect or proof of a usable model.
use declass_provider::{backends, runtimes};
use declass_tui::setup::Candidate;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) fn ports(grants: &[String]) -> Vec<u16> {
    let mut ports = Vec::new();
    for entry in grants {
        if let Some(port) = entry
            .strip_prefix("127.0.0.1:")
            .and_then(|s| s.parse().ok())
            && port != 0
            && !ports.contains(&port)
        {
            ports.push(port);
        }
    }
    ports
}

pub(crate) async fn discover(allowed: &[u16]) -> (backends::Discovery, Vec<Candidate>) {
    let override_ports =
        std::env::var_os("DECLASS_LOCAL_PORTS").map(|_| crate::setup::bootstrap_ports());
    let scan = if override_ports.is_some() {
        None
    } else {
        runtimes::scan().await
    };
    let (ports, scan, pending) = partition(allowed, scan, override_ports.as_deref());
    let mut listing =
        backends::discover_anonymous(&ports, scan.as_ref(), Duration::from_millis(1500)).await;
    // A blocked listener isn't evidence of an idle runtime.
    listing
        .idle
        .retain(|label| !pending.iter().any(|p| p.label == *label));
    (listing, pending)
}

/// Restrict both sources before the transport is even constructed. The
/// normal per-request network and audit gates still apply to every probe.
fn partition(
    allowed: &[u16],
    mut scan: Option<runtimes::Scan>,
    requested: Option<&[u16]>,
) -> (Vec<u16>, Option<runtimes::Scan>, Vec<Candidate>) {
    let mut pending: Vec<Candidate> = Vec::new();
    let mut permitted = |port: u16, label: &str| {
        if allowed.contains(&port) {
            return true;
        }
        if port != 0 && !pending.iter().any(|p| p.port == port) {
            pending.push(Candidate {
                label: label.to_owned(),
                port,
            });
        }
        false
    };
    if let Some(requested) = requested {
        let mut ports = Vec::new();
        for &port in requested {
            if permitted(port, "Configured port") && !ports.contains(&port) {
                ports.push(port);
            }
        }
        return (ports, None, pending);
    }
    if let Some(scan) = &mut scan {
        for runtime in &mut scan.running {
            runtime.ports.retain(|&port| permitted(port, runtime.label));
        }
    }
    // Include custom approved model ports even when process inspection is
    // unavailable, e.g. for a server inside a container.
    (allowed.to_vec(), scan, pending)
}

pub(super) fn installed() -> Vec<String> {
    if std::env::var_os("DECLASS_LOCAL_PORTS").is_some() {
        return Vec::new();
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|home| installed_under(&home))
        .unwrap_or_default()
}

/// Only names under fixed, shallow runtime directories. Never open a
/// manifest, model, configuration or credential file. Ignore symlinks.
fn installed_under(home: &Path) -> Vec<String> {
    let mut hints = Vec::new();
    for (label, root, depth) in [
        ("Ollama", ".ollama/models/manifests", 4),
        ("LM Studio", ".lmstudio/models", 3),
        ("oMLX", ".omlx/models", 2),
    ] {
        let mut path = home.to_path_buf();
        if root.split('/').all(|component| {
            path.push(component);
            path.symlink_metadata().is_ok_and(|m| m.is_dir())
        }) {
            let mut budget = 1024;
            visit(&path, depth, label, &mut budget, &mut hints);
        }
    }
    hints.sort();
    hints.dedup();
    hints
}

fn visit(dir: &Path, depth: usize, label: &str, budget: &mut usize, hints: &mut Vec<String>) {
    let Ok(entries) = dir.read_dir() else { return };
    for entry in entries {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let Ok(entry) = entry else { continue };
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if depth > 1 {
            if kind.is_dir() {
                visit(&entry.path(), depth - 1, label, budget, hints);
            }
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(model) = dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !kind.is_file() || name.starts_with('.') || model.starts_with('.') {
            continue;
        }
        let id = match label {
            "Ollama" => format!("{model}:{name}"),
            "LM Studio" if name.ends_with(".gguf") || name.ends_with(".safetensors") => {
                model.into()
            }
            "oMLX" if name.ends_with(".safetensors") => model.into(),
            _ => continue,
        };
        if id.len() <= 200 && declass_tui::term::safe(&id) == id && !id.contains('\n') {
            hints.push(format!("{label} · {id}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_authority_and_process_ports_are_filtered_before_discovery() {
        let grants = [
            "localhost:88",
            "[::1]:80",
            "127.0.0.1:0",
            "10.0.0.4:8111",
            "127.0.0.1:9911",
            "127.0.0.1:9011",
            "127.0.0.1:9911",
        ]
        .map(str::to_owned);
        let allowed = ports(&grants);
        assert_eq!(allowed, [9911, 9011]);
        let scan = runtimes::Scan {
            ports_known: true,
            running: vec![runtimes::Running {
                label: "Ollama",
                ports: vec![9911, 11434, 11434],
            }],
        };
        let (probes, filtered, blocked) = partition(&allowed, Some(scan.clone()), None);
        assert_eq!(probes, allowed);
        assert_eq!(filtered.unwrap().running[0].ports, [9911]);
        assert_eq!(
            blocked,
            [Candidate {
                label: "Ollama".into(),
                port: 11434
            }]
        );
        let (probes, _, blocked) = partition(&[], Some(scan.clone()), None);
        assert!(probes.is_empty());
        assert_eq!(blocked.len(), 2);
        let (probes, filtered, blocked) =
            partition(&allowed, Some(scan), Some(&[0, 9011, 9011, 1234]));
        assert_eq!(probes, [9011]);
        assert!(filtered.is_none());
        assert_eq!(
            blocked,
            [Candidate {
                label: "Configured port".into(),
                port: 1234
            }]
        );
    }

    #[test]
    fn fixed_model_directories_supply_deduplicated_hints_only() {
        use std::fs;
        let home = tempfile::tempdir().unwrap();
        for file in [
            ".ollama/models/manifests/registry.ollama.ai/library/qwen3/8b",
            ".lmstudio/models/org/agent/one.gguf",
            ".lmstudio/models/org/agent/two.gguf",
            ".lmstudio/models/org/ignored/weights.txt",
            ".omlx/models/coder/model.safetensors",
            ".omlx/models/bad\nname/model.safetensors",
            "other/model.safetensors",
        ] {
            let path = home.path().join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "private test content").unwrap();
        }
        std::os::unix::fs::symlink(
            home.path().join("other"),
            home.path().join(".omlx/models/link"),
        )
        .unwrap();
        assert_eq!(
            installed_under(home.path()),
            ["LM Studio · agent", "Ollama · qwen3:8b", "oMLX · coder"]
        );
    }
}
