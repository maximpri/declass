// SPDX-License-Identifier: GPL-3.0-or-later
//! Grant the scripted frontier's ephemeral loopback port in the test owner config.
pub fn frontier(home: &std::path::Path, args: &[&str]) {
    let Some(url) = args
        .windows(2)
        .find(|a| a[0] == "--frontier-url")
        .map(|a| a[1])
    else {
        return;
    };
    let url = url::Url::parse(url).unwrap();
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    let port = url.port().unwrap();
    let path = home.join("config.toml");
    let mut cfg = std::fs::read_to_string(&path).unwrap_or_default();
    if !cfg.contains("[network.frontier]") {
        cfg.push_str(&format!(
            "\n[network.frontier]\nallow=['127.0.0.1:{port}']\n"
        ));
        std::fs::write(path, cfg).unwrap();
    }
}
