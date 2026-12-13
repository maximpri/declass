// SPDX-License-Identifier: GPL-3.0-or-later
//! Local model runtimes found by their processes, and the loopback ports
//! those processes listen on.
//!
//! A runtime's default port says little on its own: several share 8000 and
//! 8080, and a server started with `--port` listens anywhere. So discovery
//! also asks the OS which processes are runtimes (`ps`) and which TCP ports
//! they listen on (`lsof` on macOS, `ss` on Linux), and probes those ports
//! as well, with the runtime's name and API path. A runtime that runs but
//! listens nowhere (an LM Studio whose server is off) is reported too, so
//! setup can say how to start it.
//!
//! Command lines are read only to classify a process: they may hold keys
//! (`--api-key …`), so nothing here keeps, logs or returns them. Only fixed
//! system binaries are run, by absolute path, each with a deadline.

use std::collections::BTreeMap;
use std::time::Duration;

/// A runtime whose processes are running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Running {
    /// The runtime's name, as [`crate::backends::Preset::label`] gives it
    /// where there is a preset.
    pub label: &'static str,
    /// Loopback-reachable TCP ports its processes listen on.
    pub ports: Vec<u16>,
}

/// What the process scan found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scan {
    pub running: Vec<Running>,
    /// The listening ports could be read. Without them, a runtime with no
    /// ports is not known to be silent.
    pub ports_known: bool,
}

/// How to start a runtime's server when it runs without one, for setup's hint.
pub fn start_hint(label: &str) -> &'static str {
    match label {
        "Ollama" => "start it with `ollama serve`, or open the Ollama app",
        "LM Studio" => "start it with `lms server start`, or Developer → Start Server in the app",
        "Jan local API" => "turn on Settings → Local API Server in Jan",
        "GPT4All" => "turn on Settings → Application → Enable Local API Server in GPT4All",
        _ => "start its OpenAI-compatible server",
    }
}

const DEADLINE: Duration = Duration::from_secs(2);

/// The runtimes running on this machine and their listening ports; `None`
/// where processes cannot be listed (Windows, or `ps` failed).
pub async fn scan() -> Option<Scan> {
    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        return None;
    }
    let ps = first_existing(&["/bin/ps", "/usr/bin/ps"])?;
    let listing = run(ps, &["-A", "-ww", "-o", "pid=,args="]).await?;
    let own = std::process::id();
    let mut pids: BTreeMap<&'static str, Vec<u32>> = BTreeMap::new();
    for (pid, command) in listing.lines().filter_map(parse_ps_line) {
        if pid == own {
            continue;
        }
        if let Some(label) = classify(&executable_name(command), command) {
            pids.entry(label).or_default().push(pid);
        }
    }
    if pids.is_empty() {
        return Some(Scan {
            running: Vec::new(),
            ports_known: true,
        });
    }
    let all: Vec<u32> = pids.values().flatten().copied().collect();
    let listening = listening_ports(&all).await;
    let ports_known = listening.is_some();
    let listening = listening.unwrap_or_default();
    let running = pids
        .into_iter()
        .map(|(label, pids)| {
            let mut ports: Vec<u16> = pids
                .iter()
                .filter_map(|pid| listening.get(pid))
                .flatten()
                .copied()
                .collect();
            ports.sort_unstable();
            ports.dedup();
            Running { label, ports }
        })
        .collect();
    Some(Scan {
        running,
        ports_known,
    })
}

fn first_existing(paths: &[&'static str]) -> Option<&'static str> {
    paths
        .iter()
        .copied()
        .find(|p| std::path::Path::new(p).is_file())
}

/// A command's standard output, or `None` when it could not run, failed to
/// start, or missed its deadline.
async fn run(program: &str, args: &[&str]) -> Option<String> {
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(DEADLINE, command.output())
        .await
        .ok()?
        .ok()?;
    // lsof exits 1 when one of the processes has no matching socket.
    String::from_utf8(out.stdout).ok()
}

/// Ports by pid; `None` where the OS does not say.
async fn listening_ports(pids: &[u32]) -> Option<BTreeMap<u32, Vec<u16>>> {
    if cfg!(target_os = "macos") {
        let list = pids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let text = run(
            "/usr/sbin/lsof",
            &["-nP", "-a", "-p", &list, "-iTCP", "-sTCP:LISTEN", "-Fpn"],
        )
        .await?;
        Some(parse_lsof(&text))
    } else {
        let ss = first_existing(&["/usr/bin/ss", "/bin/ss", "/usr/sbin/ss", "/sbin/ss"])?;
        let text = run(ss, &["-H", "-ltnp"]).await?;
        Some(parse_ss(&text, pids))
    }
}

/// `ps -o pid=,args=`: the pid, then the command line.
fn parse_ps_line(line: &str) -> Option<(u32, &str)> {
    let line = line.trim_start();
    let (pid, command) = line.split_once(char::is_whitespace)?;
    Some((pid.parse().ok()?, command.trim()))
}

/// `lsof -Fpn`: a `p<pid>` line, then an `n<address>` line per socket
/// (`n127.0.0.1:8080`, `n*:8080`, `n[::1]:8080`).
pub(crate) fn parse_lsof(text: &str) -> BTreeMap<u32, Vec<u16>> {
    let mut out: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
    let mut pid = None;
    for line in text.lines() {
        if let Some(p) = line.strip_prefix('p') {
            pid = p.parse().ok();
        } else if let (Some(address), Some(pid)) = (line.strip_prefix('n'), pid)
            && let Some(port) = loopback_port(address)
        {
            out.entry(pid).or_default().push(port);
        }
    }
    out
}

/// `ss -H -ltnp`: a row per listening socket, the local address fourth and
/// its processes last: `LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:*
/// users:(("llama-server",pid=123,fd=3))`.
pub(crate) fn parse_ss(text: &str, pids: &[u32]) -> BTreeMap<u32, Vec<u16>> {
    let mut out: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
    for line in text.lines() {
        let Some(port) = line.split_whitespace().nth(3).and_then(loopback_port) else {
            continue;
        };
        for rest in line.split("pid=").skip(1) {
            let pid: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(pid) = pid.parse::<u32>()
                && pids.contains(&pid)
            {
                out.entry(pid).or_default().push(port);
            }
        }
    }
    out
}

/// The port of a listening address reachable on loopback: bound to every
/// address or to loopback itself. A socket bound to one LAN address is not
/// reachable at 127.0.0.1, where discovery asks.
fn loopback_port(address: &str) -> Option<u16> {
    let (host, port) = address.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = host.split('%').next().unwrap_or(host);
    let reachable = matches!(host, "*" | "0.0.0.0" | "::" | "localhost" | "::1")
        || host.starts_with("127.")
        || host == "::ffff:127.0.0.1";
    reachable
        .then(|| port.parse().ok())
        .flatten()
        .filter(|port| *port > 0)
}

/// The executable's file name from a command line: an app bundle's path may
/// hold spaces (`/Applications/LM Studio.app/Contents/MacOS/LM Studio`).
pub(crate) fn executable_name(command: &str) -> String {
    if let Some(at) = command.find(".app/Contents/MacOS/") {
        let rest = &command[at + ".app/Contents/MacOS/".len()..];
        let bundle = command[..at].rsplit('/').next().unwrap_or_default();
        let end = if bundle.contains(' ') {
            rest.find(" -").unwrap_or(rest.len())
        } else {
            rest.find(' ').unwrap_or(rest.len())
        };
        return rest[..end].trim().to_owned();
    }
    let path = command.split_whitespace().next().unwrap_or(command);
    path.rsplit('/').next().unwrap_or(path).to_owned()
}

/// Lower-case letters and digits of a path's last part: `mlx_lm.server`
/// reads `mlxlmserver`, `/usr/bin/llama-server` reads `llamaserver`.
fn token(value: &str) -> String {
    value
        .trim_matches(['"', '\''])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(value)
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_lowercase)
        .collect()
}

/// Which runtime a process is, from its executable and, when that is an
/// interpreter or a shell (`python -m vllm.entrypoints…`), its first
/// arguments. `tail -f ollama.log` is not Ollama.
pub(crate) fn classify(name: &str, command: &str) -> Option<&'static str> {
    let words: Vec<&str> = command
        .split_whitespace()
        .take(4)
        .take_while(|w| !w.starts_with("--"))
        .collect();
    let prefix = words.join(" ").to_ascii_lowercase();
    let launcher = words.first().is_some_and(|first| {
        let exe = token(first);
        exe.starts_with("python")
            || [
                "node", "uv", "uvx", "sh", "bash", "zsh", "env", "conda", "pipx",
            ]
            .contains(&exe.as_str())
    });
    let arguments = if launcher { words.len() } else { 1 };
    let candidates: Vec<String> = std::iter::once(name)
        .chain(words.iter().copied().take(arguments))
        .map(token)
        .filter(|t| !t.contains("declass"))
        .collect();
    let has = |marker: &str| candidates.iter().any(|t| t.contains(marker));
    let is = |names: &[&str]| candidates.iter().any(|t| names.contains(&t.as_str()));
    // The executable itself, for names too short to match inside others.
    let exe = |names: &[&str]| {
        std::iter::once(name)
            .chain(words.first().copied())
            .any(|t| names.contains(&token(t).as_str()))
    };
    let label = if has("lmstudio")
        || has("llmster")
        || prefix.contains("lm studio")
        || prefix.contains(".lmstudio/")
    {
        // LM Studio hosts llama.cpp workers: they are LM Studio's.
        "LM Studio"
    } else if exe(&["strata", "strataengine", "strataexe"]) {
        "Strata"
    } else if exe(&["tensorfold", "tensorfoldnative", "tensorfoldexe"]) {
        "TensorFold"
    } else if has("omlx") {
        "oMLX"
    } else if has("ollama") {
        "Ollama"
    } else if has("koboldcpp") {
        "KoboldCpp"
    } else if has("localai") {
        "LocalAI"
    } else if has("lmdeploy") {
        "LMDeploy"
    } else if has("sglang") {
        "SGLang"
    } else if has("vllm") {
        "vLLM"
    } else if has("gpt4all") {
        "GPT4All"
    } else if has("litellm") {
        "LiteLLM proxy"
    } else if has("lemonadeserver") || exe(&["lemonade"]) {
        "Lemonade"
    } else if exe(&["exo"]) || (launcher && is(&["exo"])) {
        "exo"
    } else if is(&[
        "jan",
        "jandesktop",
        "jannightly",
        "janbeta",
        "janllamaworker",
    ]) || prefix.contains("/jan.app/")
        || prefix.contains("/.jan/")
    {
        "Jan local API"
    } else if has("llamaserver")
        || has("llamacpp")
        || words.first().is_some_and(|first| {
            token(first) == "llama" && matches!(words.get(1).copied(), Some("serve" | "server"))
        })
    {
        "llama.cpp server"
    } else if is(&["mlxserve"]) {
        "mlx-serve"
    } else if has("mlxlm") {
        "MLX (mlx_lm.server)"
    } else {
        return None;
    };
    Some(label)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(command: &str) -> Option<&'static str> {
        classify(&executable_name(command), command)
    }

    #[test]
    fn processes_name_their_runtime() {
        let cases = [
            ("/usr/local/bin/ollama serve", Some("Ollama")),
            (
                "/Applications/Ollama.app/Contents/Resources/ollama runner --model x",
                Some("Ollama"),
            ),
            (
                "/Applications/LM Studio.app/Contents/MacOS/LM Studio --type=renderer",
                Some("LM Studio"),
            ),
            ("/Users/u/.lmstudio/bin/llmster", Some("LM Studio")),
            (
                "/Users/u/.lmstudio/extensions/backends/llama.cpp/llama-server --port 41343",
                Some("LM Studio"),
            ),
            (
                "/opt/llama.cpp/build/bin/llama-server -m m.gguf --port 9000",
                Some("llama.cpp server"),
            ),
            ("llama serve -m m.gguf", Some("llama.cpp server")),
            (
                "/usr/bin/python3 -m vllm.entrypoints.openai.api_server",
                Some("vLLM"),
            ),
            ("/home/u/.venv/bin/vllm serve Qwen/Qwen3", Some("vLLM")),
            (
                "python -m sglang.launch_server --model-path m",
                Some("SGLang"),
            ),
            (
                "python3 -m mlx_lm.server --model m",
                Some("MLX (mlx_lm.server)"),
            ),
            ("/opt/homebrew/bin/mlx-serve --model m", Some("mlx-serve")),
            ("/Users/u/.venv/bin/omlx serve", Some("oMLX")),
            ("./koboldcpp --model m.gguf", Some("KoboldCpp")),
            ("/usr/bin/local-ai run", Some("LocalAI")),
            ("lmdeploy serve api_server m", Some("LMDeploy")),
            ("litellm --config c.yaml", Some("LiteLLM proxy")),
            ("/usr/local/bin/lemonade-server serve", Some("Lemonade")),
            ("uv run exo", Some("exo")),
            (
                "/Applications/Jan.app/Contents/MacOS/Jan",
                Some("Jan local API"),
            ),
            (
                "/Applications/GPT4All.app/Contents/MacOS/gpt4all",
                Some("GPT4All"),
            ),
            // Mentions are not runtimes.
            ("tail -f /tmp/ollama.log", None),
            ("vim notes-about-vllm.md", None),
            ("/usr/bin/python3 manage.py runserver", None),
            ("/bin/zsh", None),
            ("/usr/local/bin/declass setup --local ollama", None),
            ("/usr/bin/exodus", None),
        ];
        for (command, want) in cases {
            assert_eq!(of(command), want, "{command}");
        }
    }

    #[test]
    fn listening_ports_are_read_per_process_and_only_on_loopback() {
        let lsof = "p100\nf5\nn127.0.0.1:11434\nf6\nn*:41343\np200\nf3\nn192.168.1.5:8080\nf4\nn[::1]:9931\n";
        let ports = parse_lsof(lsof);
        assert_eq!(ports.get(&100), Some(&vec![11434, 41343]));
        assert_eq!(ports.get(&200), Some(&vec![9931]));
        let ss = "LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:* users:((\"llama-server\",pid=123,fd=3))\n\
                  LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n\
                  LISTEN 0 4096 [::]:11434 [::]:* users:((\"ollama\",pid=456,fd=4))\n\
                  LISTEN 0 4096 10.0.0.2:8000 0.0.0.0:* users:((\"vllm\",pid=789,fd=4))\n";
        let ports = parse_ss(ss, &[123, 456, 789]);
        assert_eq!(ports.get(&123), Some(&vec![8080]));
        assert_eq!(ports.get(&456), Some(&vec![11434]));
        assert_eq!(
            ports.get(&789),
            None,
            "a LAN-only socket is not reachable on loopback"
        );
        assert!(!ports.contains_key(&1));
        assert_eq!(
            parse_ps_line("  4321 /usr/local/bin/ollama serve"),
            Some((4321, "/usr/local/bin/ollama serve"))
        );
    }
}
