// SPDX-License-Identifier: GPL-3.0-or-later
fn main() -> std::process::ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("enterprise operation interrupted")));
    declass_cli::enterprise::main()
}
