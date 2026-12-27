// SPDX-License-Identifier: GPL-3.0-or-later
//! The standalone binary always checks for machine enrollment.

fn main() -> std::process::ExitCode {
    declass_cli::main_with(declass_cli::Embedding::standalone())
}
