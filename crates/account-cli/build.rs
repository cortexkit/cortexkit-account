//! Puts the name, version and icon that Windows shows a person into the program.

use cortexkit_windows_program_info::{embed, Program};

fn main() {
    embed(&Program {
        file: "ck-account",
        description: "CortexKit account",
        version: env!("CARGO_PKG_VERSION"),
    });
}
