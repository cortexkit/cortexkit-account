#![cfg(windows)]
//! Windows shows a person what stands inside the finished program, so the test asks Windows.

use cortexkit_windows_program_info::{check_program, Program};

#[test]
fn windows_shows_the_programs_name_version_and_icon() {
    check_program(
        env!("CARGO_BIN_EXE_ck-account").as_ref(),
        &Program {
            file: "ck-account",
            description: "CortexKit account",
            version: env!("CARGO_PKG_VERSION"),
        },
    )
    .unwrap_or_else(|wrong| panic!("{wrong}"));
}
