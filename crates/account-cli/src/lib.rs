pub mod approval;
mod browser;
mod callosum_account;
mod callosum_step;
pub mod client;
mod computer_add;
pub mod connected_devices;
pub mod cooldown;
pub mod deletion;
mod device_list;
pub mod device_scalar;
pub mod device_transcript;
pub mod devices;
pub mod devices_add;
pub mod devices_leave;
pub mod devices_list_json;
pub mod display;
pub mod enrollment_state;
pub mod first_computer;
pub mod flow;
mod helper;
mod helper_io;
pub mod join_enroll;
#[doc(hidden)]
pub mod line_causes;
pub mod login_choice;
pub mod login_finish;
pub mod machine;
pub mod machine_cause;
pub mod machine_identity;
pub mod machine_listener;
pub mod machine_signer;
pub mod new_computer;
pub mod notice;
pub mod oauth;
pub mod pair_login;
pub mod plexus_relay;
#[cfg(unix)]
mod private_group;
pub mod proof;
pub mod relay;
mod relay_secret;
mod relay_vault;
mod relay_wire;
mod removal_checklist;
pub mod secret_file;
pub mod status;
mod terminal_echo;
pub mod vault_grants;

#[cfg(test)]
pub(crate) mod test_support {
    /// A temp folder the secret-file checks accept even beneath a sticky shared
    /// folder such as `/tmp`: owned and exactly `0700` on Unix. Windows keeps
    /// the default temp folder; its private-folder rules are applied separately.
    pub(crate) fn private_tempdir() -> tempfile::TempDir {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap()
        }
        #[cfg(not(unix))]
        {
            tempfile::tempdir().unwrap()
        }
    }

    /// Same private folder as [`private_tempdir`], rooted at `path` instead of
    /// the default temp folder, for tests that must avoid a symlinked `TMPDIR`
    /// or keep the folder under a scratch volume.
    pub(crate) fn private_tempdir_in(path: &std::path::Path) -> tempfile::TempDir {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in(path)
                .unwrap()
        }
        #[cfg(not(unix))]
        {
            tempfile::tempdir_in(path).unwrap()
        }
    }
}
