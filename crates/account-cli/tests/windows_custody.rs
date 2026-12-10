#![cfg(windows)]
#![forbid(unsafe_code)]

use cortexkit_account_cli::machine::{Error, Machine};
use subc_os::windows_acl::test_support::{apply_sddl, assert_owner_only};

#[test]
fn machine_state_is_private_and_unsafe_acl_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("state/machine.json");
    assert!(matches!(Machine::load(&path), Err(Error::NotEnrolled)));
    let machine = Machine {
        account: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
        key_id: None,
        public_key_hex: "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c".into(),
        label: "Windows test computer".into(),
        vault_key_id: None,
        enrollment_jti: None,
        signin_method: None,
    };
    machine.save(&path).unwrap();
    assert_owner_only(&path, false, true);
    assert_owner_only(path.parent().unwrap(), true, true);
    assert_eq!(Machine::load(&path).unwrap().account, machine.account);
    apply_sddl(&path, "D:P(A;;FA;;;WD)", false).unwrap();
    assert!(Machine::load(&path).is_err());
}

#[test]
fn windows_binary_starts_and_offers_human_token() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("human-token"));
}
