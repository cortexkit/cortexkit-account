//! A login on a computer whose account was deleted, or that still asked to join a deleted one. It
//! clears what belongs to that account and goes on with a new sign-in and a new key.

use super::finish::asked_to_join_a_deleted_one;
use super::start_again::{
    after_the_challenge_expired, assert_joined, join_steps, joins, repeat, resumed,
    save_lost_request, vault_keys, with_two_keys, SECOND_KEY_ID,
};
use super::*;
use cortexkit_account_cli::secret_file::write_secret_atomic;

const DELETED_ACCOUNT: &str = "01K00000000000000000000F98";
const NEW_KEY: &str = "This computer gets a new key, so please sign in once more.";

/// Leaves this computer in the deleted account, with vault key 1. Key 2 is the recorded one, which
/// alone can complete the recorded sign-in.
pub(super) fn in_a_deleted_account() -> PairReplay {
    let replay = with_two_keys(SECOND_KEY_ID);
    Machine {
        account: DELETED_ACCOUNT.into(),
        key_id: Some("01K00000000000000000000F97".into()),
        public_key_hex: hex(SigningKey::from_bytes(&[0x42; 32])
            .verifying_key()
            .as_bytes()),
        label: s(replay.replay.computer(), "name").into(),
        vault_key_id: Some(MACHINE_KEY_ID.into()),
        enrollment_jti: None,
        signin_method: Some("github".into()),
    }
    .save(&replay.run.paths.machine)
    .unwrap();
    replay
}

/// The service's answer to the question whether the account key works.
pub(super) fn key_answer(status: u16, code: &str) -> Step {
    Step::new("POST", "/v1/machine/token/challenge", Value::Null).refusal(status, code)
}

/// What Connected Devices is asked after its material, until it has joined.
fn until_joined(replay: &PairReplay) -> Vec<Value> {
    vec![
        no_copy(),
        replay.proofs(),
        replay.adopt(),
        replay.status("pending"),
        replay.status("active"),
    ]
}

#[test]
fn a_computer_of_a_deleted_account_joins_another_one_with_a_new_key() {
    for token_is_foreign in [false, true] {
        let replay = in_a_deleted_account();
        let file = |name: &str| replay.run.paths.machine.with_file_name(name);
        let token = app_token(if token_is_foreign {
            ACCOUNT
        } else {
            DELETED_ACCOUNT
        });
        write_secret_atomic(&file("account.jwt"), token.as_bytes()).unwrap();
        write_secret_atomic(&file("relay.json"), b"{}").unwrap();
        let deleted = vec![key_answer(403, "account_deleted")];
        Fresh::build(&replay, deleted, true, join_steps(&replay), ACCOUNT).run(
            &replay,
            until_joined(&replay),
            Some(ACCOUNT),
            vec![code_event(), approval_wait(), done()],
            0,
        );
        assert_joined(&replay);
        // The old key is gone, and nothing of another account went with it.
        assert_eq!(vault_keys(&replay), json!([SECOND_KEY_ID]));
        assert!(!file("relay.json").exists());
        assert_eq!(file("account.jwt").exists(), token_is_foreign);
    }
}

#[test]
fn a_person_reads_first_that_the_account_was_deleted() {
    let replay = in_a_deleted_account();
    let server = StandIn::new(vec![
        key_answer(403, "account_deleted"),
        Step::new("POST", "/v1/machine/enroll/start", Value::Null)
            .refusal(503, "authentication_unavailable"),
    ]);
    let script = vec![replay.material(&server.base), cancel()];
    let output = interactive::run_in_terminal(&replay, &server.base, script, "2\n3\n");
    let shown = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let first = format!("The account that this computer was in was deleted: {DELETED_ACCOUNT}.");
    assert!(shown.starts_with(&first), "{shown}");
    let at = |text: &str| {
        shown
            .find(text)
            .unwrap_or_else(|| panic!("{text}: {shown}"))
    };
    assert!(at(NEW_KEY) < at("Where should the sign-in page open?"));
    assert!(!shown.contains("ck account forget"), "{shown}");
    replay.finish_script();
    server.finish();
    // The sign-in failed, but the deleted account is cleared all the same.
    assert!(!replay.run.paths.machine.exists());
    assert_eq!(vault_keys(&replay), json!([SECOND_KEY_ID]));
}

/// `--resume` never signs in anew, and a deletion that only waits can still be cancelled.
#[test]
fn a_computer_stays_as_it_is_with_resume_or_while_the_deletion_waits() {
    for (status, code, resume, message, exit, group) in [
        (
            403,
            "account_deleted",
            true,
            deletion::DELETED_MESSAGE,
            5,
            "sign_in",
        ),
        (
            409,
            "account_deletion_pending",
            false,
            deletion::PENDING_MESSAGE,
            6,
            "wait",
        ),
    ] {
        let replay = in_a_deleted_account();
        let before = fs::read(&replay.run.paths.machine).unwrap();
        let server = StandIn::new(vec![key_answer(status, code)]);
        let mut command = replay.command(&server.base, vec![], None);
        if resume {
            command.arg("--resume");
        }
        Stream::start(&mut command).finish(
            vec![caused(refused(code, message), code, group, None)],
            exit,
        );
        assert_eq!(fs::read(&replay.run.paths.machine).unwrap(), before);
        assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
        server.finish();
    }
}

/// This computer still waited when the account was deleted. The person comes back with another
/// account, so nothing more is done for the old request than to ask what became of it.
#[test]
fn a_request_of_a_deleted_account_makes_way_for_another_account() {
    let mut replay = PairReplay::new();
    replay.key_id = SECOND_KEY_ID;
    let deleted = vec![replay.pending_poll().refusal(403, "account_deleted")];
    let fresh = Fresh::build(&replay, deleted, true, join_steps(&replay), ACCOUNT);
    replay.store_pending(&fresh.server.base);
    let paths = &replay.run.paths;
    let mut machine = Machine::load(&paths.machine).unwrap();
    machine.account = DELETED_ACCOUNT.into();
    machine.save(&paths.machine).unwrap();
    let mut pending = enrollment_state::load(&paths.enrollment).unwrap().unwrap();
    pending.account = DELETED_ACCOUNT.into();
    enrollment_state::save(&paths.enrollment, &pending).unwrap();
    let join = step(
        "status",
        Value::Null,
        json!({"state": "pending", "enrollment_id": pending.device_id,
            "account": DELETED_ACCOUNT}),
    );
    fresh.run_after(
        &replay,
        vec![join, cancel_request(&json!(pending.device_id))],
        until_joined(&replay),
        Some(ACCOUNT),
        vec![code_event(), approval_wait(), done()],
        0,
    );
    assert_joined(&replay);
    assert_eq!(vault_keys(&replay), json!([SECOND_KEY_ID]));
}

#[test]
fn a_deleted_request_is_cleared_even_after_the_vault_loses_its_key() {
    let mut replay = PairReplay::new();
    replay.key_id = "signing:ck-account-machine:3";
    replay.ck = platform::native_vault(
        replay.run._dir.path(),
        json!({
            "mode": "pair-login",
            "only_its_keys": true,
            "seeds": {MACHINE_KEY_ID: "42".repeat(32)},
            "seed": replay.replay.computer()["machine_ed25519_seed_hex"],
        }),
    );
    let deleted = vec![replay.pending_poll().refusal(403, "account_deleted")];
    let fresh = Fresh::build(&replay, deleted, true, join_steps(&replay), ACCOUNT);
    replay.store_pending(&fresh.server.base);
    let path = &replay.run.paths.machine;
    let mut machine = Machine::load(path).unwrap();
    machine.vault_key_id = Some(SECOND_KEY_ID.into());
    machine.save(path).unwrap();
    let relay = path.with_file_name("relay.json");
    write_secret_atomic(&relay, b"{}").unwrap();

    fresh.run_after(
        &replay,
        vec![replay.status("pending"), replay.cancel_own()],
        until_joined(&replay),
        Some(ACCOUNT),
        vec![code_event(), approval_wait(), done()],
        0,
    );
    assert_joined(&replay);
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID, replay.key_id]));
    assert!(!relay.exists());
}

/// The same run signs in anew. Connected Devices can hear of the deletion before this program
/// does, but only the account service's own word ends the request.
#[test]
fn a_request_of_a_deleted_account_ends_and_the_same_run_signs_in() {
    for connected_devices_knows in [false, true] {
        let mut replay = PairReplay::new();
        replay.key_id = SECOND_KEY_ID;
        let deleted = vec![replay.pending_poll().refusal(403, "account_deleted")];
        let fresh = Fresh::build(&replay, deleted, true, join_steps(&replay), ACCOUNT);
        replay.store_pending(&fresh.server.base);
        let status = if connected_devices_knows {
            join_error("status", Value::Null, 3, "account_deleted", "deleted")
        } else {
            replay.status("pending")
        };
        // Connected Devices still holds the old join, even after the account refuses it.
        let mut script = vec![
            replay.adopt(),
            status,
            replay.status("pending"),
            replay.cancel_own(),
            replay.material(&fresh.server.base),
        ];
        script.extend(until_joined(&replay));
        let mut command = replay.command(&fresh.server.base, script, Some(ACCOUNT));
        let mut stream = Stream::start(&mut command);
        stream.expect(resumed());
        fresh.hand_back(&stream);
        stream.finish(vec![code_event(), approval_wait(), done()], 0);
        replay.finish_script();
        fresh.server.finish();
        assert_joined(&replay);
        assert_eq!(vault_keys(&replay), json!([SECOND_KEY_ID]));
    }
}

/// Without the account service's word the request stays, whatever Connected Devices says.
#[test]
fn a_request_stays_if_only_connected_devices_calls_the_account_deleted() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![replay.pending_poll()]);
    replay.store_pending(&server.base);
    let script = vec![
        replay.adopt(),
        join_error("status", Value::Null, 3, "account_deleted", "deleted"),
    ];
    Stream::start(&mut replay.command(&server.base, script, None)).finish(
        vec![
            resumed(),
            caused(
                refused("account_deleted", deletion::DELETED_MESSAGE),
                "account_deleted",
                "sign_in",
                None,
            ),
        ],
        5,
    );
    replay.finish_script();
    server.finish();
    assert!(replay.run.paths.enrollment.exists());
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
}

/// The reply to the request was lost, and the account was deleted before it was sent again.
#[test]
fn a_lost_request_of_a_deleted_account_is_replaced_by_a_new_sign_in() {
    let replay = with_two_keys(SECOND_KEY_ID);
    let deleted = vec![repeat().refusal(403, "account_deleted")];
    joins(&replay, deleted, after_the_challenge_expired());
    assert_eq!(vault_keys(&replay), json!([SECOND_KEY_ID]));
}

#[test]
fn a_person_reads_that_the_account_of_the_request_was_deleted() {
    let replay = with_two_keys(SECOND_KEY_ID);
    let server = StandIn::new(vec![
        repeat().refusal(403, "account_deleted"),
        Step::new("POST", "/v1/machine/enroll/start", Value::Null)
            .refusal(503, "authentication_unavailable"),
    ]);
    save_lost_request(&replay, &server.base, after_the_challenge_expired());
    let mut script = drops_keys();
    script.extend([replay.material(&server.base), cancel()]);
    let output = interactive::run_in_terminal(&replay, &server.base, script, "2\n3\n");
    let shown = String::from_utf8_lossy(&output.stdout);
    let gone = format!("The account that this computer asked to join was deleted, so its request is over: {ACCOUNT}.");
    let at = |text: &str| {
        shown
            .find(text)
            .unwrap_or_else(|| panic!("{text}: {shown}"))
    };
    assert!(at(&gone) < at(NEW_KEY));
    replay.finish_script();
    server.finish();
}

#[test]
fn resume_drops_a_request_of_a_deleted_account_and_never_signs_in() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![replay.pending_poll().refusal(403, "account_deleted")]);
    replay.store_pending(&server.base);
    let script = vec![
        replay.adopt(),
        replay.status("pending"),
        replay.status("pending"),
        replay.cancel_own(),
    ];
    let mut command = replay.command(&server.base, script, None);
    Stream::start(command.arg("--resume")).finish(
        vec![
            resumed(),
            caused(
                refused("account_deleted", &asked_to_join_a_deleted_one()),
                "account_deleted",
                "sign_in",
                None,
            ),
        ],
        5,
    );
    replay.finish_script();
    server.finish();
    assert!(!replay.run.paths.enrollment.exists() && !replay.run.paths.machine.exists());
}
