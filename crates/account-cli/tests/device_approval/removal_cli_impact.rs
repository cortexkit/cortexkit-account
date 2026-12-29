use super::*;

const WARNING: &str = "Once Build server has left your account, none of your devices can approve a new one. A new device then waits 48 hours after all warnings arrive, or up to 7 days.";
const CHANGE: &str = "This removal has changed since you signed in.";
const QUESTION: &str = "Remove Build server now? [y/N]: ";
const ACCOUNT_ONLY: Impact<'static> = Impact {
    scope: "account",
    ..ENTRY
};
const MACHINE_ONLY: Impact<'static> = Impact {
    further: &[("machine", EXTRA_KEY)],
    ..ACCOUNT_ONLY
};
const MORE_ENTRIES: Impact<'static> = Impact {
    further: &[
        ("rendezvous", LINKED),
        ("machine", EXTRA_KEY),
        ("rendezvous", SECOND_LINKED),
    ],
    ..PAIRED
};
const SAME_PREFIX: &str = "1111111122222222222222222222222222222222222222222222222222222222";

fn scope_text(impact: Impact<'_>, name: &str) -> String {
    match (impact.scope, impact.further.iter().any(|(r, _)| *r == "rendezvous")) {
        ("entry", _) => format!("This removes only the account entry of {name}. {ANOTHER_ENTRY}"),
        (_, true) => format!("This removes {name} from your account and from Connected Devices."),
        (_, false) => format!("This removes {name} from your account. Its entry in Connected Devices is already gone."),
    }
}

fn decision_text(impact: Impact<'_>, subject: &str, name: &str) -> String {
    match (
        impact.scope,
        impact.further.iter().any(|(r, _)| *r == "rendezvous"),
    ) {
        ("entry", _) => format!("The account entry of {name} is removed. {ANOTHER_ENTRY}"),
        (_, true) => format!("{subject} is removed from your account and from Connected Devices."),
        (_, false) => format!("{subject} is removed from your account."),
    }
}

#[test]
fn verified_shapes_print_only_their_own_scope_with_safe_names() {
    for (label, inside, subject) in [
        (TARGET, TARGET, TARGET),
        ("ThIs CoMpUtEr", "the other computer", "The other computer"),
        (WORKER_JWT, "the other computer", "The other computer"),
    ] {
        for impact in [ENTRY, ACCOUNT_ONLY, PAIRED, MACHINE_ONLY, MORE_ENTRIES] {
            for state in ["retiring", "removed"] {
                let ceremony = Ceremony::new("email", HandoffMode::Paste);
                let impact = Impact {
                    warning: true,
                    ..impact
                };
                let mut steps = happy_steps(&ceremony, label, impact, impact, state);
                // The verified reply's display name is not the selected name and
                // can carry a credential that is known only after sign-in.
                steps
                    .iter_mut()
                    .find(|step| step.path == DECIDE)
                    .unwrap()
                    .reply["removal"]["device_name"] = json!(FRESH_BEARER);
                let run = run_cli(
                    steps,
                    &[OTHER_KEY_ID, "--method", "email"],
                    Input::Pipe,
                    ceremony.handoff,
                    &format!("{CODE}\n"),
                );
                run.success(true);
                run.counts(1, [1, 1, 1, 1, 1, 0, 0]);
                assert_eq!(run.signatures, 1);
                let warning = WARNING.replace(TARGET, inside);
                let mut scope = scope_text(impact, inside);
                if impact.further.iter().any(|(r, _)| *r == "machine") {
                    scope.push_str(&format!(
                        "\nIts other account entries go with it: {EXTRA_KEY}."
                    ));
                }
                let before_link = run.stdout.split_once("/v1/machine/enroll?").unwrap().0;
                assert!(before_link.contains(&format!("{scope}\n{warning}\n")));
                run.text(&decision_text(impact, subject, inside));
                if state == "retiring" {
                    run.text(FINAL);
                } else {
                    run.omits(FINAL);
                }
                run.omits(CHANGE);
                run.omits_credential(&ceremony.attestation);
                advice(&run, inside);
            }
        }
    }
}

#[test]
fn bad_impact_headers_stop_at_the_phase_that_received_them() {
    let machine = format!("machine:{OTHER_KEY_ID}");
    let linked = format!("rendezvous:{LINKED}");
    let own = format!("machine:{KEY_ID}");
    let cases = [
        (None, Some(machine.clone()), None, false, false),
        (Some("entry"), None, None, false, false),
        (Some("ACCOUNT"), Some(machine.clone()), None, false, false),
        (Some("entry"), Some(machine.clone()), None, true, false),
        (
            Some("entry"),
            Some(machine.clone()),
            Some("false"),
            false,
            false,
        ),
        (
            Some("entry"),
            Some(machine.clone()),
            Some("TRUE"),
            false,
            false,
        ),
        (
            Some("entry"),
            Some(machine.clone()),
            Some("true"),
            false,
            true,
        ),
        (
            Some("account"),
            Some(format!("{machine}, {machine}")),
            None,
            false,
            false,
        ),
        (
            Some("account"),
            Some(format!("{machine}, phone:{LINKED}")),
            None,
            false,
            false,
        ),
        (
            Some("account"),
            Some(format!("{machine}, rendezvous:11111111")),
            None,
            false,
            false,
        ),
        (
            Some("account"),
            Some(format!("{machine}, , {linked}")),
            None,
            false,
            false,
        ),
        (
            Some("account"),
            Some(format!("{machine}, {linked},")),
            None,
            false,
            false,
        ),
        (
            Some("entry"),
            Some(format!("{machine}, {linked}")),
            None,
            false,
            false,
        ),
        (
            Some("entry"),
            Some(format!("{linked}, {machine}")),
            None,
            false,
            false,
        ),
        (
            Some("account"),
            Some(format!("{linked}, {machine}")),
            None,
            false,
            false,
        ),
        (
            Some("account"),
            Some(format!("{machine}, {own}")),
            None,
            false,
            false,
        ),
    ];
    for (scope, entries, warning, duplicate_scope, duplicate_warning) in cases {
        for at_start in [true, false] {
            let ceremony = Ceremony::new("email", HandoffMode::Paste);
            let (mut steps, mut bad) = if at_start {
                (discovery(TARGET), ceremony.start())
            } else {
                let mut steps = ceremony.through_completion(TARGET, PAIRED);
                steps.extend(reexchange());
                (
                    steps,
                    ceremony.challenge(serde_json::to_value(signed_challenge(EXPIRES)).unwrap()),
                )
            };
            if let Some(scope) = scope {
                bad = bad.header("ck-removal-scope", scope);
                if duplicate_scope {
                    bad = bad.header("CK-Removal-Scope", scope);
                }
            }
            if let Some(entries) = &entries {
                bad = bad.header("ck-removal-entries", entries);
            }
            if let Some(warning) = warning {
                bad = bad.header("ck-last-approver", warning);
                if duplicate_warning {
                    bad = bad.header("CK-Last-Approver", warning);
                }
            }
            steps.push(bad);
            let run = run_cli(
                steps,
                &[TARGET, "--method", "email"],
                Input::Pipe,
                ceremony.handoff,
                &format!("{CODE}\n"),
            );
            run.success(false);
            run.counts(
                1,
                if at_start {
                    [1, 0, 0, 0, 0, 0, 0]
                } else {
                    [1, 1, 1, 1, 0, 0, 0]
                },
            );
            run.text("Nothing was removed.");
            if at_start {
                run.omits("/v1/machine/enroll?");
            }
            run.omits(QUESTION);
            assert_eq!(run.signatures, 0);
        }
    }
}

#[test]
fn changed_scope_entries_and_warning_require_fresh_yes() {
    let paired_warned = Impact {
        warning: true,
        ..PAIRED
    };
    let replaced = Impact {
        further: &[("rendezvous", SECOND_LINKED)],
        ..PAIRED
    };
    let same_prefix = Impact {
        further: &[("rendezvous", SAME_PREFIX)],
        ..PAIRED
    };
    let plus_linked = Impact {
        further: &[("rendezvous", LINKED), ("rendezvous", SECOND_LINKED)],
        ..PAIRED
    };
    let replaced_warned = Impact {
        warning: true,
        ..replaced
    };
    let swap_full =
        format!("The entry in Connected Devices changed from {LINKED} to {SAME_PREFIX}.");
    for (before, after, changed) in [
        (ENTRY, PAIRED, "Now also part of this removal: Connected Devices entry 11111111."),
        (PAIRED, ENTRY, "No longer part of this removal: Connected Devices entry 11111111."),
        (PAIRED, paired_warned, ""),
        (paired_warned, PAIRED, ""),
        (PAIRED, replaced, "The entry in Connected Devices changed from 11111111 to 22222222."),
        (PAIRED, same_prefix, &swap_full),
        (PAIRED, plus_linked, "Now also part of this removal: Connected Devices entry 22222222."),
        (plus_linked, PAIRED, "No longer part of this removal: Connected Devices entry 22222222."),
        (ACCOUNT_ONLY, MACHINE_ONLY, &format!("Now also part of this removal: account entry {EXTRA_KEY}.")),
        (replaced, MORE_ENTRIES, &format!("Now also part of this removal: Connected Devices entry 11111111.\nNow also part of this removal: account entry {EXTRA_KEY}.")),
        (PAIRED, replaced_warned, "The entry in Connected Devices changed from 11111111 to 22222222."),
    ] {
        for (input, answer, yes) in [
            (Input::AssumeTerminal, "yes\n", true),
            (Input::AssumeTerminal, "no\n", false),
            (Input::AssumeTerminal, "", false),
            (Input::Pipe, "yes\n", false),
        ] {
            let ceremony = Ceremony::new("email", HandoffMode::Paste);
            let steps = if yes { happy_steps(&ceremony, TARGET, before, after, "removed") } else { decision_steps(&ceremony, TARGET, before, after).0 };
            let run = run_cli(steps, &[TARGET, "--method", "email"], input, ceremony.handoff, &format!("{CODE}\n{answer}"));
            run.success(yes);
            run.counts(1, [1, 1, 1, 1, usize::from(yes), 0, 0]);
            assert_eq!(run.signatures, usize::from(yes));
            let (_, confirmation) = run.stdout.split_once(CHANGE).unwrap();
            let scope = scope_text(after, TARGET);
            assert!(confirmation.starts_with(&format!("\n{scope}\n")));
            assert_eq!(confirmation.contains(WARNING), after.warning);
            if !changed.is_empty() {
                let offset = confirmation.find(changed).expect("changed entries in challenge order");
                if after.warning { assert!(confirmation.find(WARNING).unwrap() < offset); }
                if input == Input::AssumeTerminal { assert!(offset < confirmation.find(QUESTION).unwrap()); }
            }
            if input == Input::Pipe { run.text("Run this command in a terminal to confirm."); run.omits(QUESTION); }
            else { assert_eq!(run.stdout.matches(QUESTION).count(), 1); }
            if yes { run.text(&decision_text(after, TARGET, TARGET)); advice(&run, TARGET); }
            else { run.text("Nothing was removed."); no_advice(&run); }
        }
    }
}

#[test]
fn same_entries_in_another_order_do_not_ask_for_a_new_yes() {
    let reordered = Impact {
        further: &[
            ("machine", EXTRA_KEY),
            ("rendezvous", SECOND_LINKED),
            ("rendezvous", LINKED),
        ],
        ..MORE_ENTRIES
    };
    let ceremony = Ceremony::new("email", HandoffMode::Paste);
    let steps = happy_steps(&ceremony, TARGET, MORE_ENTRIES, reordered, "removed");
    let run = run_cli(
        steps,
        &[TARGET, "--method", "email"],
        Input::Pipe,
        ceremony.handoff,
        &format!("{CODE}\n"),
    );
    run.success(true);
    run.counts(1, [1, 1, 1, 1, 1, 0, 0]);
    run.omits(CHANGE);
    run.omits(QUESTION);
    assert_eq!(run.signatures, 1);
}
