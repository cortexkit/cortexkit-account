use super::{say, Progress, Source, StatusOutcome};

pub(super) fn report(source: Source, outcome: &StatusOutcome, progress: &mut impl FnMut(Progress)) {
    if outcome.disconnected && outcome.own_key.is_some() {
        // The person switched it off, so whether there is a key says nothing now.
    } else if let Some(own_key) = outcome.own_key {
        say(
            progress,
            if own_key {
                "This computer has its own key for GitHub events."
            } else {
                "This computer has no working key of its own for GitHub events."
            },
        );
        if outcome.shared_key == Some(true) {
            say(
                progress,
                "A key that your computers shared before is still there. It ends by itself.",
            );
        }
    } else {
        report_legacy_credentials(outcome, progress);
    }
    if let Some(message) = &outcome.pending_mint_message {
        say(progress, message);
    }
    if outcome.own_key.is_none() {
        say(
            progress,
            if outcome.plexus_grant {
                "Plexus read access: granted"
            } else {
                "Plexus read access: missing"
            },
        );
    }
    if source == Source::Github {
        say(
            progress,
            &format!(
                "GitHub installations: {} ({} repositories)",
                outcome.installation_count, outcome.repository_count
            ),
        );
    }
}

fn report_legacy_credentials(outcome: &StatusOutcome, progress: &mut impl FnMut(Progress)) {
    say(
        progress,
        if outcome.credential_recorded && outcome.credential_present && outcome.credential_live {
            "Relay credential: recorded, present in the vault, and live"
        } else if outcome.credential_present
            && !outcome.credential_live
            && !outcome.other_computers_credential_ids.is_empty()
        {
            "Relay credential: present in the vault, made by another of your computers"
        } else {
            "Relay credential: missing or not live"
        },
    );
    let legacy_label = if outcome.journaled_legacy_credential_ids.is_empty() {
        "legacy, predating machine sign-in; not removed automatically".into()
    } else if outcome.journaled_legacy_credential_ids.len() == outcome.legacy_credential_ids.len() {
        "legacy, predating machine sign-in; disconnect or connect --rotate removes these journaled credentials".into()
    } else {
        format!("legacy, predating machine sign-in; journaled [{}]: disconnect or connect --rotate removes them; unjournaled credentials are not removed automatically", outcome.journaled_legacy_credential_ids.join(", "))
    };
    for (label, ids) in [
        ("this computer", &outcome.this_computer_credential_ids),
        ("other computers", &outcome.other_computers_credential_ids),
        (legacy_label.as_str(), &outcome.legacy_credential_ids),
    ] {
        say(
            progress,
            &format!(
                "Relay credentials ({label}): {} live ({})",
                ids.len(),
                ids.join(", ")
            ),
        );
    }
}
