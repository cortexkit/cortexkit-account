//! A computer that is being added with a code: what Connected Devices reports about it, and what
//! the person reads about it.
//!
//! The name and the system come from the new computer and prove nothing. A name therefore stands
//! in quotation marks, without anything that could end them or start a new line, and never in
//! the sentence in which CortexKit says where the computer is.

use serde_json::{Map, Value};

use crate::{
    callosum_step::{printable, Refusal},
    display,
    notice::{local_moment, local_time, platform_label},
};

const NAME_CHARS: usize = 64;

/// One of the computers that the new one will work with.
pub(crate) struct Peer {
    fingerprint: String,
    name: String,
    connected: bool,
    asks_there: bool,
    link: String,
}

struct Replaced {
    fingerprint: String,
    name: String,
}

/// Newer versions can add members and steps, so nothing here is refused because it is unknown.
pub(crate) struct Row {
    pub request: String,
    pub step: String,
    name: String,
    platform: String,
    in_account: bool,
    same_network: bool,
    city: String,
    country: String,
    works_at_ms: Option<u64>,
    waiting_there: bool,
    peers: Vec<Peer>,
    replaces: Option<Replaced>,
    reason: String,
    message: String,
    retry_after_s: Option<u64>,
}

fn text(object: &Value, member: &str) -> String {
    object[member].as_str().unwrap_or_default().to_owned()
}

impl Row {
    /// `None` if a member is missing without which the question would be incomplete or couldn't
    /// be confirmed exactly.
    pub(crate) fn read(row: &Value) -> Option<Self> {
        let step = row["step"].as_str()?.to_owned();
        let peers = match &row["computers"] {
            Value::Array(peers) => peers
                .iter()
                .map(|peer| {
                    Some(Peer {
                        fingerprint: peer["fingerprint"].as_str()?.to_owned(),
                        name: text(peer, "name"),
                        connected: peer["connected"] == true,
                        asks_there: peer["introduction"] == "asks_there",
                        link: text(peer, "link"),
                    })
                })
                .collect::<Option<_>>()?,
            Value::Null if step != "asking" => Vec::new(),
            _ => return None,
        };
        let replaces = match &row["replaces"] {
            Value::Null => None,
            replaced => Some(Replaced {
                fingerprint: replaced["fingerprint"].as_str()?.to_owned(),
                name: text(replaced, "name"),
            }),
        };
        Some(Self {
            request: row["request"].as_str()?.to_owned(),
            step,
            name: text(row, "name"),
            platform: text(row, "platform"),
            in_account: row["in_account"] == true,
            // Anything but a clear "same" is another network.
            same_network: row["network"]["kind"] == "same",
            city: text(&row["network"], "city"),
            country: text(&row["network"], "country"),
            works_at_ms: row["works_at_ms"].as_u64(),
            waiting_there: row["waiting_there"] != false,
            peers,
            replaces,
            reason: text(row, "reason"),
            message: text(row, "message"),
            retry_after_s: row["retry_after_s"].as_u64(),
        })
    }

    /// The row with this request in the answer to `read`.
    pub(crate) fn find(answer: &Map<String, Value>, request: &str) -> Option<Self> {
        answer
            .get("adds")?
            .as_array()?
            .iter()
            .find(|row| row["request"] == request)
            .and_then(Self::read)
    }

    /// What the person saw, for `confirm`: if anything of it isn't true any more, Connected
    /// Devices refuses.
    pub(crate) fn seen(&self) -> Value {
        let peers: Vec<_> = self.peers.iter().map(|peer| &peer.fingerprint).collect();
        let mut seen = serde_json::json!({
            "request": self.request,
            "network": if self.same_network { "same" } else { "other" },
            "computers": peers,
        });
        if let Some(replaced) = &self.replaces {
            seen["replaces"] = replaced.fingerprint.as_str().into();
        }
        seen
    }

    pub(crate) fn quoted_name(&self) -> String {
        quoted(&self.name)
    }

    pub(crate) fn question(&self) -> String {
        let mut paragraphs = vec![
            if self.in_account {
                "Connect this computer?".to_owned()
            } else {
                "Add this computer to your account?".to_owned()
            },
            format!(
                "  Name: {}\n  System: {}",
                self.quoted_name(),
                match platform_label(&self.platform) {
                    Some(system) => system.to_owned(),
                    None if self.platform.is_empty() => "not reported".to_owned(),
                    None => quoted(&self.platform),
                }
            ),
            "Only if it's yours and you're setting it up right now.".to_owned(),
        ];
        if !self.same_network {
            let mut warning = vec!["It isn't in this computer's network.".to_owned()];
            if let Some(place) = self.place() {
                warning.push(format!("CortexKit sees it {place}."));
            }
            warning.push("If somebody sent you this code, don't add it.".into());
            warning.push("It works only after ten minutes.".into());
            paragraphs.push(format!("  ! {}", warning.join("\n  ! ")));
        }
        if self.in_account {
            paragraphs.push(
                "It's in your account already. It only gets connected with your computers.".into(),
            );
        }
        if let Some(replaced) = &self.replaces {
            paragraphs.push(format!(
                "It takes the place of {}, an earlier entry of the same computer. That entry ends.",
                quoted(&replaced.name)
            ));
        }
        paragraphs
            .push("It can then use your sign-ins, your saved keys and your Fonsos.".to_owned());
        paragraphs.push(if self.peers.is_empty() {
            "It will work with this computer. There's no other computer to connect it with yet."
                .into()
        } else {
            let peers: Vec<_> = self
                .peers
                .iter()
                .map(|peer| {
                    format!(
                        "  {} ({}{})",
                        quoted(&peer.name),
                        if peer.connected {
                            "on now"
                        } else {
                            "when it's on again"
                        },
                        if peer.asks_there {
                            ", asks there first"
                        } else {
                            ""
                        }
                    )
                })
                .collect();
            format!(
                "It will work with this computer and with:\n{}",
                peers.join("\n")
            )
        });
        paragraphs.push("It will also work with computers that you add later.".to_owned());
        format!("\n{}\n\n", paragraphs.join("\n\n"))
    }

    /// CortexKit's own guess, from the connection.
    fn place(&self) -> Option<String> {
        let clean = |place: &str| Some(tidy(place)).filter(|place| !place.is_empty());
        match (clean(&self.city), clean(&self.country)) {
            (Some(city), Some(country)) => Some(format!("near {city}, {country}")),
            (Some(city), None) => Some(format!("near {city}")),
            (None, Some(country)) => Some(format!("in {country}")),
            (None, None) => None,
        }
    }

    pub(crate) fn prompt(&self) -> &'static str {
        if self.same_network {
            "Add it? [y/N] "
        } else {
            "To add it anyway, type add: "
        }
    }

    pub(crate) fn agrees(&self, answer: &str) -> bool {
        let answer = answer.trim().to_ascii_lowercase();
        if self.same_network {
            matches!(answer.as_str(), "y" | "yes")
        } else {
            answer == "add"
        }
    }

    /// What the person has to know once the computer is added.
    pub(crate) fn added(&self, now_ms: u64) -> String {
        let mut names = vec!["this computer".to_owned()];
        names.extend(self.peers.iter().map(|peer| quoted(&peer.name)));
        let names = match names.split_last() {
            Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
            _ => names.concat(),
        };
        let mut lines = vec![format!("{} is added.", self.quoted_name())];
        lines.push(if self.waiting_there {
            format!("Now press Continue on it. After that it works with {names}.")
        } else {
            format!("It works with {names}.")
        });
        if let Some(at) = self.works_at_ms.filter(|at| *at > now_ms) {
            let from = moment(at, now_ms);
            let who = if self.peers.is_empty() {
                format!("It can start from {from}.")
            } else {
                format!("Your other computers let it in from {from}.")
            };
            lines.push(format!(
                "{who} Until then you can take it back:\n  {}",
                take_back_command(&self.request)
            ));
        }
        for peer in &self.peers {
            let name = quoted(&peer.name);
            match peer.link.as_str() {
                "connected" => {}
                "needs_update" => lines.push(format!(
                    "{name} is too old to let it in. Run `ck upgrade` there."
                )),
                "refused" => lines.push(format!("{name} didn't let it in.")),
                "asks_there" => lines.push(asks_there(&name)),
                _ if peer.asks_there => lines.push(asks_there(&name)),
                _ => {}
            }
        }
        lines.push(String::new());
        lines.join("\n")
    }

    /// Why a computer wasn't added in the end.
    pub(crate) fn failure(&self, now_ms: u64) -> String {
        let why = sentence(&self.reason, self.retry_after_s, now_ms)
            .or_else(|| printable(&self.message))
            .unwrap_or_else(|| UNKNOWN.into());
        format!("{} wasn't added. {why}", self.quoted_name())
    }
}

pub(crate) fn take_back_command(request: &str) -> String {
    format!("ck account devices add --take-back {request}")
}

fn asks_there(name: &str) -> String {
    format!("{name} asks first. Somebody has to allow it there.")
}

/// Text from elsewhere on one line, without anything that could end a quotation.
fn tidy(value: &str) -> String {
    display::text(value, NAME_CHARS)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(['"', '“', '”', '„', '‟', '«', '»'], "'")
}

pub(crate) fn quoted(name: &str) -> String {
    let name = tidy(&display::label(name, NAME_CHARS, &[]));
    format!("“{name}”")
}

/// A time in the person's zone, with its date only if that isn't today.
pub(crate) fn moment(ms: u64, now_ms: u64) -> String {
    let moment = local_moment(ms);
    let now = local_time(now_ms);
    match (moment.split_once(' '), now.split_once(' ')) {
        (Some((day, time)), Some((today, _))) if day == today => time.to_owned(),
        _ => moment,
    }
}

const UNKNOWN: &str = "Connected Devices gave no reason that this version knows.";
/// After a yes that came to nothing, the new computer may have given up.
const NEXT_CODE: &str =
    "Use the code that the new computer shows now. If it shows none any more, start again there.";
pub(crate) const NOT_IN_TIME: &str =
    "It took too long. Use the code that the new computer shows now.";

/// The sentence for a refusal, or its own message if this version doesn't know the reason.
pub(crate) fn refusal(refusal: &Refusal, now_ms: u64) -> String {
    // These codes say more than a reason beside them would.
    sentence(&refusal.code, refusal.retry_after_s(), now_ms)
        .or_else(|| sentence(refusal.reason(), refusal.retry_after_s(), now_ms))
        .or_else(|| refusal.message())
        .unwrap_or_else(|| UNKNOWN.into())
}

pub(crate) fn not_offered() -> String {
    sentence("not_offered", None, 0).unwrap_or_default()
}

fn sentence(reason: &str, retry_after_s: Option<u64>, now_ms: u64) -> Option<String> {
    // Rounded up to the next minute, so that the named time is never too early.
    let again = retry_after_s.map_or_else(
        || "later".to_owned(),
        |seconds| {
            let at = now_ms.saturating_add(seconds.saturating_mul(1000));
            format!(
                "at {}",
                moment(at.div_ceil(60_000).saturating_mul(60_000), now_ms)
            )
        },
    );
    Some(match reason {
        "code_unreadable" => "That isn't the code of a new computer. Type the 12 digits that it shows.".into(),
        "wrong_code" => "That code didn't match. Use the one that the new computer shows now.".into(),
        "too_many_codes" => format!("Too many codes that didn't lead to a new computer. Try again {again}."),
        "no_answer" => "The new computer didn't answer in time. See whether it's on and online, then use the code that it shows now.".into(),
        "update_here" => "Connected Devices on this computer is too old for the new one. Run `ck upgrade` here.".into(),
        "update_there" => "CortexKit on the new computer is too old for this one. Update it there first.".into(),
        "in_other_account" | "enrolled_elsewhere" => "The new computer belongs to another account. Take it out there first: run `ck account devices leave` on it.".into(),
        "this_computer" => "That is the code of this very computer. Type the one that the new computer shows.".into(),
        "not_enrolled" => "Connected Devices on this computer isn't signed in to your account yet. Run `ck account login --pair` first.".into(),
        // The account service answers `not_found` on every route while the account doesn't have this.
        "not_offered" | "not_found" => "Your account can't add computers with a code yet. Run `ck account login --pair` on the new computer instead.".into(),
        "not_connected" => "This computer can't reach CortexKit right now. Check its internet connection, then try again.".into(),
        "busy" => "Another computer is being added right now. Try again when that is done.".into(),
        "changed" => "Something about the new computer changed in the meantime. Use the code that it shows now.".into(),
        "over" => NOT_IN_TIME.into(),
        "already_joined" => "It has joined your account already. To remove it, run `ck account devices remove` with its name.".into(),
        "add_not_found" => "That code is no longer good. Use the one that the new computer shows now.".into(),
        "enroll_limit" => "Connected Devices has no room for another device. Remove one that you no longer use, with `ck callosum devices remove`.".into(),
        "key_limit" => "Your account has as many computers as it can have. Remove one first, with `ck account devices remove`.".into(),
        "account_deletion_pending" => "Your account is being deleted. Cancel that first, with `ck account delete --cancel`.".into(),
        "account_deleted" => "Your account no longer exists.".into(),
        "approval_unavailable" => "CortexKit can't add computers right now. Try again in a few minutes.".into(),
        "add_limit" => format!("You have added as many computers from other networks as you can for now. Try again {again}, or do it in the same network."),
        "enroll_conflict" => "The new computer started again in the meantime. Use the code that it shows now.".into(),
        "key_retired" => "The new computer needs a new key first. Start again there.".into(),
        "rate_limited" | "challenge_limit" => format!("Too many tries. Try again {again}."),
        "declined" => "It was declined on this computer.".into(),
        "not_stored" => format!("It didn't confirm in time, or it couldn't save the account. See whether its disk is full. {NEXT_CODE}"),
        "interrupted" => format!("Connected Devices on this computer restarted in between. {NEXT_CODE}"),
        "ended" => format!("The approval ended before it had joined. {NEXT_CODE}"),
        "fed_operator_confirmation_refused" => "It wasn't confirmed that it's you.".into(),
        "fed_operator_app_only" => "On this computer, only Alfonso itself may confirm this. Add the new computer there.".into(),
        "fed_not_ready" | "not_ready" | "not_running" => "Connected Devices isn't ready yet. Try again in a minute.".into(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The table of the steps' refusals and of a row that failed. Each has words of its own.
    #[test]
    fn every_known_reason_has_a_sentence_and_no_two_kinds_read_the_same() {
        let reasons = [
            "code_unreadable",
            "wrong_code",
            "too_many_codes",
            "no_answer",
            "update_here",
            "update_there",
            "in_other_account",
            "this_computer",
            "not_enrolled",
            "not_offered",
            "not_connected",
            "busy",
            "changed",
            "over",
            "already_joined",
            "add_not_found",
            "enroll_limit",
            "key_limit",
            "account_deletion_pending",
            "approval_unavailable",
            "add_limit",
            "enroll_conflict",
            "key_retired",
            "rate_limited",
            "declined",
            "not_stored",
            "interrupted",
            "ended",
            "fed_operator_confirmation_refused",
            "fed_operator_app_only",
            "fed_not_ready",
        ];
        let mut seen = std::collections::HashSet::new();
        for reason in reasons {
            let text = sentence(reason, None, 0).unwrap_or_else(|| panic!("{reason}"));
            assert!(!text.contains('_'), "{text}");
            assert!(seen.insert(text), "{reason} repeats another sentence");
        }
        assert_eq!(
            sentence("enrolled_elsewhere", None, 0),
            sentence("in_other_account", None, 0)
        );
        assert_eq!(
            sentence("not_found", None, 0),
            sentence("not_offered", None, 0)
        );
    }

    #[test]
    fn a_time_has_its_date_only_on_another_day() {
        let now = 1_800_000_000_000;
        let whole = local_moment(now);
        assert_eq!(moment(now, now), whole.split_once(' ').unwrap().1);
        let later = now + 3 * 86_400_000;
        assert_eq!(moment(later, now), local_moment(later));
    }

    #[test]
    fn a_row_that_cannot_be_asked_or_confirmed_exactly_is_not_read() {
        let row = json!({"request": "01K00000000000000000000081", "step": "asking",
            "computers": [{"fingerprint": "aa", "name": "server"}]});
        assert!(Row::read(&row).is_some());
        for (member, value) in [
            ("computers", Value::Null),
            ("computers", json!([{"name": "server"}])),
            ("replaces", json!({"name": "Old Mac"})),
            ("request", Value::Null),
        ] {
            let mut bad = row.clone();
            bad[member] = value;
            assert!(Row::read(&bad).is_none(), "{bad}");
        }
        // Rows of additions that another device approved have no list.
        let elsewhere = json!({"request": "01K00000000000000000000081", "step": "added"});
        assert!(Row::read(&elsewhere).is_some());
    }
}
