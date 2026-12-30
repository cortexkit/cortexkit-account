//! The text of `ck account devices list`, and the sentences for each state of a request,
//! removal, account merge or account deletion.
//!
//! The list answers three questions in this order: which computers belong to the account,
//! what is waiting or in progress, and what ended recently. An account can collect many
//! ended things, so those get one line each and are left out once they are old. Anything
//! that could still change who has access is always shown in full.

use std::collections::HashMap;

use crate::{
    connected_devices::DeviceNames,
    deletion::{CancelReason, DeletionView, State},
    device_scalar::{decimal_value, validate_ulid},
    display,
    enrollment_state::view_machine_key_id,
    machine::Machine,
    notice::{
        by_itself_lines, local_time, platform_label, signin_label, EnrollmentView, InboxNotice,
        MachineNotice, MergeView, NoticeView, RemovalView,
    },
    status::MachineKey,
};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const REMOVAL_SHOWN_MS: u64 = 7 * DAY_MS;
const NOTICE_SHOWN_MS: u64 = 30 * DAY_MS;
const NAME_CHARS: usize = 64;

/// Everything the service reported, in the service's own order.
pub(crate) struct Report<'a> {
    pub enrollments: &'a [EnrollmentView],
    pub removals: &'a [RemovalView],
    pub merges: &'a [MergeView],
    pub notices: &'a [InboxNotice],
    /// Every account key, also the removed ones, or `None` if the list couldn't be read.
    pub keys: Option<&'a [MachineKey]>,
    pub names: &'a DeviceNames,
    pub machine: &'a Machine,
    /// The credential of this command, which a name must never repeat on the screen.
    pub jwt: &'a str,
    pub now_ms: u64,
    pub all: bool,
}

pub(crate) struct Page<'a> {
    pub text: String,
    /// The notices this page tells the person about. Only these may be acknowledged: an
    /// acknowledgement says that the notice was shown on this computer.
    pub shown: Vec<&'a MachineNotice>,
}

impl Report<'_> {
    /// Whether an approved request can perhaps still be cancelled, because nothing shows that its
    /// computer is in. The service says neither in its list nor in its notices when a computer is
    /// done, but then it has its account key, for good, also after a removal. No key is no proof
    /// of the opposite: the Connected Devices half of a pair can be in without it, and the list
    /// of keys can be unreadable.
    fn may_be_cancelled(&self, view: &EnrollmentView) -> bool {
        let key_id = view_machine_key_id(view);
        let has_key = self
            .keys
            .is_some_and(|keys| keys.iter().any(|key| key.key_id == key_id));
        matches!(view.roster.as_str(), "machine" | "pair")
            // The command that cancels works only in this computer's own account.
            && view.account == self.machine.account
            && view.state == "active"
            && view.projection_failure.is_none()
            && !view.installation_acknowledged
            && !has_key
            && !self.removals.iter().any(|r| r.target_device_id == key_id)
    }
}

/// One state of a request, removal, merge or deletion.
#[derive(Clone, Copy)]
enum View<'a> {
    Enrollment(&'a EnrollmentView),
    /// A request that was approved, of a computer that isn't known to be in.
    Approved(&'a EnrollmentView),
    Removal(&'a RemovalView),
    Merge(&'a MergeView),
    Deletion(&'a DeletionView),
}

/// All that is known about one request, removal, merge or deletion. The service sends a
/// notice for each step, so its start and its end arrive as separate notices.
struct Operation<'a, 'n> {
    latest: View<'a>,
    /// How many notices and finished removals `--all` prints for it.
    records: usize,
    newest_notice_ms: Option<u64>,
    notices: Vec<&'n MachineNotice>,
}

/// A notice that this version can read, beside the value that carries its view.
enum Readable<'n> {
    Machine(&'n MachineNotice, NoticeView),
    Deletion(&'n str, &'n DeletionView),
}

impl Readable<'_> {
    fn view(&self) -> View<'_> {
        match self {
            Self::Machine(_, NoticeView::Enrollment(view)) => View::Enrollment(view),
            Self::Machine(_, NoticeView::Removal(view)) => View::Removal(view),
            Self::Machine(_, NoticeView::Merge(view)) => View::Merge(view),
            Self::Deletion(_, view) => View::Deletion(view),
        }
    }

    fn id(&self) -> &str {
        match self {
            Self::Machine(notice, _) => &notice.notice_id,
            Self::Deletion(id, _) => id,
        }
    }
}

struct Unreadable<'n> {
    /// Its place among all notices.
    place: usize,
    kind: &'n str,
    id: &'n str,
}

impl<'a> View<'a> {
    fn key(self) -> (u8, &'a str) {
        match self {
            Self::Enrollment(view) | Self::Approved(view) => (0, &view.enrollment_id),
            Self::Removal(view) => (1, &view.removal_id),
            Self::Merge(view) => (2, &view.merge_id),
            Self::Deletion(view) => (3, &view.deletion_id),
        }
    }

    fn version(self) -> u64 {
        number(match self {
            Self::Enrollment(view) | Self::Approved(view) => &view.state_version,
            Self::Removal(view) => &view.state_version,
            Self::Merge(view) => &view.state_version,
            Self::Deletion(view) => &view.state_version,
        })
        .unwrap_or(0)
    }

    fn requested(self) -> &'a str {
        match self {
            Self::Enrollment(view) | Self::Approved(view) => &view.created_at_ms,
            Self::Removal(view) => &view.created_at_ms,
            Self::Merge(view) => &view.created_at_ms,
            Self::Deletion(view) => &view.created_at_ms,
        }
    }

    fn due(self) -> &'a str {
        match self {
            Self::Enrollment(view) | Self::Approved(view) => &view.activate_after_ms,
            Self::Removal(view) => &view.execute_after_ms,
            Self::Merge(view) => &view.execute_after_ms,
            Self::Deletion(view) => &view.execute_after_ms,
        }
    }

    /// Whether it is over. A device that the service could not add is not: somebody was let
    /// in, and the person has to know that it didn't work.
    fn over(self) -> bool {
        match self {
            Self::Enrollment(view) => {
                view.state == "cancelled"
                    || (view.state == "active" && view.projection_failure.is_none())
            }
            Self::Approved(_) => false,
            Self::Removal(view) => !matches!(view.state.as_str(), "pending" | "retiring"),
            Self::Merge(view) => !matches!(view.state.as_str(), "pending" | "closing"),
            Self::Deletion(view) => matches!(view.state, State::Cancelled | State::Erased),
        }
    }

    /// An ended thing that stays on the list whatever its age: a deletion that the service
    /// itself cancelled, because the person asked for something that then didn't happen, and
    /// a removed computer that other services may still accept.
    fn kept(self) -> bool {
        match self {
            Self::Deletion(view) => view.cancel_reason == Some(CancelReason::OrgAdminRequired),
            Self::Removal(view) => view.state == "removed" && view.external_cleanup_pending,
            _ => false,
        }
    }

    fn shown_for_ms(self) -> u64 {
        match self {
            Self::Removal(_) => REMOVAL_SHOWN_MS,
            _ => NOTICE_SHOWN_MS,
        }
    }

    /// The place among the things that are waiting or in progress. What the person can still
    /// stop or approve comes before what only has to finish.
    fn rank(self) -> u8 {
        match self {
            Self::Deletion(_) => 0,
            Self::Enrollment(_) | Self::Approved(_) => 1,
            Self::Removal(view) if view.state == "pending" => 2,
            Self::Merge(view) if view.state == "pending" => 3,
            _ => 4,
        }
    }
}

/// Lays out the whole page. `computers` are the finished lines of the computer list.
pub(crate) fn page<'n>(report: &Report<'n>, computers: &[String]) -> Page<'n> {
    let mut readable = Vec::new();
    let mut unreadable = Vec::new();
    for (place, notice) in report.notices.iter().enumerate() {
        match notice {
            // The lines about a deletion name a command for this computer's own account.
            InboxNotice::Deletion(notice)
                if notice.valid() && notice.deletion.account == report.machine.account =>
            {
                readable.push(Readable::Deletion(&notice.notice_id, &notice.deletion));
            }
            InboxNotice::Deletion(notice) => unreadable.push(Unreadable {
                place,
                kind: notice.kind(),
                id: &notice.notice_id,
            }),
            InboxNotice::Unknown(notice) => unreadable.push(Unreadable {
                place,
                kind: &notice.kind,
                id: &notice.notice_id,
            }),
            InboxNotice::Machine(notice) => match notice.check() {
                Ok(view) => readable.push(Readable::Machine(notice, view)),
                Err(_) => unreadable.push(Unreadable {
                    place,
                    kind: &notice.kind,
                    id: &notice.notice_id,
                }),
            },
        }
    }

    let operations = operations(report, &readable);
    let words = Words {
        deletion_waits: operations
            .iter()
            .any(|op| matches!(op.latest, View::Deletion(_)) && !op.latest.over()),
        machine: report.machine,
        jwt: report.jwt,
        linked_names: report.keys.map(|keys| (keys, report.names)),
        removal_name: None,
        now_ms: report.now_ms,
    };
    let mut text = String::from("Computers in your account:\n");
    push_lines(&mut text, computers);
    let mut shown = Vec::new();

    let mut open: Vec<_> = operations.iter().filter(|op| !op.latest.over()).collect();
    open.sort_by_key(|op| op.latest.rank());
    text.push('\n');
    if open.is_empty() {
        text.push_str("Nothing is waiting for approval, removal or linking.\n");
    } else {
        text.push_str("Waiting or in progress:\n");
        for (index, op) in open.iter().enumerate() {
            if index > 0 {
                text.push('\n');
            }
            push_block(&mut text, &words.block(op.latest, true));
            shown.extend(&op.notices);
        }
    }

    if report.all {
        let removals: Vec<_> = report
            .removals
            .iter()
            .map(View::Removal)
            .filter(|view| view.over())
            .map(|view| words.ended(view))
            .collect();
        push_section(&mut text, "Finished removals:", &removals);
        let latest: HashMap<_, _> = operations
            .iter()
            .map(|op| (op.latest.key(), op.latest))
            .collect();
        let mut lines: Vec<_> = readable
            .iter()
            .map(|notice| {
                let view = notice.view();
                let latest = latest.get(&view.key()).copied();
                // A request can be cancelled after its approval only while its computer isn't in.
                let never_joined = match latest {
                    Some(View::Approved(_)) => true,
                    Some(View::Enrollment(latest)) => latest.state == "cancelled",
                    _ => false,
                };
                let view = match view {
                    View::Enrollment(view)
                        if never_joined
                            && view.state == "active"
                            && view.projection_failure.is_none() =>
                    {
                        View::Approved(view)
                    }
                    view => view,
                };
                words.step(view, latest.is_some_and(View::over))
            })
            .collect();
        // Every notice has one line, so inserted in order, each of these lands at its place.
        for notice in &unreadable {
            let line = format!(
                "A notice this version cannot read ({}, {}). Update CortexKit to read it.",
                display::text(notice.kind, NAME_CHARS),
                display::text(notice.id, NAME_CHARS)
            );
            lines.insert(notice.place, line);
        }
        if lines.is_empty() {
            lines.push("No notices.".into());
        }
        push_section(&mut text, "All notices, oldest first:", &lines);
        shown = operations.iter().flat_map(|op| &op.notices).collect();
        return Page {
            text,
            shown: shown.into_iter().copied().collect(),
        };
    }

    let (mut recent, old): (Vec<_>, Vec<_>) = operations
        .iter()
        .filter(|op| op.latest.over())
        .partition(|op| op.is_recent(report.now_ms));
    recent.sort_by_key(|op| std::cmp::Reverse(number(op.latest.requested())));
    let mut lines: Vec<_> = recent.iter().map(|op| words.ended(op.latest)).collect();
    shown.extend(recent.iter().flat_map(|op| &op.notices));
    match unreadable.len() {
        0 => {}
        1 => lines.push(
            "1 notice can't be read by this version. Update CortexKit to read it.".to_owned(),
        ),
        count => lines.push(format!(
            "{count} notices can't be read by this version. Update CortexKit to read them."
        )),
    }
    let left_out: usize = old.iter().map(|op| op.records).sum();
    if lines.is_empty() {
        text.push_str("\nNo recent changes.\n");
    }
    push_section(&mut text, "Recent changes:", &lines);
    if left_out > 0 {
        text.push('\n');
        text.push_str(&match left_out {
            1 => "1 older entry is not shown. To see it, run: ".to_owned(),
            count => format!("{count} older entries are not shown. To see them, run: "),
        });
        text.push_str("ck account devices list --all\n");
    }
    Page {
        text,
        shown: shown.into_iter().copied().collect(),
    }
}

/// Joins every view and notice that names the same request, removal, merge or deletion.
/// The highest state version is its current state, whether a list or a notice carried it.
fn operations<'a, 'n>(report: &Report<'a>, readable: &'a [Readable<'n>]) -> Vec<Operation<'a, 'n>> {
    let mut found: Vec<Operation<'a, 'n>> = Vec::new();
    let mut places = HashMap::new();
    let mut add = |view: View<'a>, records: usize| -> usize {
        let place = *places.entry(view.key()).or_insert_with(|| {
            found.push(Operation {
                latest: view,
                records: 0,
                newest_notice_ms: None,
                notices: Vec::new(),
            });
            found.len() - 1
        });
        let op = &mut found[place];
        op.records += records;
        if view.version() > op.latest.version() {
            op.latest = view;
        }
        place
    };
    for view in report.enrollments {
        // The request list has never shown requests that ended. One only counts here when a
        // notice mentions it, and then it says how the request ended.
        add(View::Enrollment(view), 0);
    }
    for view in report.removals.iter().map(View::Removal) {
        add(view, usize::from(view.over()));
    }
    for view in report.merges {
        add(View::Merge(view), 0);
    }
    let places: Vec<_> = readable
        .iter()
        .map(|notice| add(notice.view(), 1))
        .collect();
    for (notice, place) in readable.iter().zip(places) {
        let op = &mut found[place];
        op.newest_notice_ms = op
            .newest_notice_ms
            .max(notice_time(notice.id(), report.now_ms));
        if let Readable::Machine(notice, _) = notice {
            op.notices.push(notice);
        }
    }
    for op in &mut found {
        if let View::Enrollment(view) = op.latest {
            if report.may_be_cancelled(view) {
                op.latest = View::Approved(view);
            }
        }
    }
    found.retain(|op| op.records > 0 || !op.latest.over());
    found
}

impl Operation<'_, '_> {
    /// The service reports no time at which something ended. This takes the latest time that
    /// is known, so a wrong guess shows a line for longer and never hides it too early. The
    /// planned time alone isn't enough: it stands still while the service holds an operation
    /// back, so it can be weeks old on the day the operation ends.
    fn is_recent(&self, now_ms: u64) -> bool {
        let Some(due) = number(self.latest.due()) else {
            return true;
        };
        let ended = self.newest_notice_ms.map_or(due, |ms| ms.max(due));
        self.latest.kept() || now_ms.saturating_sub(ended) <= self.latest.shown_for_ms()
    }
}

/// When the service made a notice. A notice has no time member, but its id is a ULID, whose
/// first ten characters are the milliseconds at which it was made. No contract promises
/// that the service fills them in truthfully, so anything that isn't a past time is ignored.
fn notice_time(id: &str, now_ms: u64) -> Option<u64> {
    const DIGITS: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    validate_ulid("notice_id", id).ok()?;
    id.chars()
        .take(10)
        .try_fold(0, |ms: u64, digit| {
            Some(ms * 32 + DIGITS.find(digit)? as u64)
        })
        .filter(|ms| *ms <= now_ms)
}

fn number(decimal: &str) -> Option<u64> {
    decimal_value("decimal", decimal).ok()
}

fn time(ms: &str) -> String {
    number(ms).map_or_else(|| ms.to_owned(), local_time)
}

pub(crate) fn failure_reason(failure: &str) -> &'static str {
    match failure {
        "enroll_limit" => "your account is at its device limit",
        "backlog_capacity" => "the account service has too much to do right now",
        "replacement_conflict" => "the device it replaces has changed since",
        _ => "the account service could not use its details",
    }
}

fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// Writes the sentences. It knows this computer and its account, because "this computer" and
/// "your account" depend on them.
pub(crate) struct Words<'a> {
    machine: &'a Machine,
    jwt: &'a str,
    linked_names: Option<(&'a [MachineKey], &'a DeviceNames)>,
    removal_name: Option<&'a str>,
    /// A deletion of the account is waiting, so no other line may say that none is.
    deletion_waits: bool,
    now_ms: u64,
}

impl<'a> Words<'a> {
    /// For a command that prints a single removal or merge outside the list.
    pub(crate) fn for_machine(machine: &'a Machine) -> Self {
        Self {
            machine,
            jwt: "",
            linked_names: None,
            removal_name: None,
            deletion_waits: false,
            now_ms: crate::machine::now_ms(),
        }
    }

    pub(crate) fn with_removal_name(mut self, name: &'a str) -> Self {
        self.removal_name = Some(name);
        self
    }

    pub(crate) fn removal(&self, view: &RemovalView) -> Vec<String> {
        self.single(View::Removal(view))
    }

    pub(crate) fn merge(&self, view: &MergeView) -> Vec<String> {
        self.single(View::Merge(view))
    }

    fn single(&self, view: View<'_>) -> Vec<String> {
        if view.over() {
            vec![self.ended(view)]
        } else {
            self.block(view, false)
        }
    }

    fn name(&self, name: &str) -> String {
        format!("\"{}\"", display::label(name, NAME_CHARS, &[self.jwt]))
    }

    fn removed_device(&self, view: &RemovalView) -> String {
        let computer = view.target_roster == "machine";
        if computer && self.machine.key_id.as_deref() == Some(&view.target_device_id) {
            "this computer".into()
        } else {
            let noun = if computer { "computer" } else { "device" };
            let linked = computer
                .then(|| self.linked_removal_name(&view.target_device_id))
                .flatten();
            let name = match (self.removal_name, linked) {
                (Some(name), _) => format!("\"{name}\""),
                (_, Some(name)) => format!("\"{name}\""),
                _ => self.name(&view.device_name),
            };
            format!("the {noun} {name}")
        }
    }

    fn linked_removal_name(&self, key_id: &str) -> Option<String> {
        let (keys, local) = self.linked_names?;
        let mut rows = keys.iter().filter(|key| key.key_id == key_id);
        let names = rows.next()?.names(local);
        if rows.next().is_some() {
            return None;
        }
        names.connected_label(&[self.jwt])?;
        Some(names.shown(&[self.jwt]))
    }

    /// Everything about something that is waiting or in progress. `with_commands` adds the
    /// commands that decide it; a command that is already deciding it leaves them out.
    fn block(&self, view: View<'_>, with_commands: bool) -> Vec<String> {
        let mut commands = Vec::new();
        let mut lines = match view {
            View::Enrollment(view) | View::Approved(view) => {
                self.request_block(view, &mut commands)
            }
            View::Removal(view) => self.removal_block(view, &mut commands),
            View::Merge(view) => self.merge_block(view, &mut commands),
            View::Deletion(view) => view.lines(),
        };
        if with_commands {
            lines.append(&mut commands);
        }
        lines
    }

    fn request_block(&self, view: &EnrollmentView, commands: &mut Vec<String>) -> Vec<String> {
        let (noun, place) = request_words(view);
        let id = &view.enrollment_id;
        let name = self.name(&view.device_name);
        let pending = view.state == "pending";
        let mut lines = vec![
            if pending {
                format!("A {noun} wants to join your {place}. It calls itself {name}.")
            } else if view.projection_failure.is_none() {
                format!("A {noun} was let into your {place}. It may be in already. It calls itself {name}.")
            } else {
                format!("A {noun} was let into your {place}, but could not be added. It calls itself {name}.")
            },
            format!(
                "System: {}. Sign-in: {}. Requested on {}.",
                platform_label(&view.platform).unwrap_or("not reported"),
                signin_label(&view.signin_method),
                time(&view.created_at_ms)
            ),
        ];
        if pending {
            lines.extend(by_itself_lines(
                |when| format!("It joins by itself {when} unless cancelled."),
                &view.activate_after_ms,
                view.automatic_hold.as_deref(),
                true,
                self.now_ms,
            ));
            commands.push(format!(
                "If you know it, run this and type the code from its screen: ck account devices approve {id}"
            ));
        }
        if let Some(failure) = &view.projection_failure {
            lines.push(format!(
                "Adding it did not work, because {}.",
                failure_reason(failure)
            ));
        }
        if view.predecessor.is_some() {
            lines.push("When it joins, the device that it replaces loses access.".into());
        }
        if !view.installation_acknowledged {
            commands.push(format!(
                "If you don't know it, cancel it: ck account devices cancel {id}"
            ));
            // The service refuses the cancellation once one half is in, and each list has a
            // removal of its own.
            if !pending {
                commands.push(format!(
                    "If the answer says that it is in already, remove it: {}",
                    match view.roster.as_str() {
                        "machine" => "ck account devices remove <name>",
                        "rendezvous" => "ck callosum devices remove <device>",
                        _ => "ck account devices remove <name> for your account, and ck callosum devices remove <device> for Connected Devices",
                    }
                ));
            }
        }
        lines
    }

    fn removal_block(&self, view: &RemovalView, commands: &mut Vec<String>) -> Vec<String> {
        let device = self.removed_device(view);
        let rotates = view.kind == "rotate-token";
        let place = place(&view.target_roster);
        let requested = format!("Requested on {}.", time(&view.created_at_ms));
        if view.state != "pending" {
            let subject = if rotates {
                format!("The access key of {device} is being replaced.")
            } else {
                format!("{} is being removed from your {place}.", capital(&device))
            };
            let progress = if view.owner_fenced && !rotates {
                "It has lost access. The rest is being cleaned up, so this can no longer be cancelled."
            } else {
                "This has started and can no longer be cancelled."
            };
            return vec![subject, requested, progress.into()];
        }
        let (subject, what_happens, command) = if rotates {
            (
                format!("The access key of {device} is going to be replaced."),
                "The old key stops working",
                "To keep the old key",
            )
        } else {
            (
                format!(
                    "{} is going to be removed from your {place}.",
                    capital(&device)
                ),
                "It loses access",
                "To keep it",
            )
        };
        let mut lines = vec![subject, requested];
        lines.extend(by_itself_lines(
            |when| format!("{what_happens} {when} unless cancelled."),
            &view.execute_after_ms,
            view.automatic_hold.as_deref(),
            false,
            self.now_ms,
        ));
        commands.push(format!(
            "{command}, run: ck account devices removal-cancel {}",
            view.removal_id
        ));
        lines
    }

    /// Which of the two accounts goes away. The person must know if it is theirs.
    fn merged_accounts(&self, view: &MergeView) -> (&'static str, &'static str) {
        if view.primary_account == self.machine.account {
            ("Another account", "yours")
        } else {
            ("Your account", "another one")
        }
    }

    fn merge_block(&self, view: &MergeView, commands: &mut Vec<String>) -> Vec<String> {
        let (from, into) = self.merged_accounts(view);
        let requested = format!("Requested on {}.", time(&view.created_at_ms));
        if view.state != "pending" {
            return vec![
                format!("{from} is being merged into {into}."),
                requested,
                "This has started and can no longer be cancelled.".into(),
            ];
        }
        let mut lines = vec![
            format!("{from} is going to be merged into {into}."),
            requested,
        ];
        lines.extend(by_itself_lines(
            |when| format!("It happens {when} unless cancelled."),
            &view.execute_after_ms,
            view.automatic_hold.as_deref(),
            false,
            self.now_ms,
        ));
        commands.push(format!(
            "To stop it, run: ck account link cancel {}",
            view.merge_id
        ));
        lines
    }

    /// The one line of something that is over.
    fn ended(&self, view: View<'_>) -> String {
        let end = match view {
            View::Enrollment(view) | View::Approved(view) => {
                let (noun, place) = request_words(view);
                let name = self.name(&view.device_name);
                if view.state == "cancelled" {
                    format!("The request of the {noun} {name} to join your {place} was cancelled.")
                } else {
                    format!("The {noun} {name} joined your {place}.")
                }
            }
            View::Removal(view) => {
                let device = self.removed_device(view);
                let action = if view.kind == "rotate-token" {
                    format!("The replacement of the access key of {device}")
                } else {
                    format!("The removal of {device}")
                };
                match view.state.as_str() {
                    "cancelled" => format!("{action} was cancelled."),
                    "superseded" => format!("{action} was overtaken by a newer change."),
                    "rotated" => format!("The access key of {device} was replaced."),
                    _ if view.external_cleanup_pending => format!(
                        "{} was removed. Other services are still being told.",
                        capital(&device)
                    ),
                    _ => format!("{} was removed.", capital(&device)),
                }
            }
            View::Merge(view) => {
                let (from, into) = self.merged_accounts(view);
                if view.state == "cancelled" {
                    format!("A merge of {} into {into} was cancelled.", lower(from))
                } else {
                    format!("{from} was merged into {into}.")
                }
            }
            // These sentences already name the day of the request.
            View::Deletion(view)
                if self.deletion_waits && matches!(view.state, State::Cancelled) =>
            {
                return view.cancelled_line();
            }
            View::Deletion(view) => return view.lines().join(" "),
        };
        format!("{end} Requested on {}.", time(view.requested()))
    }

    /// One notice on its own, for the complete list. A notice about an earlier step says only
    /// what happened then, because its end may stand further down.
    fn step(&self, view: View<'_>, ended: bool) -> String {
        if view.over() {
            return self.ended(view);
        }
        let on = time(view.requested());
        match view {
            View::Enrollment(view) => {
                let (noun, place) = request_words(view);
                let name = self.name(&view.device_name);
                match &view.projection_failure {
                    Some(failure) => format!(
                        "The {noun} {name} could not be added to your {place}, because {}. Requested on {on}.",
                        failure_reason(failure)
                    ),
                    None => format!("The {noun} {name} asked to join your {place} on {on}."),
                }
            }
            View::Approved(view) => {
                let (noun, place) = request_words(view);
                let name = self.name(&view.device_name);
                if ended {
                    return format!("The {noun} {name} was approved for your {place}, but wasn't in yet. Requested on {on}.");
                }
                format!("The {noun} {name} was let into your {place} and may be in already. Requested on {on}.")
            }
            View::Removal(view) => {
                let device = self.removed_device(view);
                let action = if view.kind == "rotate-token" {
                    format!("A new access key for {device}")
                } else {
                    format!("The removal of {device}")
                };
                if view.state == "pending" {
                    format!("{action} was requested on {on}.")
                } else {
                    format!("{action} has started. Requested on {on}.")
                }
            }
            View::Merge(view) => {
                let (from, into) = self.merged_accounts(view);
                let action = format!("A merge of {} into {into}", lower(from));
                if view.state == "pending" {
                    format!("{action} was requested on {on}.")
                } else {
                    format!("{action} has started. Requested on {on}.")
                }
            }
            View::Deletion(view) if ended => view.ended_line(),
            View::Deletion(_) => format!("Account deletion was requested on {on}."),
        }
    }
}

fn lower(text: &str) -> String {
    text.to_lowercase()
}

fn place(roster: &str) -> &'static str {
    if roster == "rendezvous" {
        "Connected Devices"
    } else {
        "account"
    }
}

fn request_words(view: &EnrollmentView) -> (&'static str, &'static str) {
    let noun = if view.roster == "rendezvous" {
        "device"
    } else {
        "computer"
    };
    (noun, place(&view.roster))
}

fn push_lines(text: &mut String, lines: &[String]) {
    for line in lines {
        text.push_str("  ");
        text.push_str(line);
        text.push('\n');
    }
}

fn push_section(text: &mut String, title: &str, lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    text.push('\n');
    text.push_str(title);
    text.push('\n');
    push_lines(text, lines);
}

fn push_block(text: &mut String, lines: &[String]) {
    for (index, line) in lines.iter().enumerate() {
        text.push_str(if index == 0 { "  " } else { "    " });
        text.push_str(line);
        text.push('\n');
    }
}
