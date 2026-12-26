//! Strict decoders for device-approval views and this computer's notice inbox.
//!
//! Every object here denies unknown members, so a server that grows a member this
//! client does not understand is refused rather than half-read. Numbers that must be
//! decimal strings are decoded through `device_scalar::decimal_string`, which refuses
//! a JSON number. This module never invents a 12-digit code: the code is computed
//! locally from the public keys through `device_transcript`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    device_scalar::{
        decimal_string, validate_decimal, validate_device_id, validate_display_text,
        validate_ed25519, validate_hex32, validate_platform, validate_roster,
        validate_signin_method, validate_ulid, validate_view_roster, ScalarError,
    },
    device_transcript::{
        ApprovalComparisonCode, MachineApprovalFingerprint, PairApprovalFingerprint, PairMachine,
        RendezvousApprovalFingerprint, TranscriptError,
    },
};

/// The closed three-member predecessor tuple (section 5).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Predecessor {
    pub device_id: String,
    #[serde(deserialize_with = "decimal_string")]
    pub approval_generation: String,
    pub approval_fingerprint: String,
}

/// `EnrollmentView` from section 5 of the design named at the top of this file, with
/// revision 4's `pair` roster. `x25519_pubkey_hex` is absent for a machine
/// target, which is different from a present null. A `pair` view is a new computer
/// joining both rosters: its device id and two public keys are Connected Devices', and
/// `machine` carries the vault key that joins the account in the same decision.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentView {
    pub enrollment_id: String,
    pub account: String,
    pub roster: String,
    pub device_id: String,
    /// The device fingerprint, recomputed locally before anything is shown.
    pub fingerprint: String,
    pub ed25519_pubkey_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x25519_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<PairMachine>,
    pub device_name: String,
    pub platform: String,
    pub signin_method: String,
    #[serde(deserialize_with = "decimal_string")]
    pub created_at_ms: String,
    #[serde(deserialize_with = "decimal_string")]
    pub activate_after_ms: String,
    pub state: String,
    #[serde(deserialize_with = "decimal_string")]
    pub state_version: String,
    pub installation_acknowledged: bool,
    pub access_ready: bool,
    pub automatic_hold: Option<String>,
    pub predecessor: Option<Predecessor>,
    pub projection_failure: Option<String>,
}

/// `RemovalView` from section 5, also used for the machine self-revoke and the
/// removal list.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalView {
    pub removal_id: String,
    pub account: String,
    pub target_roster: String,
    pub target_device_id: String,
    #[serde(deserialize_with = "decimal_string")]
    pub target_approval_generation: String,
    pub target_approval_fingerprint: String,
    pub ed25519_pubkey_hex: String,
    #[serde(default)]
    pub x25519_pubkey_hex: Option<String>,
    pub kind: String,
    pub device_name: String,
    pub platform: String,
    pub signin_method: String,
    #[serde(deserialize_with = "decimal_string")]
    pub created_at_ms: String,
    #[serde(deserialize_with = "decimal_string")]
    pub execute_after_ms: String,
    pub state: String,
    #[serde(deserialize_with = "decimal_string")]
    pub state_version: String,
    pub automatic_hold: Option<String>,
    pub owner_fenced: bool,
    pub external_cleanup_pending: bool,
}

/// `MergeView` from section 5, as returned by the machine merges facade.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeView {
    pub merge_id: String,
    pub primary_account: String,
    #[serde(deserialize_with = "decimal_string")]
    pub primary_lifecycle_generation: String,
    pub secondary_account: String,
    #[serde(deserialize_with = "decimal_string")]
    pub secondary_lifecycle_generation: String,
    pub state: String,
    #[serde(deserialize_with = "decimal_string")]
    pub state_version: String,
    #[serde(deserialize_with = "decimal_string")]
    pub created_at_ms: String,
    #[serde(deserialize_with = "decimal_string")]
    pub execute_after_ms: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub automatic_hold: Option<String>,
    pub owner_fenced: bool,
    pub external_cleanup_pending: bool,
}

/// `MachineNotice` from section 7: exactly one view member is non-null and it matches
/// `kind`. The view members stay raw until `MachineNotice::check` binds them.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineNotice {
    pub notice_id: String,
    #[serde(deserialize_with = "decimal_string")]
    pub server_seq: String,
    pub kind: String,
    pub operation_id: String,
    #[serde(deserialize_with = "decimal_string")]
    pub state_version: String,
    pub enrollment: Option<Value>,
    pub removal: Option<Value>,
    pub merge: Option<Value>,
}

/// Deletion notices use their own struct so older kinds keep exactly the members they expect.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum InboxNotice {
    Deletion(crate::deletion::DeletionNotice),
    Machine(MachineNotice),
    Unknown(#[serde(deserialize_with = "unknown_notice")] UnknownNotice),
}

#[derive(Debug, Deserialize)]
pub struct UnknownNotice {
    pub kind: String,
    pub notice_id: String,
}

fn unknown_notice<'de, D: serde::Deserializer<'de>>(d: D) -> Result<UnknownNotice, D::Error> {
    let notice = UnknownNotice::deserialize(d)?;
    match notice.kind.as_str() {
        crate::deletion::NOTICE_KIND
        | "device-approval-v1"
        | "device-removal-v1"
        | "device-merge-v1" => Err(serde::de::Error::custom(
            "known notice kind has an invalid shape",
        )),
        _ => Ok(notice),
    }
}

/// A notice whose selected view has been decoded and bound to its notice members.
#[derive(Clone, Debug)]
pub enum NoticeView {
    Enrollment(Box<EnrollmentView>),
    Removal(Box<RemovalView>),
    Merge(Box<MergeView>),
}

impl MachineNotice {
    /// Decodes the one view `kind` selects, checks that it names this notice's
    /// operation and version, and refuses any other combination.
    pub fn check(&self) -> Result<NoticeView, ViewError> {
        validate_ulid("notice_id", &self.notice_id).map_err(ViewError::Scalar)?;
        validate_decimal("server_seq", &self.server_seq, false).map_err(ViewError::Scalar)?;
        validate_decimal("state_version", &self.state_version, true).map_err(ViewError::Scalar)?;
        validate_ulid("operation_id", &self.operation_id).map_err(ViewError::Scalar)?;
        let (id, version, view) = match self.kind.as_str() {
            "device-approval-v1" => {
                let view: EnrollmentView = decode(&self.enrollment)?;
                view.validate()?;
                let id = view.enrollment_id.clone();
                let version = view.state_version.clone();
                (id, version, NoticeView::Enrollment(Box::new(view)))
            }
            "device-removal-v1" => {
                let view: RemovalView = decode(&self.removal)?;
                view.validate()?;
                let id = view.removal_id.clone();
                let version = view.state_version.clone();
                (id, version, NoticeView::Removal(Box::new(view)))
            }
            "device-merge-v1" => {
                let view: MergeView = decode(&self.merge)?;
                view.validate()?;
                let id = view.merge_id.clone();
                let version = view.state_version.clone();
                (id, version, NoticeView::Merge(Box::new(view)))
            }
            _ => return Err(ViewError::UnknownKind),
        };
        if id != self.operation_id {
            return Err(ViewError::OperationMismatch);
        }
        if version != self.state_version {
            return Err(ViewError::VersionMismatch);
        }
        Ok(view)
    }

    /// The machine inbox acknowledgement contains only server_seq, kind,
    /// operation_id and state_version. The kind selects the family; operation_id
    /// already names its enrollment, removal or merge.
    pub fn ack_body(&self) -> Value {
        serde_json::json!({
            "server_seq": self.server_seq,
            "kind": self.kind,
            "operation_id": self.operation_id,
            "state_version": self.state_version,
        })
    }
}

fn decode<T: serde::de::DeserializeOwned>(value: &Option<Value>) -> Result<T, ViewError> {
    let value = value.as_ref().ok_or(ViewError::MissingView)?;
    serde_json::from_value(value.clone()).map_err(ViewError::Invalid)
}

#[derive(Debug, thiserror::Error)]
pub enum ViewError {
    #[error("device-approval reply is malformed: {0}")]
    Invalid(serde_json::Error),
    #[error("device-approval notice names no view for its kind")]
    MissingView,
    #[error("device-approval notice has an unknown kind")]
    UnknownKind,
    #[error("device-approval notice view names a different operation than the notice")]
    OperationMismatch,
    #[error("device-approval notice view state version does not match the notice")]
    VersionMismatch,
    #[error(transparent)]
    Scalar(#[from] ScalarError),
    #[error(transparent)]
    Transcript(#[from] TranscriptError),
    #[error("device-approval view does not match its own public keys")]
    FingerprintMismatch,
}

/// What a view says about the device, once its keys have been checked.
#[derive(Clone, Debug)]
pub struct TargetPresentation {
    pub roster: String,
    pub device_id: String,
    pub approval_fingerprint: String,
    pub code: ApprovalComparisonCode,
}

/// The canonical form of a platform value. The server may report `unknown` for an
/// enrollment whose operating system it could not attribute, or a name newer than this
/// CLI; both show as no platform at all rather than refusing the view.
pub fn platform_label(platform: &str) -> Option<&'static str> {
    match platform {
        "macos" => Some("macOS"),
        "linux" => Some("Linux"),
        "windows" => Some("Windows"),
        "ios" => Some("iPhone or iPad"),
        "android" => Some("Android"),
        _ => None,
    }
}

/// The canonical form of a sign-in method. `legacy_unknown` is shown as such: it is
/// grandfathered history, never a guess at how that person signed in. A method newer
/// than this CLI keeps the server's own word, because the person approving must see
/// that it isn't one they know. `validate` has already refused text unsafe to print.
pub fn signin_label(method: &str) -> String {
    match method {
        "email" => "email code".into(),
        "github" => "GitHub".into(),
        "passkey" => "passkey".into(),
        "apple" => "Apple".into(),
        "google" => "Google".into(),
        "legacy_unknown" => "not recorded".into(),
        other => format!("{other} (unknown to this version of ck account)"),
    }
}

/// The clock time to show for a server millisecond value, in the person's local time.
/// A timestamp this formatter cannot describe is shown as its raw value rather than
/// dropped or re-interpreted as now.
pub fn local_time(ms: u64) -> String {
    match civil_local(ms) {
        Some(text) => text,
        None => format!("{ms} (Unix milliseconds)"),
    }
}

/// [`local_time`] with its time zone, for a time that a person plans by. The same moment
/// also stands in a mail, in another zone.
pub fn local_moment(ms: u64) -> String {
    match (civil_local(ms), local_offset_seconds(ms)) {
        (Some(text), Some(offset)) => format!("{text} ({})", zone(offset)),
        _ => local_time(ms),
    }
}

fn zone(offset_seconds: i64) -> String {
    let minutes = offset_seconds / 60;
    if minutes == 0 {
        return "UTC".into();
    }
    let sign = if minutes < 0 { '-' } else { '+' };
    let (hours, rest) = (minutes.abs() / 60, minutes.abs() % 60);
    match rest {
        0 => format!("UTC{sign}{hours}"),
        _ => format!("UTC{sign}{hours}:{rest:02}"),
    }
}

// Civil date and time from Unix milliseconds, without a calendar crate. The offset
// comes from the platform, so "turns on by itself at" reads in the person's own time.
fn civil_local(ms: u64) -> Option<String> {
    let offset = local_offset_seconds(ms)?;
    let seconds = (ms / 1000) as i64 + offset;
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    Some(format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        rest / 3600,
        (rest % 3600) / 60
    ))
}

// Howard Hinnant's days-from-civil inverse, valid for every year this CLI can print.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(unix)]
fn local_offset_seconds(ms: u64) -> Option<i64> {
    // `localtime_r` is the platform's own local-time rule, including its DST table.
    let seconds = (ms / 1000) as libc::time_t;
    if seconds < 0 {
        return None;
    }
    let mut tm = unsafe { std::mem::zeroed::<libc::tm>() };
    let result = unsafe { libc::localtime_r(&seconds, &mut tm) };
    if result.is_null() {
        return None;
    }
    Some(tm.tm_gmtoff)
}

#[cfg(windows)]
fn local_offset_seconds(ms: u64) -> Option<i64> {
    use windows_sys::Win32::{
        Foundation::{FILETIME, SYSTEMTIME},
        System::Time::{
            FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTimeEx,
        },
    };

    const UNIX_EPOCH_AS_FILE_TIME_SECONDS: u64 = 11_644_473_600;
    const TICKS_PER_SECOND: u64 = 10_000_000;
    let ticks = (ms / 1000)
        .checked_add(UNIX_EPOCH_AS_FILE_TIME_SECONDS)?
        .checked_mul(TICKS_PER_SECOND)?;
    let file_time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    let mut local_as_file_time = FILETIME::default();
    // SAFETY: every output pointer names an initialized, aligned value. A null
    // time-zone argument selects the machine's current zone and its DST rule at `utc`.
    // Converting the local fields back as though they were UTC gives local minus UTC.
    unsafe {
        if FileTimeToSystemTime(&file_time, &mut utc) == 0
            || SystemTimeToTzSpecificLocalTimeEx(std::ptr::null(), &utc, &mut local) == 0
            || SystemTimeToFileTime(&local, &mut local_as_file_time) == 0
        {
            return None;
        }
    }
    let local_ticks = u64::from(local_as_file_time.dwHighDateTime) << 32
        | u64::from(local_as_file_time.dwLowDateTime);
    let offset = (i128::from(local_ticks) - i128::from(ticks)) / i128::from(TICKS_PER_SECOND);
    i64::try_from(offset).ok()
}

impl TargetPresentation {
    /// Recomputes the device fingerprint from the public keys the view itself carries and compares it with
    /// the fingerprint the server sent. A mismatch refuses the card.
    pub fn for_machine(
        device_id: &str,
        ed25519_hex: &str,
        fingerprint: &str,
    ) -> Result<Self, ViewError> {
        validate_ulid("device_id", device_id)?;
        self::validate_ed25519("ed25519_pubkey_hex", ed25519_hex)?;
        validate_hex32("fingerprint", fingerprint)?;
        let computed = MachineApprovalFingerprint::from_ed25519_hex(ed25519_hex)
            .map_err(ViewError::Transcript)?;
        Self::checked(
            "machine",
            device_id,
            fingerprint,
            computed.to_hex(),
            computed.comparison_code(),
        )
    }

    pub fn for_rendezvous(
        device_id: &str,
        x25519_hex: &str,
        ed25519_hex: &str,
        fingerprint: &str,
    ) -> Result<Self, ViewError> {
        validate_hex32("device_id", device_id)?;
        self::validate_hex32("x25519_pubkey_hex", x25519_hex)?;
        self::validate_ed25519("ed25519_pubkey_hex", ed25519_hex)?;
        validate_hex32("fingerprint", fingerprint)?;
        if device_id != x25519_hex {
            return Err(ViewError::FingerprintMismatch);
        }
        let computed = RendezvousApprovalFingerprint::from_public_keys_hex(x25519_hex, ed25519_hex)
            .map_err(ViewError::Transcript)?;
        let code = ApprovalComparisonCode::from_fingerprint(&computed.to_hex());
        Self::checked(
            "rendezvous",
            device_id,
            fingerprint,
            computed.to_hex(),
            code,
        )
    }

    /// A pair's code covers the vault key and both Connected Devices keys, so the person
    /// who types it has checked every key the one approval adds.
    pub fn for_pair(
        device_id: &str,
        machine: &PairMachine,
        x25519_hex: &str,
        ed25519_hex: &str,
        fingerprint: &str,
    ) -> Result<Self, ViewError> {
        validate_hex32("device_id", device_id)?;
        validate_ulid("machine.key_id", &machine.key_id)?;
        validate_ed25519("machine.ed25519_pubkey_hex", &machine.ed25519_pubkey_hex)?;
        self::validate_hex32("x25519_pubkey_hex", x25519_hex)?;
        self::validate_ed25519("ed25519_pubkey_hex", ed25519_hex)?;
        validate_hex32("fingerprint", fingerprint)?;
        if device_id != x25519_hex {
            return Err(ViewError::FingerprintMismatch);
        }
        let computed = PairApprovalFingerprint::from_public_keys_hex(
            &machine.ed25519_pubkey_hex,
            x25519_hex,
            ed25519_hex,
        )
        .map_err(ViewError::Transcript)?;
        let code = ApprovalComparisonCode::from_fingerprint(&computed.to_hex());
        Self::checked("pair", device_id, fingerprint, computed.to_hex(), code)
    }

    fn checked(
        roster: &str,
        device_id: &str,
        expected: &str,
        computed: String,
        code: ApprovalComparisonCode,
    ) -> Result<Self, ViewError> {
        if computed != expected {
            return Err(ViewError::FingerprintMismatch);
        }
        Ok(Self {
            roster: roster.into(),
            device_id: device_id.into(),
            approval_fingerprint: computed,
            code,
        })
    }
}

impl EnrollmentView {
    pub fn validate(&self) -> Result<(), ViewError> {
        validate_ulid("enrollment_id", &self.enrollment_id)?;
        validate_ulid("account", &self.account)?;
        validate_view_roster("roster", &self.roster)?;
        validate_device_id(&self.roster, &self.device_id)?;
        validate_hex32("fingerprint", &self.fingerprint)?;
        validate_display_text("device_name", &self.device_name, 64)?;
        // A pair only adds a computer; it never replaces one.
        if self.roster == "pair" && self.predecessor.is_some() {
            return Err(ViewError::FingerprintMismatch);
        }
        validate_platform("platform", &self.platform)?;
        validate_signin_method("signin_method", &self.signin_method)?;
        validate_decimal("created_at_ms", &self.created_at_ms, false)?;
        validate_decimal("activate_after_ms", &self.activate_after_ms, false)?;
        validate_decimal("state_version", &self.state_version, true)?;
        if !matches!(self.state.as_str(), "pending" | "active" | "cancelled") {
            return Err(ViewError::Scalar(ScalarError::InvalidField {
                field: "state",
                grammar: crate::device_scalar::Grammar::Action,
            }));
        }
        if let Some(failure) = &self.projection_failure {
            if !matches!(
                failure.as_str(),
                "enroll_limit" | "backlog_capacity" | "replacement_conflict" | "invalid_projection"
            ) {
                return Err(ViewError::Scalar(ScalarError::InvalidField {
                    field: "projection_failure",
                    grammar: crate::device_scalar::Grammar::Action,
                }));
            }
        }
        if let Some(p) = &self.predecessor {
            validate_device_id(&self.roster, &p.device_id)?;
            validate_decimal(
                "predecessor.approval_generation",
                &p.approval_generation,
                true,
            )?;
            validate_hex32("predecessor.approval_fingerprint", &p.approval_fingerprint)?;
        }
        self.target().map(|_| ())
    }

    /// The locally computed code and fingerprint for this enrollment's own keys.
    /// The vault key this enrollment adds: a machine view's own key, or a pair's
    /// `machine` half. A Connected Devices (`rendezvous`) view adds none.
    pub fn vault_key_hex(&self) -> Option<&str> {
        match (self.roster.as_str(), &self.machine) {
            ("machine", None) => Some(self.ed25519_pubkey_hex.as_str()),
            ("pair", Some(machine)) => Some(machine.ed25519_pubkey_hex.as_str()),
            _ => None,
        }
    }

    pub fn target(&self) -> Result<TargetPresentation, ViewError> {
        match (&self.x25519_pubkey_hex, self.roster.as_str(), &self.machine) {
            (Some(x), "rendezvous", None) => TargetPresentation::for_rendezvous(
                &self.device_id,
                x,
                &self.ed25519_pubkey_hex,
                &self.fingerprint,
            ),
            (None, "machine", None) => TargetPresentation::for_machine(
                &self.device_id,
                &self.ed25519_pubkey_hex,
                &self.fingerprint,
            ),
            (Some(x), "pair", Some(machine)) => TargetPresentation::for_pair(
                &self.device_id,
                machine,
                x,
                &self.ed25519_pubkey_hex,
                &self.fingerprint,
            ),
            _ => Err(ViewError::FingerprintMismatch),
        }
    }
}

impl RemovalView {
    pub fn validate(&self) -> Result<(), ViewError> {
        validate_ulid("removal_id", &self.removal_id)?;
        validate_ulid("account", &self.account)?;
        validate_roster("target_roster", &self.target_roster)?;
        validate_device_id(&self.target_roster, &self.target_device_id)?;
        validate_decimal(
            "target_approval_generation",
            &self.target_approval_generation,
            true,
        )?;
        validate_hex32(
            "target_approval_fingerprint",
            &self.target_approval_fingerprint,
        )?;
        validate_display_text("device_name", &self.device_name, 64)?;
        validate_platform("platform", &self.platform)?;
        validate_signin_method("signin_method", &self.signin_method)?;
        validate_decimal("created_at_ms", &self.created_at_ms, false)?;
        validate_decimal("execute_after_ms", &self.execute_after_ms, false)?;
        validate_decimal("state_version", &self.state_version, true)?;
        let kind_ok = self.kind == "revoke"
            || (self.kind == "rotate-token" && self.target_roster == "rendezvous");
        let state_ok = matches!(
            self.state.as_str(),
            "pending" | "cancelled" | "retiring" | "removed" | "rotated" | "superseded"
        );
        if !kind_ok || !state_ok {
            return Err(ViewError::Scalar(ScalarError::InvalidField {
                field: if kind_ok { "state" } else { "kind" },
                grammar: crate::device_scalar::Grammar::Action,
            }));
        }
        self.target().map(|_| ())
    }

    pub fn target(&self) -> Result<TargetPresentation, ViewError> {
        match (&self.x25519_pubkey_hex, self.target_roster.as_str()) {
            (Some(x), "rendezvous") => TargetPresentation::for_rendezvous(
                &self.target_device_id,
                x,
                &self.ed25519_pubkey_hex,
                &self.target_approval_fingerprint,
            ),
            (None, "machine") => TargetPresentation::for_machine(
                &self.target_device_id,
                &self.ed25519_pubkey_hex,
                &self.target_approval_fingerprint,
            ),
            _ => Err(ViewError::FingerprintMismatch),
        }
    }
}

impl MergeView {
    pub(crate) fn validate(&self) -> Result<(), ViewError> {
        for id in [
            &self.merge_id,
            &self.primary_account,
            &self.secondary_account,
        ] {
            validate_ulid("merge view id", id)?;
        }
        validate_decimal(
            "primary_lifecycle_generation",
            &self.primary_lifecycle_generation,
            false,
        )?;
        validate_decimal(
            "secondary_lifecycle_generation",
            &self.secondary_lifecycle_generation,
            false,
        )?;
        validate_decimal("state_version", &self.state_version, true)?;
        validate_decimal("created_at_ms", &self.created_at_ms, false)?;
        validate_decimal("execute_after_ms", &self.execute_after_ms, false)?;
        if matches!(
            self.state.as_str(),
            "pending" | "cancelled" | "closing" | "merged"
        ) {
            Ok(())
        } else {
            Err(ViewError::Scalar(ScalarError::InvalidField {
                field: "state",
                grammar: crate::device_scalar::Grammar::Action,
            }))
        }
    }
}

/// When the request turns on by itself, unless something holds it back for longer than that.
/// Without a hold a time that has passed is given too, because the request then turns on at any
/// moment. With a hold it's no promise any more, so it is left out.
pub(crate) fn by_itself_at_ms(enrollment: &EnrollmentView, now_ms: u64) -> Option<u64> {
    if waiting_is_not_enough(enrollment.automatic_hold.as_deref()) {
        return None;
    }
    planned_time(&enrollment.activate_after_ms)
        .filter(|planned| enrollment.automatic_hold.is_none() || *planned > now_ms)
}

fn waiting_is_not_enough(hold: Option<&str>) -> bool {
    matches!(
        hold,
        Some("security_email_unavailable" | "recipient_unusable")
    )
}

fn planned_time(planned_ms: &str) -> Option<u64> {
    crate::device_scalar::decimal_value("planned time", planned_ms).ok()
}

/// What a person reads about something that happens after a wait unless it is cancelled:
/// `happens` makes that sentence from the words for its time, which the service planned for
/// `planned_ms`. A hold changes that. Two holds can last for ever, so no time is named then. The
/// others end by themselves, so the time can still move. The service leaves a planned time as it
/// was while a hold lasts longer, so one that has passed is no promise any more.
/// `approvable` is for a request that another device can let in at any time.
pub fn by_itself_lines(
    happens: impl Fn(&str) -> String,
    planned_ms: &str,
    hold: Option<&str>,
    approvable: bool,
    now_ms: u64,
) -> Vec<String> {
    let planned = planned_time(planned_ms);
    let over = planned.is_some_and(|planned| planned <= now_ms);
    let timed = || {
        let time = planned.map_or_else(|| planned_ms.to_owned(), local_moment);
        happens(&format!("at {time}"))
    };
    let Some(hold) = hold else {
        return vec![if over {
            happens("any moment now")
        } else {
            timed()
        }];
    };
    let start = if over {
        "This can't finish by itself yet"
    } else {
        "This can take longer"
    };
    let line = match hold {
        // The service sets this hold for a computer that didn't fetch its notices. It doesn't
        // know what a person has seen.
        "recipient_unusable" if approvable => "This can't finish by itself yet, because one of your computers hasn't fetched the warning. Run `ck account devices list` on each of your computers, or approve this request on another device. If that doesn't help, write to help@cortexkit.io.".into(),
        "recipient_unusable" => "This can't finish by itself yet, because one of your computers hasn't fetched the warning. Run `ck account devices list` on each of your computers. If that doesn't help, write to help@cortexkit.io.".into(),
        // The service sets this hold for an account without an address, for an address that
        // refuses mail, also after an earlier mail arrived, and for a mail that is still on its
        // way. It doesn't say which it is.
        "security_email_unavailable" => "Waiting alone isn't enough, because the warning email to you isn't confirmed. If this stays so for more than a few minutes, write to help@cortexkit.io.".into(),
        "coverage_incomplete" => format!("{start}, because not all your devices have received the warning."),
        // The service counts the two lists apart and doesn't say which one is full.
        "capacity_unavailable" => format!("{start}, because one of your two device lists is full: the computers in your account, or Connected Devices. Each list has its own limit. Look at both with `ck account devices list` and `ck callosum devices list`. In the full one, remove a device that you no longer use."),
        // A reason that a newer service sends.
        _ => format!("{start}."),
    };
    if over || waiting_is_not_enough(Some(hold)) {
        vec![line]
    } else {
        vec![timed(), line]
    }
}

/// What a person reads after linking two accounts when one of them already has a device.
/// The service then warns both accounts first and links them by itself later. `kept` and
/// `added` are the sign-in methods of the account that stays and of the other one.
pub fn waiting_link_lines(
    view: &MergeView,
    kept: &str,
    added: &str,
) -> Result<Vec<String>, ViewError> {
    view.validate()?;
    let mut lines = vec![
        "The two aren't linked yet. One of the accounts already has a device, so CortexKit warns both accounts first.".to_owned(),
    ];
    lines.extend(by_itself_lines(
        |when| {
            format!("They are linked by themselves {when} unless cancelled. You don't need to run anything again.")
        },
        &view.execute_after_ms,
        view.automatic_hold.as_deref(),
        false,
        crate::machine::now_ms(),
    ));
    lines.push(format!(
        "Until then, sign in to your account with {}. Afterwards, {} works, too.",
        signin_label(kept),
        signin_label(added)
    ));
    lines.push(format!(
        "To stop it, run this on a computer that is signed in to one of the accounts: ck account link cancel {}",
        view.merge_id
    ));
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_time_zone_is_written_as_its_distance_from_utc() {
        for (seconds, text) in [
            (0, "UTC"),
            (3_600, "UTC+1"),
            (-18_000, "UTC-5"),
            (20_700, "UTC+5:45"),
            (-12_600, "UTC-3:30"),
        ] {
            assert_eq!(zone(seconds), text);
        }
    }

    fn enrollment_value() -> Value {
        let ed = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
        json!({
            "enrollment_id": "01ARZ3NDEKTSV4RRFFQ69G5FAY", "account": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "roster": "machine", "device_id": "01ARZ3NDEKTSV4RRFFQ69G5FAY",
            "fingerprint": MachineApprovalFingerprint::from_ed25519_hex(ed).unwrap().to_hex(),
            "ed25519_pubkey_hex": ed, "device_name": "Office computer", "platform": "unknown",
            "signin_method": "email", "created_at_ms": "1800000000000",
            "activate_after_ms": "1800172800000", "state": "pending", "state_version": "1",
            "installation_acknowledged": false, "access_ready": false,
            "automatic_hold": null, "predecessor": null, "projection_failure": null
        })
    }

    #[test]
    fn enrollment_view_accepts_unknown_platform_and_computes_the_code_locally() {
        let view: EnrollmentView = serde_json::from_value(enrollment_value()).unwrap();
        view.validate().unwrap();
        assert_eq!(platform_label(&view.platform), None);
        assert_eq!(view.target().unwrap().code.to_string(), "5409-6318-7797");
    }

    #[test]
    fn a_phone_or_a_newer_system_or_method_does_not_hide_the_request() {
        for (platform, label) in [
            ("ios", Some("iPhone or iPad")),
            ("android", Some("Android")),
            ("a-later-system", None),
        ] {
            let mut value = enrollment_value();
            value["platform"] = json!(platform);
            let view: EnrollmentView = serde_json::from_value(value).unwrap();
            view.validate().unwrap();
            assert_eq!(platform_label(&view.platform), label);
        }
        let mut value = enrollment_value();
        value["signin_method"] = json!("later-method");
        let view: EnrollmentView = serde_json::from_value(value).unwrap();
        view.validate().unwrap();
        assert_eq!(
            signin_label(&view.signin_method),
            "later-method (unknown to this version of ck account)"
        );
    }

    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn a_time_is_named_only_when_waiting_leads_to_it() {
        let at = NOW + 3_600_000;
        let timed = format!("It joins at {}.", local_moment(at));
        let (later, before, just_now) = (at.to_string(), (NOW - 1).to_string(), NOW.to_string());
        let lines = |planned: &str, hold, approvable| {
            by_itself_lines(
                |when| format!("It joins {when}."),
                planned,
                hold,
                approvable,
                NOW,
            )
        };
        assert_eq!(lines(&later, None, true), [timed.as_str()]);
        for over in [&before, &just_now] {
            assert_eq!(lines(over, None, true), ["It joins any moment now."]);
        }
        for hold in [
            "coverage_incomplete",
            "capacity_unavailable",
            "a_later_hold",
        ] {
            let waiting = lines(&later, Some(hold), true);
            assert_eq!((waiting.len(), waiting[0].as_str()), (2, timed.as_str()));
            assert!(waiting[1].starts_with("This can take longer"), "{hold}");
            let held = lines(&before, Some(hold), true);
            assert_eq!(held.len(), 1, "{hold}");
            assert!(!held[0].contains("It joins"), "{hold}");
            // Which list is full isn't known, so both are named.
            for list in ["`ck account devices list`", "`ck callosum devices list`"] {
                assert_eq!(held[0].contains(list), hold == "capacity_unavailable");
            }
        }
        for hold in ["security_email_unavailable", "recipient_unusable"] {
            for planned in [&later, &before] {
                let held = lines(planned, Some(hold), true);
                assert_eq!(held.len(), 1, "{hold}");
                assert!(!held[0].contains("It joins"), "{hold}");
                assert!(held[0].contains("help@cortexkit.io"), "{hold}");
            }
        }
        // Another device can let a request in, but it can't hurry an account merge. A computer
        // fetches its warnings with the list.
        for approvable in [true, false] {
            let held = lines(&later, Some("recipient_unusable"), approvable);
            assert_eq!(held[0].contains("approve this request"), approvable);
            assert!(held[0].contains("Run `ck account devices list`"));
        }
    }

    #[test]
    fn a_program_gets_no_passed_time_while_something_holds_the_request_back() {
        for (hold, at, named) in [
            (Value::Null, NOW + 1, true),
            (Value::Null, NOW, true),
            (Value::Null, NOW - 1, true),
            (json!("coverage_incomplete"), NOW + 3_600_000, true),
            (json!("coverage_incomplete"), NOW - 1, false),
            (json!("capacity_unavailable"), NOW - 1, false),
            (json!("recipient_unusable"), NOW + 3_600_000, false),
        ] {
            let mut value = enrollment_value();
            value["automatic_hold"] = hold.clone();
            value["activate_after_ms"] = json!(at.to_string());
            let view: EnrollmentView = serde_json::from_value(value).unwrap();
            assert_eq!(
                by_itself_at_ms(&view, NOW),
                named.then_some(at),
                "{hold} {at}"
            );
        }
    }

    #[test]
    fn a_hold_that_a_newer_service_sends_does_not_hide_the_request() {
        let mut value = enrollment_value();
        value["automatic_hold"] = json!("a_later_hold");
        let view: EnrollmentView = serde_json::from_value(value).unwrap();
        view.validate().unwrap();
    }

    #[test]
    fn a_json_number_in_a_time_member_is_refused() {
        let mut value = enrollment_value();
        value["created_at_ms"] = json!(1800000000000_u64);
        assert!(serde_json::from_value::<EnrollmentView>(value).is_err());
    }

    #[test]
    fn unknown_members_are_refused() {
        let mut value = enrollment_value();
        value["verification_code"] = json!("123456789012");
        assert!(serde_json::from_value::<EnrollmentView>(value).is_err());
    }

    #[test]
    fn a_mismatching_fingerprint_refuses_the_view() {
        let mut value = enrollment_value();
        value["fingerprint"] = json!("ab".repeat(32));
        let view: EnrollmentView = serde_json::from_value(value).unwrap();
        assert!(view.validate().is_err());
    }

    #[test]
    fn a_machine_view_must_not_carry_an_x25519_key() {
        let mut value = enrollment_value();
        value["x25519_pubkey_hex"] = json!("11".repeat(32));
        let view: EnrollmentView = serde_json::from_value(value).unwrap();
        assert!(view.validate().is_err());
    }

    // A pair view: Connected Devices' X25519 key is the device id, and the vault key
    // rides in `machine`. Keys come from fixed seeds so the test needs no fixtures.
    fn pair_keys() -> (String, String, String) {
        let ed = |seed: u8| {
            crate::machine::hex(
                ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                    .verifying_key()
                    .as_bytes(),
            )
        };
        let x25519 = crate::machine::hex(
            ed25519_dalek::SigningKey::from_bytes(&[9; 32])
                .verifying_key()
                .to_montgomery()
                .as_bytes(),
        );
        (ed(7), x25519, ed(8))
    }

    fn pair_value() -> Value {
        let (machine, x, ed) = pair_keys();
        let fingerprint = crate::machine::hex(&<sha2::Sha256 as sha2::Digest>::digest(format!(
            "ck-device-fingerprint-v1|pair|{machine}|{x}|{ed}"
        )));
        let mut value = enrollment_value();
        value["roster"] = json!("pair");
        value["device_id"] = json!(x);
        value["x25519_pubkey_hex"] = json!(x);
        value["ed25519_pubkey_hex"] = json!(ed);
        value["fingerprint"] = json!(fingerprint);
        value["machine"] =
            json!({"key_id": "01ARZ3NDEKTSV4RRFFQ69G5FAX", "ed25519_pubkey_hex": machine});
        value
    }

    #[test]
    fn a_pair_view_decodes_and_its_code_covers_the_vault_key_and_both_device_keys() {
        let view: EnrollmentView = serde_json::from_value(pair_value()).unwrap();
        view.validate().unwrap();
        let target = view.target().unwrap();
        assert_eq!(target.roster, "pair");
        assert_eq!(target.approval_fingerprint, view.fingerprint);
        assert_eq!(
            target.code,
            ApprovalComparisonCode::from_fingerprint(&view.fingerprint)
        );

        // Swapping in another vault key must change the fingerprint, so the view the
        // server sent no longer matches its own keys.
        let mut value = pair_value();
        value["machine"]["ed25519_pubkey_hex"] = json!(crate::machine::hex(
            ed25519_dalek::SigningKey::from_bytes(&[6; 32])
                .verifying_key()
                .as_bytes()
        ));
        let view: EnrollmentView = serde_json::from_value(value).unwrap();
        assert!(view.validate().is_err());
    }

    #[test]
    fn a_pair_view_needs_its_vault_key_and_no_other_view_may_carry_one() {
        let mut value = pair_value();
        value.as_object_mut().unwrap().remove("machine");
        let view: EnrollmentView = serde_json::from_value(value).unwrap();
        assert!(view.validate().is_err());

        let mut value = enrollment_value();
        value["machine"] = pair_value()["machine"].clone();
        let view: EnrollmentView = serde_json::from_value(value).unwrap();
        assert!(view.validate().is_err());
    }

    #[test]
    fn a_pair_view_refuses_a_predecessor_a_shared_ed25519_key_and_unknown_machine_members() {
        let mut value = pair_value();
        value["predecessor"] = json!({
            "device_id": value["device_id"], "approval_generation": "1",
            "approval_fingerprint": "ab".repeat(32)
        });
        let view: EnrollmentView = serde_json::from_value(value).unwrap();
        assert!(view.validate().is_err());

        let mut value = pair_value();
        value["machine"]["ed25519_pubkey_hex"] = value["ed25519_pubkey_hex"].clone();
        let view: EnrollmentView = serde_json::from_value(value).unwrap();
        assert!(view.validate().is_err());

        let mut value = pair_value();
        value["machine"]["label"] = json!("extra");
        assert!(serde_json::from_value::<EnrollmentView>(value).is_err());
    }

    #[test]
    fn removals_never_name_a_pair() {
        assert!(validate_roster("target_roster", "pair").is_err());
    }

    #[test]
    fn civil_days_match_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(59), (1970, 3, 1));
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));
    }

    #[cfg(windows)]
    #[test]
    fn windows_local_offset_and_calendar_time_are_available() {
        let ms = 1_791_028_800_000;
        let offset = local_offset_seconds(ms).expect("Windows converts a fixed instant");
        assert!(offset.abs() <= 26 * 60 * 60, "implausible offset: {offset}");

        let text = local_time(ms);
        assert!(!text.contains("Unix milliseconds"), "{text}");
        assert_eq!(text.len(), 16, "{text}");
        let bytes = text.as_bytes();
        assert_eq!(bytes[4], b'-');
        assert_eq!(bytes[7], b'-');
        assert_eq!(bytes[10], b' ');
        assert_eq!(bytes[13], b':');
        assert!(bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| { matches!(index, 4 | 7 | 10 | 13) || byte.is_ascii_digit() }));
    }
}
