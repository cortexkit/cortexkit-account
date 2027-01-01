//! The steps of Connected Devices on a computer that is added with a code. It holds every secret
//! of the exchange. This program gets the code to show, and carries sealed messages.
//!
//! What a step gets goes through a pipe, because other programs can read a command line. Its
//! answers are secret, too, so nothing here has a `Debug` that shows one.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    clock::Clock,
    service::{opaque, secret_json},
};
use crate::{
    connected_devices::{
        decode, error_reply, not_located, unavailable, Adopted, ConnectedDevices, DeviceCopy,
        JoinStatus, JoinSteps, Material, ProofRequest, Proofs, StepError, ENDED_UNEXPECTEDLY,
        NOT_COMPLETED, STEP_TIME,
    },
    helper::Helper,
    helper_io::run_command,
    machine,
};

/// A step that asks "Verify it's you" gives the person five minutes.
const PERSON_ANSWERS: Duration = Duration::from_secs(6 * 60);
/// How long Connected Devices may still be starting.
const STARTUP_WAIT: Duration = Duration::from_secs(60);
const STARTUP_POLL: Duration = Duration::from_secs(3);

/// Another computer that this one works with.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct Other {
    pub(super) name: String,
    pub(super) connected: bool,
    /// Tells two computers with the same name apart. An older Connected Devices sends none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) fingerprint: Option<String>,
}

/// A fingerprint is for the eyes only, so a strange one is left out.
fn known_fingerprint(text: Option<String>) -> Option<String> {
    text.filter(|text| {
        text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

pub(super) fn cleaned(mut others: Vec<Other>) -> Vec<Other> {
    for other in &mut others {
        other.name = crate::display::text(&other.name, 64);
        other.fingerprint = known_fingerprint(other.fingerprint.take());
    }
    others
}

#[derive(Serialize)]
pub(super) struct Start<'a> {
    pub(super) request: &'a str,
    pub(super) machine_key_id: &'a str,
    pub(super) machine_public_key: &'a str,
    pub(super) name: &'a str,
    pub(super) system: &'a str,
    pub(super) connect_only: bool,
}

#[derive(Deserialize)]
pub(super) struct Started {
    #[serde(deserialize_with = "opaque")]
    pub(super) m0: Zeroizing<String>,
    pub(super) material: Material,
}

/// The code. `digits` and `qr` are for the screen only.
#[derive(Deserialize)]
pub(super) struct Code {
    #[serde(deserialize_with = "opaque")]
    pub(super) digits: Zeroizing<String>,
    #[serde(deserialize_with = "opaque")]
    pub(super) qr: Zeroizing<String>,
}

pub(super) struct Approval {
    pub(super) m4: Zeroizing<String>,
    pub(super) account: String,
    pub(super) by: Option<String>,
    pub(super) by_fingerprint: Option<String>,
    pub(super) works_with: Vec<Other>,
    pub(super) waits_until_ms: Option<u64>,
}

pub(super) enum Decision {
    Approved(Approval),
    Declined,
    UsedUp,
}

/// `join status` with what it says about a code. An older version says nothing of it.
#[derive(Default, Deserialize)]
pub(super) struct NewStatus {
    #[serde(default)]
    pub(super) state: String,
    #[serde(default)]
    pub(super) enrollment_id: Option<String>,
    #[serde(default)]
    pub(super) account: Option<String>,
    #[serde(default)]
    pub(super) new_needs_confirm: bool,
    #[serde(default)]
    pub(super) works_with: Vec<Other>,
    #[serde(default)]
    pub(super) waits_until_ms: Option<u64>,
    /// `false` until somebody accepts the account on this computer. Missing if it was added in
    /// another way.
    #[serde(default)]
    pub(super) accepted: Option<bool>,
    /// Connected Devices refused to answer, because this computer can't join as it is.
    #[serde(skip)]
    pub(super) refused: Option<(String, String)>,
}

pub(super) enum StepFailure {
    /// This Connected Devices doesn't have the step.
    Unknown,
    Step(StepError),
}

impl From<StepError> for StepFailure {
    fn from(error: StepError) -> Self {
        Self::Step(error)
    }
}

/// Stops the helper if nobody waits for it any more.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub(super) struct Steps;

impl Steps {
    /// Runs a step beside this program's own work, so that the end of the run can stop it.
    async fn run(
        &self,
        args: &[&str],
        input: Option<Zeroizing<Vec<u8>>>,
        time: Duration,
        unknown: &'static [&'static str],
    ) -> Result<Zeroizing<Vec<u8>>, StepFailure> {
        let mut command = Helper::Ck.command().map_err(|_| not_located())?;
        command.args(["callosum", "join"]).args(args);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let _guard = StopOnDrop(stop);
        let reply = tokio::task::spawn_blocking(move || {
            run_command(
                command,
                input.as_ref().map(|input| input.as_slice()),
                time,
                None,
                unknown,
                Some(&stopped),
            )
        })
        .await
        .map_err(|_| unavailable(NOT_COMPLETED))?
        .map_err(|_| unavailable(NOT_COMPLETED))?;
        match reply.status.code() {
            Some(0) => Ok(reply.stdout),
            Some(code @ (3 | 4)) => Err(error_reply(code, &reply.stdout).into()),
            Some(1) if reply.stdout.is_empty() && reply.matched => Err(StepFailure::Unknown),
            _ => Err(unavailable(ENDED_UNEXPECTEDLY).into()),
        }
    }

    async fn ask(
        &self,
        step: &str,
        input: &impl Serialize,
        time: Duration,
        unknown: &'static [&'static str],
    ) -> Result<Zeroizing<Vec<u8>>, StepFailure> {
        let input = secret_json(input).map_err(|_| StepError::Invalid)?;
        self.run(&[step], Some(input), time, unknown).await
    }

    /// The first message of a new exchange. It can ask "Verify it's you" before.
    pub(super) async fn start(
        &self,
        start: &Start<'_>,
        clock: &Clock,
    ) -> Result<Started, StepFailure> {
        const UNKNOWN: &[&str] = &["ck-callosum: unknown join step 'new-start'"];
        let give_up = clock.now() + STARTUP_WAIT;
        loop {
            match self.ask("new-start", start, PERSON_ANSWERS, UNKNOWN).await {
                Err(StepFailure::Step(error))
                    if error.still_starting() && clock.now() + STARTUP_POLL <= give_up =>
                {
                    clock.sleep(STARTUP_POLL).await;
                }
                reply => return Ok(decode(reply?)?),
            }
        }
    }

    pub(super) async fn code(&self, request: &str, find: &str) -> Result<Code, StepFailure> {
        #[derive(Serialize)]
        struct Input<'a> {
            request: &'a str,
            find: &'a str,
        }
        let reply = self
            .ask("new-code", &Input { request, find }, STEP_TIME, &[])
            .await?;
        let code: Code = decode(reply)?;
        let digits = code.digits.as_bytes();
        let fits = digits.len() == 12
            && digits.iter().all(u8::is_ascii_digit)
            && code.digits.starts_with(find)
            && code.qr.chars().all(|c| c.is_ascii_graphic());
        fits.then_some(code)
            .ok_or_else(|| StepError::Invalid.into())
    }

    /// Hands over the first message of the device. `None` means that it didn't know the code, and
    /// that the code is used up.
    pub(super) async fn message(
        &self,
        request: &str,
        m1: &str,
    ) -> Result<Option<Zeroizing<String>>, StepFailure> {
        #[derive(Serialize)]
        struct Input<'a> {
            request: &'a str,
            m1: &'a str,
        }
        #[derive(Deserialize)]
        struct Reply {
            #[serde(default, deserialize_with = "optional")]
            m2: Option<Zeroizing<String>>,
            #[serde(default)]
            used_up: bool,
        }
        let reply = self
            .ask("new-message", &Input { request, m1 }, STEP_TIME, &[])
            .await?;
        let reply: Reply = decode(reply)?;
        match (reply.m2, reply.used_up) {
            (Some(m2), false) => Ok(Some(m2)),
            (None, true) => Ok(None),
            _ => Err(StepError::Invalid.into()),
        }
    }

    /// Hands over the decision. An approval is stored by Connected Devices before it answers.
    pub(super) async fn decision(&self, request: &str, m3: &str) -> Result<Decision, StepFailure> {
        #[derive(Serialize)]
        struct Input<'a> {
            request: &'a str,
            m3: &'a str,
        }
        #[derive(Deserialize)]
        struct Reply {
            #[serde(default, deserialize_with = "optional")]
            m4: Option<Zeroizing<String>>,
            #[serde(default)]
            account: Option<String>,
            #[serde(default)]
            by: Option<String>,
            #[serde(default)]
            by_fingerprint: Option<String>,
            #[serde(default)]
            works_with: Vec<Other>,
            #[serde(default)]
            waits_until_ms: Option<u64>,
            #[serde(default)]
            declined: bool,
            #[serde(default)]
            used_up: bool,
        }
        let reply = self
            .ask("new-approval", &Input { request, m3 }, STEP_TIME, &[])
            .await?;
        let reply: Reply = decode(reply)?;
        match (reply.m4, reply.account, reply.declined, reply.used_up) {
            (Some(m4), Some(account), false, false) if machine::ulid(&account).is_ok() => {
                Ok(Decision::Approved(Approval {
                    m4,
                    account,
                    by: reply
                        .by
                        .map(|by| crate::display::text(&by, 64))
                        .filter(|by| !by.trim().is_empty()),
                    by_fingerprint: known_fingerprint(reply.by_fingerprint),
                    works_with: cleaned(reply.works_with),
                    waits_until_ms: reply.waits_until_ms,
                }))
            }
            (None, None, true, false) => Ok(Decision::Declined),
            (None, None, false, true) => Ok(Decision::UsedUp),
            _ => Err(StepError::Invalid.into()),
        }
    }

    /// Ends an approval that Connected Devices has stored. Only for a request that the account
    /// service has called over, never on a guess: the approval could still count otherwise. No new
    /// code can be made before this has worked.
    pub(super) async fn end(&self, request: &str, clock: &Clock) -> Result<(), StepFailure> {
        #[derive(Serialize)]
        struct Input<'a> {
            request: &'a str,
            ended: bool,
        }
        let input = Input {
            request,
            ended: true,
        };
        let give_up = clock.now() + STARTUP_WAIT;
        loop {
            match self.ask("new-stop", &input, STEP_TIME, &[]).await {
                Err(StepFailure::Step(error))
                    if error.still_starting() && clock.now() + STARTUP_POLL <= give_up =>
                {
                    clock.sleep(STARTUP_POLL).await;
                }
                reply => return reply.map(|_| ()),
            }
        }
    }

    /// Makes the code worthless. If that fails, the end of the request does the same. An approval
    /// that is stored already stays.
    pub(super) async fn stop(&self, request: &str) {
        let _ = self
            .ask("new-stop", &OfRequest { request }, STEP_TIME, &[])
            .await;
    }

    /// From now on this computer works with the others.
    pub(super) async fn accept(&self, request: &str) -> Result<(), StepFailure> {
        #[derive(Deserialize)]
        struct Reply {
            accepted: bool,
        }
        const UNKNOWN: &[&str] = &["ck-callosum: unknown join step 'new-accept'"];
        let reply = self
            .ask("new-accept", &OfRequest { request }, STEP_TIME, UNKNOWN)
            .await?;
        if decode::<Reply>(reply)?.accepted {
            Ok(())
        } else {
            Err(StepError::Invalid.into())
        }
    }

    /// A refusal can be about a join of another kind, so most readers take it as nothing to say.
    async fn status_once(&self, time: Duration) -> Result<NewStatus, StepError> {
        const UNKNOWN: &[&str] = &["ck-callosum: unexpected argument \"--with-new\""];
        match self
            .run(&["status", "--with-new"], None, time, UNKNOWN)
            .await
        {
            Ok(reply) => {
                let mut status: NewStatus = decode(reply)?;
                status.works_with = cleaned(status.works_with);
                Ok(status)
            }
            Err(StepFailure::Unknown) => Ok(NewStatus::default()),
            Err(StepFailure::Step(StepError::Refused { code, message, .. })) => Ok(NewStatus {
                refused: Some((code, message)),
                ..NewStatus::default()
            }),
            Err(StepFailure::Step(error)) => Err(error),
        }
    }

    pub(super) async fn status(&self, clock: &Clock) -> Result<NewStatus, StepError> {
        let give_up = clock.now() + STARTUP_WAIT;
        loop {
            match self.status_once(STEP_TIME).await {
                Err(error) if error.still_starting() && clock.now() + STARTUP_POLL <= give_up => {
                    clock.sleep(STARTUP_POLL).await;
                }
                status => return status,
            }
        }
    }

    /// For a reader that goes on without an answer.
    pub(super) async fn quick_status(&self) -> Option<NewStatus> {
        self.status_once(Duration::from_secs(3)).await.ok()
    }
}

#[derive(Serialize)]
struct OfRequest<'a> {
    request: &'a str,
}

fn optional<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(d).map(|value| value.map(Zeroizing::new))
}

/// The number or text that a refusal has in its `detail`.
pub(super) fn detail<'a>(error: &'a StepError, member: &str) -> Option<&'a Value> {
    match error {
        StepError::Refused {
            detail: Some(detail),
            ..
        } => detail.get(member),
        _ => None,
    }
}

/// The steps of an ordinary join, for the request that was approved with a code.
pub(super) struct Join {
    pub(super) inner: ConnectedDevices,
    pub(super) request: String,
}

impl JoinSteps for Join {
    fn material(&self, machine_key_id: &str) -> Result<Material, StepError> {
        self.inner.material(machine_key_id)
    }
    fn device_copy(&self) -> Result<Option<DeviceCopy>, StepError> {
        self.inner.device_copy()
    }
    fn proofs(&self, request: &ProofRequest) -> Result<Proofs, StepError> {
        self.inner.proofs_for(request, &self.request)
    }
    fn adopt(&self, handoff: &Zeroizing<Vec<u8>>) -> Result<Adopted, StepError> {
        self.inner.adopt(handoff)
    }
    fn status(&self) -> Result<JoinStatus, StepError> {
        self.inner.status()
    }
    /// The approval that Connected Devices stored has to outlive a request that didn't arrive, so
    /// nothing of it is dropped here.
    fn cancel(&self) -> Result<(), StepError> {
        Ok(())
    }
}
