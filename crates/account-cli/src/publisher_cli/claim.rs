use super::{decode, has_refusal, refusal_code, unexpected_status, Error, Output};
use cortexkit_account_cli::{
    client::{AccountClient, RawReply},
    deletion::{TerminalRefusal, ACCOUNT_DELETED, DELETION_PENDING},
    flow::{Authenticated, FlowError},
    oauth::{authorization_url, Provider},
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::time::{sleep, timeout_at, Duration, Instant};
use zeroize::Zeroizing;

const POLL_INTERVAL: Duration = Duration::from_secs(5);
const LONGEST_BACK_OFF: Duration = Duration::from_secs(60);
// The catalog contract gives a claim attempt ten minutes plus two minutes to finish
// an in-flight exchange. The account service issues the follow-up for five minutes.
const CLAIM_TIMEOUT: Duration = Duration::from_secs(12 * 60);
pub(super) const FOLLOWUP_LIFETIME: Duration = Duration::from_secs(5 * 60);

#[derive(Serialize)]
struct ClaimRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    org: Option<&'a str>,
    attestation: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Started {
    attempt_id: String,
    authorize_url: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BrowserStart {
    Authorize(Started),
    Direct(DirectClaim),
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum DirectClaim {
    Claimed { attempt_id: String },
    Refused { attempt_id: String, reason: String },
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum ClaimState {
    Pending,
    Claimed,
    Refused { reason: String },
    Expired,
}

pub(super) async fn run(
    catalog: &AccountClient,
    scope_path: &str,
    org: Option<&str>,
    signed_in: Authenticated,
    output: Output,
    allow_scope_taken: bool,
) -> Result<Zeroizing<String>, Error> {
    let attestation = signed_in.token;
    let followup = signed_in
        .catalog_followup
        .ok_or(FlowError::MissingExpectedToken)?;
    let bearer = followup.account_jwt;
    let route = if org.is_some() {
        "github"
    } else {
        "github-user"
    };
    let started = catalog
        .bearer_post_raw(
            &format!("{scope_path}/claim/{route}"),
            &ClaimRequest {
                org,
                attestation: &attestation,
            },
            &bearer,
        )
        .await
        .map_err(Error::CatalogRequest)?;
    // A scope with a current owner needs no GitHub claim. The key recovery
    // request still checks that the signed-in account may replace the key.
    if allow_scope_taken && has_refusal(&started, StatusCode::CONFLICT, "scope_taken") {
        return Ok(followup.attestation);
    }
    let deadline = Instant::now() + CLAIM_TIMEOUT;
    if started.status != StatusCode::CREATED {
        if output.is_json() && has_refusal(&started, StatusCode::CONFLICT, DELETION_PENDING) {
            return Err(claim_refusal_with_pause(
                DELETION_PENDING,
                started.retry_after,
            ));
        }
        return Err(http_refusal(&started));
    }
    let started = if output.is_json() {
        match decode(&started, StatusCode::CREATED, Some(&attestation))? {
            BrowserStart::Authorize(authorize) => authorize,
            BrowserStart::Direct(DirectClaim::Claimed { attempt_id }) => {
                if !valid_attempt_id(&attempt_id) {
                    return Err(Error::CatalogReply);
                }
                return Ok(followup.attestation);
            }
            BrowserStart::Direct(DirectClaim::Refused { attempt_id, reason }) => {
                if !valid_attempt_id(&attempt_id) {
                    return Err(Error::CatalogReply);
                }
                // A direct claim reports an owned name as a terminal refusal instead of
                // HTTP 409. The key recovery request still checks who owns the name.
                if allow_scope_taken && reason == "scope_taken" {
                    return Ok(followup.attestation);
                }
                return Err(claim_refusal_with_pause(&reason, started.retry_after));
            }
        }
    } else {
        decode(&started, StatusCode::CREATED, Some(&attestation))?
    };
    let secrets = [&attestation[..], &bearer, &followup.attestation];
    let url = authorization_url(
        &started.authorize_url,
        Provider::CatalogGithub,
        catalog,
        None,
        if output.is_json() {
            &secrets
        } else {
            &secrets[..2]
        },
    )
    .ok_or(Error::ClaimUrl)?;
    drop(attestation);
    drop(bearer);
    if !valid_attempt_id(&started.attempt_id) {
        return Err(Error::CatalogReply);
    }
    output.github(&url)?;

    timeout_at(deadline, poll(catalog, &started.attempt_id))
        .await
        .map_err(|_| claim_refusal("claim_timed_out"))??;
    Ok(followup.attestation)
}

fn valid_attempt_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, ch)| match index {
            8 | 13 | 18 | 23 => ch == b'-',
            _ => ch.is_ascii_hexdigit(),
        })
}

/// How long to wait before the claim's state is read again.
#[derive(Default)]
struct Pause {
    refusals: u32,
}

impl Pause {
    /// The catalog's `Retry-After` decides, but it is never less than a second, so a
    /// catalog that keeps sending 0 isn't asked without a pause. Each further rate limit
    /// in a row doubles the wait, up to a minute; a longer `Retry-After` still counts.
    fn next(&mut self, rate_limited: bool, retry_after: Option<u64>) -> Duration {
        let asked = retry_after
            .map_or(POLL_INTERVAL, Duration::from_secs)
            .max(Duration::from_secs(1));
        if !rate_limited {
            self.refusals = 0;
            return asked;
        }
        let doubled = asked.saturating_mul(2_u32.saturating_pow(self.refusals));
        self.refusals = self.refusals.saturating_add(1);
        doubled.min(LONGEST_BACK_OFF).max(asked)
    }
}

async fn poll(catalog: &AccountClient, attempt_id: &str) -> Result<(), Error> {
    let path = format!("/v1/claims/{attempt_id}");
    let mut pause = Pause::default();
    loop {
        let reply = catalog
            .public_raw::<()>(Method::GET, &path, None)
            .await
            .map_err(Error::CatalogRequest)?;
        let rate_limited = has_refusal(&reply, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
        if !rate_limited {
            if has_refusal(&reply, StatusCode::CONFLICT, DELETION_PENDING) {
                return Err(claim_refusal_with_pause(
                    DELETION_PENDING,
                    reply.retry_after,
                ));
            }
            if reply.status != StatusCode::OK {
                return Err(http_refusal(&reply));
            }
            match decode(&reply, StatusCode::OK, None)? {
                ClaimState::Pending => {}
                ClaimState::Claimed => return Ok(()),
                ClaimState::Refused { reason } => {
                    return Err(claim_refusal_with_pause(&reason, reply.retry_after));
                }
                ClaimState::Expired => {
                    return Err(claim_refusal_with_pause(
                        "attempt_expired",
                        reply.retry_after,
                    ));
                }
            }
        }
        sleep(pause.next(rate_limited, reply.retry_after)).await;
    }
}

fn http_refusal(reply: &RawReply) -> Error {
    match (reply.status, refusal_code(reply).as_deref()) {
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited"))
        | (StatusCode::FORBIDDEN, Some(ACCOUNT_DELETED)) => super::refusal(reply, None),
        (
            StatusCode::BAD_REQUEST,
            Some(code @ ("name_not_canonical" | "name_invalid" | "statement_invalid")),
        )
        | (StatusCode::UNAUTHORIZED, Some(code @ "account_invalid"))
        | (
            StatusCode::FORBIDDEN,
            Some(code @ ("scope_reserved" | "attestation_invalid" | "not_org_admin")),
        )
        | (StatusCode::CONFLICT, Some(code @ ("scope_taken" | "attestation_spent")))
        | (StatusCode::NOT_FOUND, Some(code @ "not_found"))
        | (
            StatusCode::SERVICE_UNAVAILABLE,
            Some(code @ ("github_unavailable" | "account_unavailable")),
        ) => claim_refusal_with_pause(code, reply.retry_after),
        _ => unexpected_status(reply),
    }
}

fn claim_refusal(reason: &str) -> Error {
    claim_refusal_with_pause(reason, None)
}

fn claim_refusal_with_pause(reason: &str, retry_after_s: Option<u64>) -> Error {
    if reason == DELETION_PENDING {
        return Error::CatalogTerminal {
            terminal: TerminalRefusal::Pending,
            retry_after_s,
        };
    }
    let (code, next_step) = match reason {
        "scope_taken" => ("scope_taken", "The scope has already been claimed. If it is yours, run the command again to register its key; otherwise choose another scope."),
        "scope_reserved" => ("scope_reserved", "This name is reserved. Choose another scope."),
        "name_not_canonical" => ("name_not_canonical", "Use the lowercase GitHub login or organization name as the scope and try again."),
        "name_invalid" => ("name_invalid", "Choose a valid scope using lowercase letters, digits and single hyphens."),
        "statement_invalid" => ("statement_invalid", "Check the scope and --org arguments, then run the command again."),
        "account_invalid" => ("account_invalid", "The claim needs a fresh human sign-in. Run the command again."),
        "attestation_invalid" => ("attestation_invalid", "Run the command again with the correct scope and organization, and sign in to the account that will own the scope."),
        "attestation_spent" => ("attestation_spent", "Claim approval was already used. Run the command again to check the scope and get a new approval if needed."),
        "not_org_admin" => ("not_org_admin", "Ask an active admin of the organization to claim this scope."),
        "github_login_mismatch" => ("github_login_mismatch", "Run the command again and authorize GitHub as the login that matches the scope name."),
        "github_unavailable" => ("github_unavailable", "GitHub is temporarily unavailable. Try again later."),
        "github_not_linked" => ("github_not_linked", "Authorize GitHub with a login linked to the signed-in CortexKit account, then try again."),
        "account_unavailable" => ("account_unavailable", "The CortexKit account service is temporarily unavailable. Try again later."),
        "invitation_invalid" => ("invitation_invalid", "An invitation conflicts with this claim. Use a valid invitation for the scope, or choose another scope."),
        "storage_limit" => ("storage_limit", "Claiming this name would exceed your storage limit. The name was not claimed."),
        "attempt_expired" => ("attempt_expired", "The GitHub step didn't finish in time; run the command again."),
        "claim_timed_out" => ("claim_timed_out", "The GitHub step didn't finish; run the command again."),
        "not_found" => ("not_found", "The claim attempt no longer exists. Run the command again."),
        "attempt_not_pending" => ("attempt_not_pending", "This browser approval is no longer pending. Run the command again to check the scope."),
        "invalid_state" => ("invalid_state", "Start a new claim and use the new GitHub authorization link."),
        "missing_code" => ("missing_code", "Start a new claim and complete the GitHub authorization in the browser."),
        _ => ("claim_refused", "Run the command again and check the GitHub result in the browser."),
    };
    let window_step = match code {
        "scope_taken" => {
            Some("The scope has already been claimed. If it isn't yours, choose another scope.")
        }
        "statement_invalid" => Some("Check the scope and organization details."),
        "account_invalid" => Some("The claim needs a fresh sign-in."),
        "attestation_invalid" => {
            Some("Check the scope and organization details and sign in as the owner.")
        }
        "attestation_spent" => Some("The claim approval was already used."),
        "github_login_mismatch" => {
            Some("Authorize GitHub with the login that matches the scope name.")
        }
        "attempt_expired" => Some("The GitHub step didn't finish in time."),
        "claim_timed_out" => Some("The GitHub step didn't finish."),
        "not_found" => Some("The claim attempt no longer exists."),
        "attempt_not_pending" => Some("This browser approval is no longer pending."),
        "claim_refused" => {
            Some("GitHub didn't approve the claim. Check the result in the browser.")
        }
        _ => None,
    };
    Error::Refused {
        code,
        next_step: next_step.into(),
        window_step,
        retry_after_s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn publisher_wire_matches_catalog_claim_bodies_and_decodes_every_reply() {
        let recording: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/publisher-name-v1/catalog.json"
        ))
        .unwrap();
        for case in recording["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let request = &case["request"];
            if let Some(raw) = request["body"].as_str() {
                let fields: Value = serde_json::from_str(raw).unwrap();
                let actual = serde_json::to_string(&ClaimRequest {
                    org: fields["org"].as_str(),
                    attestation: fields["attestation"].as_str().unwrap(),
                })
                .unwrap();
                if name == "direct-refusal-unknown-member" {
                    assert_ne!(serde_json::from_str::<Value>(&actual).unwrap(), fields);
                } else {
                    assert!(actual == raw, "claim wire body differs for {name}");
                }
            }
            let reply = &case["reply"];
            let raw = reply["body"].as_str().unwrap();
            let fields: Value = serde_json::from_str(raw).unwrap();
            let status =
                StatusCode::from_u16(reply["status"].as_u64().unwrap().try_into().unwrap())
                    .unwrap();
            let wire = RawReply {
                status,
                retry_after: None,
                body: Zeroizing::new(raw.as_bytes().to_vec()),
            };
            match status {
                StatusCode::CREATED => match decode(&wire, status, None).unwrap() {
                    BrowserStart::Authorize(start) => {
                        assert_eq!(start.attempt_id, fields["attempt_id"]);
                        assert_eq!(start.authorize_url, fields["authorize_url"]);
                    }
                    BrowserStart::Direct(DirectClaim::Claimed { attempt_id }) => {
                        assert_eq!(fields["state"], "claimed");
                        assert_eq!(attempt_id, fields["attempt_id"]);
                    }
                    BrowserStart::Direct(DirectClaim::Refused { attempt_id, reason }) => {
                        assert_eq!(fields["state"], "refused");
                        assert_eq!(attempt_id, fields["attempt_id"]);
                        assert_eq!(reason, fields["reason"]);
                    }
                },
                StatusCode::OK => match decode(&wire, status, None).unwrap() {
                    ClaimState::Claimed => assert_eq!(fields["state"], "claimed"),
                    ClaimState::Refused { reason } => assert_eq!(reason, fields["reason"]),
                    _ => panic!("unexpected poll state for {name}"),
                },
                _ => assert_eq!(
                    refusal_code(&wire).as_deref(),
                    fields["error"]["code"].as_str()
                ),
            }
        }
    }

    #[test]
    fn a_catalog_that_asks_for_no_pause_is_still_asked_slowly() {
        let waits = |replies: &[(bool, Option<u64>)]| {
            let mut pause = Pause::default();
            replies
                .iter()
                .map(|&(rate_limited, hint)| pause.next(rate_limited, hint).as_secs())
                .collect::<Vec<_>>()
        };
        assert_eq!(waits(&[(false, Some(0)); 3]), [1, 1, 1]);
        assert_eq!(
            waits(&[(true, Some(0)); 8]),
            [1, 2, 4, 8, 16, 32, 60, 60],
            "each rate limit in a row waits longer"
        );
        assert_eq!(
            waits(&[
                (false, None),
                (false, Some(7)),
                (true, Some(90)),
                (true, Some(90))
            ]),
            [5, 7, 90, 90]
        );
        assert_eq!(
            waits(&[(true, None), (true, None), (false, None), (true, None)]),
            [5, 10, 5, 5],
            "an answer ends the row of refusals"
        );
    }
}
