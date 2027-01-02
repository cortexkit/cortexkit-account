use super::{output, Error};
use cortexkit_account_cli::{
    client::AccountClient,
    display::contains_secret,
    flow::{Authenticated, Binding, CatalogFollowup, FlowError, LoginMethod},
    machine::{self, CatalogCompletion, Handoff, Machine, Start},
    machine_signer::{MachineSigner, StepUpSigner, VaultSigner},
    status,
};
use reqwest::Method;
use serde_json::{json, Value};

pub(super) fn load() -> Result<Machine, Error> {
    match machine::state_path().and_then(|path| Machine::load(&path)) {
        Ok(machine) if machine.key_id.is_some() => Ok(machine),
        Ok(_) | Err(machine::Error::NotEnrolled) => Err(Error::NotSignedIn),
        Err(error) => Err(Error::BrowserSignIn(error)),
    }
}

pub(super) async fn authenticate(
    client: &AccountClient,
    machine: &Machine,
    requested: Option<LoginMethod>,
    binding: Binding<'_>,
) -> Result<Authenticated, Error> {
    let signer = VaultSigner::from_env()?.for_machine(machine.vault_key_id.as_deref())?;
    let bearer = machine
        .exchange(client, &signer, machine::ACCOUNT_AUD)
        .await
        .map_err(Error::BrowserSignIn)?;
    let method = match requested {
        Some(method) => method,
        None => {
            let account = status::read_account(client, &bearer)
                .await
                .map_err(FlowError::from)?;
            if account.account_id != machine.account {
                return Err(Error::BrowserSignIn(machine::Error::Invalid));
            }
            let mut methods = account.methods.iter().filter_map(|m| m.kind.login_method());
            methods
                .clone()
                .find(|&m| m == LoginMethod::Github)
                .or_else(|| methods.next())
                .ok_or(FlowError::NoConfirmationMethod)?
        }
    };

    let signer = StepUpSigner::generate();
    let public = signer.public_key().map_err(Error::BrowserSignIn)?;
    let handoff = Handoff::loopback().map_err(Error::BrowserSignIn)?;
    let (target, claim) = target(&machine.account, &binding)?;
    let mut body = start_body(method, &public, target);
    handoff.fields(&mut body);
    let handoff_secret = body["handoff_secret"]
        .as_str()
        .ok_or(Error::BrowserSignIn(machine::Error::Invalid))?;
    let start: Start = client
        .machine_request(
            Method::POST,
            "/v1/machine/step-up/start",
            Some(&body),
            Some(&bearer),
            None,
        )
        .await
        .map_err(FlowError::from)?;
    let handback = handoff
        .receive_loopback(client, &start, false, |url, open, comparison_phrase| {
            let secrets = &[bearer.as_str(), handoff_secret];
            if contains_secret(url.as_str(), secrets)
                || contains_secret(start.open_token.as_str(), secrets)
                || contains_secret(start.flow_id.as_str(), secrets)
                || contains_secret(comparison_phrase, secrets)
            {
                return Err(machine::Error::Invalid);
            }
            Ok(output::sign_in_link(method, url, open, comparison_phrase)?)
        })
        .await
        .map_err(Error::BrowserSignIn)?;

    let reply = machine::complete_catalog_step_up(
        client,
        &signer,
        &public,
        &start,
        &handback,
        &machine.account,
    )
    .await
    .map_err(Error::BrowserSignIn)?;
    let (token, catalog_followup) = match reply {
        CatalogCompletion::Key { attestation } if !claim => (attestation, None),
        // Don't start the claim until the reply also authorizes the following key write.
        CatalogCompletion::ClaimWithKey {
            attestation,
            account_jwt,
            followup_attestation,
        } if claim => (
            attestation,
            Some(CatalogFollowup {
                account_jwt,
                attestation: followup_attestation,
            }),
        ),
        _ => return Err(Error::BrowserSignIn(machine::Error::Invalid)),
    };
    Ok(Authenticated {
        token,
        catalog_followup,
        signin_context: None,
        deletion_attestation: None,
    })
}

fn start_body(method: LoginMethod, public: &str, target: Value) -> Value {
    json!({
        "method": method.as_str(),
        "ed25519_pubkey_hex": public,
        "operation": "catalog_key",
        "target": target,
        "mutation_body": {},
    })
}

fn target(account: &str, binding: &Binding<'_>) -> Result<(Value, bool), Error> {
    match binding {
        Binding::CatalogKey(binding) => Ok((
            json!({"account": account, "catalog_binding": binding}),
            false,
        )),
        Binding::CatalogClaim { followup } => {
            let mut claim = json!({"action": "claim", "scope": followup.scope});
            if let Some(org) = followup.org {
                claim["org"] = json!(org);
            }
            Ok((
                json!({
                    "account": account,
                    "catalog_binding": claim,
                    "catalog_followup_binding": followup,
                }),
                true,
            ))
        }
        _ => Err(Error::BrowserSignIn(machine::Error::Invalid)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_account_cli::flow::CatalogBinding;

    #[test]
    fn publisher_wire_start_bodies_match_the_account_recording() {
        let recording: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/publisher-name-v1/account.json"
        ))
        .unwrap();
        for case in recording["cases"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|case| {
                case["request"]["path"] == "/v1/machine/step-up/start"
                    && case["reply"]["status"] == 200
            })
        {
            let expected: Value =
                serde_json::from_str(case["request"]["body"].as_str().unwrap()).unwrap();
            let name = case["name"].as_str().unwrap();
            let scope = if name == "publisher:other-login:start" {
                "imaginary-press"
            } else {
                "vector-owner"
            };
            let org = name
                .starts_with("publisher:org:")
                .then_some("01K00000000000000000000081");
            let account = "01K00000000000000000000080";
            let public = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
            let key = CatalogBinding {
                action: if name.contains("recover_key") {
                    "recover_key"
                } else {
                    "first_key"
                },
                scope,
                public_key: public,
                org,
            };
            let target = if name.contains("claim+") {
                target(account, &Binding::CatalogClaim { followup: key })
                    .unwrap()
                    .0
            } else if name.ends_with(":claim:start") || !name.contains("_key") {
                // The service also supports claim without a key write; the app always asks for both.
                let mut claim = json!({"action": "claim", "scope": scope});
                if let Some(org) = org {
                    claim["org"] = json!(org);
                }
                json!({"account": account, "catalog_binding": claim})
            } else {
                target(account, &Binding::CatalogKey(key)).unwrap().0
            };
            let mut actual = start_body(LoginMethod::Github, public, target);
            let paste = expected["handoff_mode"] == "paste";
            let handoff = if paste {
                Handoff::new(true)
            } else {
                Handoff::loopback()
            };
            handoff.unwrap().fields(&mut actual);
            if !paste {
                assert!(actual["loopback_port"].as_u64().unwrap() >= 1024);
                machine::raw_secret(actual["handoff_secret"].as_str().unwrap()).unwrap();
                actual["loopback_port"] = expected["loopback_port"].clone();
                actual["handoff_secret"] = expected["handoff_secret"].clone();
            }
            assert!(actual == expected, "start body differs for {name}");
        }
    }
}
