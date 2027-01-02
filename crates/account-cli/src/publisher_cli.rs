mod browser;
mod claim;
mod output;

use clap::Args;
use cortexkit_account_cli::{
    client::{AccountClient, ClientError, RawReply},
    deletion::{TerminalRefusal, ACCOUNT_DELETED},
    flow::{authenticate, Authenticated, Binding, CatalogBinding, FlowError, LoginMethod},
    machine,
    machine_signer::{MachineSigner, VaultSigner},
    new_computer::Ending,
    vault_grants,
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::time::{Duration, Instant};
use zeroize::Zeroizing;

use self::output::Output;

const CATALOG_ORIGIN: &str = "https://catalog.cortexkit.io";
pub const SUMMARY: &str =
    "Register or recover a publisher key for a catalog scope and let Entorhinal publish with it";
pub const HELP: &str = "Register a publisher key for a catalog scope (--scope <name>; a leading @ is accepted and ignored). If it is unclaimed, \
    this command claims it after you authorize GitHub in your browser. If the scope already has keys but this vault has none of them, this command recovers publishing access with a new key. Use --org for a scope \
    owned by an organization you administer. The private key stays in your vault. This command also grants Entorhinal read and sign access to the key so `ck packages publish` can publish with it. If the key \
    is already registered, this command prints its fingerprint without asking you to sign in again.\n\n\
Notes for --json:\n\
This computer must be signed in to CortexKit. Sign in again in the browser without copying a code, using GitHub, Google, Apple, a passkey or an emailed code. Without --method, use GitHub if linked, otherwise the account's first available method. A personal name that matches your GitHub sign-in can be claimed without a second link. Nothing is asked in a terminal and the app opens all links. Standard output has one flushed JSON object per line, with an event:\n\
  confirm: The vault may ask you to verify it's you. One line can stand for up to three questions in a row.\n\
  link: step (sign_in or github), url and sensitive (true). The sign_in link also has method, comparison_phrase and, when available, open (the local URL the app can open). A step may be repeated.\n\
  waiting: for (sign_in or github), after its link.\n\
  done: scope (without @), key_id, fingerprint and already (true when the key was registered before this run and no sign-in was needed).\n\
  refused: code, message and retry_after_s if the service gave a delay.\n\
The last line is done or refused unless the run is stopped. Closing piped stdin or signalling the process stops the run. A key on another computer is not replaced without --replace.\n\n\
Refusal codes include not_signed_in, not_confirmed, account_mismatch, other_key_exists, former_key, vault_error, sign_in_cancelled, sign_in_timeout, claim_refused, catalog_unreachable, malformed_response, scope_unknown, name_invalid, not_org_admin, key_reused, rate_limited and account_unavailable. Known account and catalog refusals keep their service codes.";

#[derive(Args)]
pub struct Command {
    /// Catalog scope to claim or register a key for (`<name>`; a leading @ is accepted and ignored).
    #[arg(long, value_parser = scope)]
    scope: String,
    /// Organization ID of the scope owner. Omit it for a personal scope.
    #[arg(long, value_name = "ULID", value_parser = org)]
    org: Option<String>,
    /// Sign-in method (GitHub by default).
    #[arg(long, value_enum)]
    method: Option<LoginMethod>,
    /// Stream JSON lines for an app instead of opening a browser or prompting in a terminal.
    #[arg(long)]
    pub json: bool,
    /// Allow recovery to replace a publisher key that isn't in this vault.
    #[arg(long, requires = "json")]
    replace: bool,
    #[cfg(feature = "test-seam")]
    #[arg(long, hide = true, default_value = CATALOG_ORIGIN)]
    catalog_base_url: String,
    #[cfg(feature = "test-seam")]
    #[arg(long, hide = true, default_value_t = 0)]
    catalog_claim_test_age_seconds: u64,
}

fn scope(value: &str) -> Result<String, &'static str> {
    // Callers that already carry `@name` may pass it through, but PowerShell treats
    // `@name` as splatting, so the help shows the bare name and everything
    // downstream uses the bare name for the key id, the catalog paths and bindings,
    // and the printed output. Strip exactly one leading `@`, so `@@foo` and a bare
    // `@` are still refused by the grammar check below.
    let bare = value.strip_prefix('@').unwrap_or(value);
    if bare == "cortexkit" {
        return Err("The cortexkit scope's publisher keys are certified offline.");
    }
    if !(1..=39).contains(&bare.len())
        || !bare
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || bare.starts_with('-')
        || bare.ends_with('-')
        || bare.contains("--")
    {
        return Err(
            "Use 1 to 39 lowercase ASCII letters or digits, with single hyphens only between them.",
        );
    }
    Ok(bare.into())
}

fn org(value: &str) -> Result<String, &'static str> {
    machine::ulid(value).map_err(|_| "Use the organization's ULID from the catalog website.")?;
    Ok(value.into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    public_key: String,
    fingerprint: String,
    // The catalog owns the certificate and rotation metadata.
    #[serde(rename = "cert")]
    _cert: Option<serde::de::IgnoredAny>,
    revocation: Option<serde::de::IgnoredAny>,
    #[serde(rename = "rotation")]
    _rotation: Option<serde::de::IgnoredAny>,
    #[serde(rename = "valid_from")]
    _valid_from: Option<serde::de::IgnoredAny>,
    valid_until: Option<serde::de::IgnoredAny>,
}

impl Key {
    /// Whether the scope still publishes with this key. The catalog keeps former keys in
    /// its reply, and gives each an end or a revocation.
    fn is_current(&self) -> bool {
        self.valid_until.is_none() && self.revocation.is_none()
    }
}

#[derive(Deserialize)]
struct ScopeReply {
    // Discovery responses can add display metadata for the public catalog without
    // changing which local key matches. Only the typed key inventory is used.
    keys: Vec<Key>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyReply {
    key: Key,
}

#[derive(Serialize)]
struct KeyRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    org: Option<&'a str>,
    attestation: &'a str,
    public_key: &'a str,
}

pub async fn run(command: Command, account_url: &str, no_browser: bool) -> Result<(), Error> {
    provision(command, account_url, Output::Terminal { no_browser }).await
}

pub async fn run_json(
    command: Command,
    account_url: &str,
    paste: bool,
) -> Result<i32, crate::AppError> {
    if paste {
        return Output::refuse(Error::PasteUnsupported);
    }
    let mut ending = Ending::watch();
    let result = tokio::select! {
        biased;
        end = ending.wait() => end.exit(),
        answer = provision(command, account_url, Output::Json) => answer,
    };
    match result {
        Ok(()) => Ok(0),
        Err(error) => Output::refuse(error),
    }
}

async fn provision(command: Command, account_url: &str, output: Output) -> Result<(), Error> {
    let sign_in = match output {
        Output::Terminal { no_browser } => SignIn::Terminal {
            method: command.method.unwrap_or(LoginMethod::Github),
            no_browser,
        },
        Output::Json => SignIn::Browser(browser::load()?, command.method),
    };
    #[cfg(not(feature = "test-seam"))]
    let catalog_url = CATALOG_ORIGIN;
    #[cfg(feature = "test-seam")]
    let catalog_url = command.catalog_base_url.as_str();
    let catalog = AccountClient::new(catalog_url).map_err(Error::CatalogRequest)?;
    let scope = &command.scope;
    let org = command.org.as_deref();
    let (key_id, public_key) = if output.is_json() {
        // The vault can wait for an answer in its own window. Keep the async task free
        // to notice when the caller closes its input or sends a signal.
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || prepare_local_key(&scope, output))
            .await
            .map_err(|_| machine::Error::Vault)??
    } else {
        prepare_local_key(scope, output)?
    };
    let scope_path = format!("/v1/scopes/{scope}");

    let listed = catalog
        .public_raw::<()>(Method::GET, &scope_path, None)
        .await
        .map_err(Error::CatalogRequest)?;
    let unclaimed = has_refusal(&listed, StatusCode::NOT_FOUND, "scope_unknown");
    let recover = if unclaimed {
        false
    } else {
        let listed: ScopeReply = decode(&listed, StatusCode::OK, None)?;
        // A previous write may have succeeded even though the CLI never received its reply.
        if let Some(key) = listed.keys.iter().find(|key| key.public_key == public_key) {
            if !key.is_current() {
                return Err(Error::FormerKey {
                    replaced: listed.keys.iter().any(Key::is_current),
                    scope: scope.clone(),
                    org: org.map(str::to_owned),
                    key_id,
                });
            }
            return output.key(scope, &key_id, &key.fingerprint, None);
        }
        // Recovery ends every current key of the scope, also one that still works elsewhere.
        // The person can stop here: nothing happens before they have signed in.
        if listed.keys.iter().any(Key::is_current) {
            if output.is_json() && !command.replace {
                return Err(Error::OtherKeyExists);
            }
            output.human_line(format_args!("{scope} already has a publisher key that isn't on this computer. Going on makes a new key here and ends the other one: whoever uses it, on another computer or in your organization, can't publish any more. To leave everything as it is, press Ctrl-C now."));
        }
        !listed.keys.is_empty()
    };

    let account = AccountClient::new(account_url).map_err(FlowError::from)?;
    let (action, route) = if recover {
        ("recover_key", "recover")
    } else {
        ("first_key", "first")
    };
    let binding = CatalogBinding {
        action,
        scope,
        public_key: &public_key,
        org,
    };
    let (mut attestation, combined_completion) = if unclaimed || recover {
        let signed_in = sign_in
            .authenticate(&account, Binding::CatalogClaim { followup: binding })
            .await?;
        let completed = Instant::now();
        let attestation =
            claim::run(&catalog, &scope_path, org, signed_in, output, recover).await?;
        (attestation, Some(completed))
    } else {
        (sign_in.key(&account, binding).await?, None)
    };

    let path = format!("{scope_path}/keys/{route}");
    let mut registered = post_key(&catalog, &path, &attestation, binding).await?;
    if combined_completion
        .is_some_and(|completed| claim_age(completed, &command) >= claim::FOLLOWUP_LIFETIME)
        && has_refusal(&registered, StatusCode::FORBIDDEN, "attestation_invalid")
    {
        let approval = if recover { "recovery" } else { "first-key" };
        output.human_line(format_args!("The {approval} approval expired during the GitHub step. Sign in again to register the key."));
        attestation = sign_in.key(&account, binding).await?;
        registered = post_key(&catalog, &path, &attestation, binding).await?;
    }
    if recover && has_refusal(&registered, StatusCode::CONFLICT, "action_not_allowed") {
        // The scope no longer has keys. The recovery approval cannot register its first key.
        let binding = CatalogBinding {
            action: "first_key",
            ..binding
        };
        attestation = sign_in.key(&account, binding).await?;
        let path = format!("{scope_path}/keys/first");
        registered = post_key(&catalog, &path, &attestation, binding).await?;
    } else if recover && has_refusal(&registered, StatusCode::FORBIDDEN, "attestation_invalid") {
        return Err(Error::Refused {
            code: "attestation_invalid",
            next_step: "The scope belongs to another account. Sign in as its owner, or check that --org names the organization that owns it.".into(),
            window_step: Some("The scope belongs to another account. Sign in as its owner or check which organization owns it."),
            retry_after_s: registered.retry_after,
        });
    }
    let registered: KeyReply = decode(&registered, StatusCode::CREATED, Some(&attestation))?;
    if registered.key.public_key != public_key {
        return Err(Error::CatalogReply);
    }
    output.key(
        scope,
        &key_id,
        &registered.key.fingerprint,
        Some(&attestation),
    )
}

fn prepare_local_key(scope: &str, output: Output) -> Result<(String, String), Error> {
    let signer = VaultSigner::from_env()?.for_catalog_publisher(scope);
    let mut announced = false;
    let public_key = signer.ensure_key(|| {
        output.confirm();
        announced = true;
    })?;
    // Both grants are needed to publish. Applying them before checking the catalog means an
    // already registered key gets the grants and a grant failure stops before registration.
    let entorhinal_already = ensure_entorhinal_grants(&signer, announced, output)?;
    if entorhinal_already {
        output.human_line(format_args!(
            "Entorhinal can sign with this key for publishing (already in place)."
        ));
    } else {
        output.human_line(format_args!(
            "Entorhinal can sign with this key for publishing."
        ));
    }
    Ok((signer.credential_id().to_owned(), public_key))
}

fn claim_age(completed: Instant, _command: &Command) -> Duration {
    let age = completed.elapsed();
    #[cfg(feature = "test-seam")]
    let age = age.saturating_add(Duration::from_secs(_command.catalog_claim_test_age_seconds));
    age
}

enum SignIn {
    Terminal {
        method: LoginMethod,
        no_browser: bool,
    },
    Browser(machine::Machine, Option<LoginMethod>),
}

impl SignIn {
    async fn authenticate(
        &self,
        account: &AccountClient,
        binding: Binding<'_>,
    ) -> Result<Authenticated, Error> {
        match self {
            Self::Terminal { method, no_browser } => {
                Ok(authenticate(account, *method, None, false, binding, *no_browser).await?)
            }
            Self::Browser(machine, requested) => {
                browser::authenticate(account, machine, *requested, binding).await
            }
        }
    }

    async fn key(
        &self,
        account: &AccountClient,
        binding: CatalogBinding<'_>,
    ) -> Result<Zeroizing<String>, Error> {
        Ok(self
            .authenticate(account, Binding::CatalogKey(binding))
            .await?
            .token)
    }
}

async fn post_key(
    catalog: &AccountClient,
    path: &str,
    attestation: &str,
    binding: CatalogBinding<'_>,
) -> Result<RawReply, Error> {
    catalog
        .public_raw(
            Method::POST,
            path,
            Some(&KeyRequest {
                org: binding.org,
                attestation,
                public_key: binding.public_key,
            }),
        )
        .await
        .map_err(Error::CatalogRequest)
}

fn decode<T: serde::de::DeserializeOwned>(
    reply: &RawReply,
    success: StatusCode,
    attestation: Option<&str>,
) -> Result<T, Error> {
    if reply.status != success {
        return Err(refusal(reply, attestation));
    }
    serde_json::from_slice(&reply.body).map_err(|_| Error::CatalogReply)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refusal {
    error: RefusalError,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusalError {
    code: String,
    detail: Option<RefusalDetail>,
    #[serde(rename = "message")]
    _message: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusalDetail {
    field: Option<String>,
}

fn refusal_code(reply: &RawReply) -> Option<String> {
    serde_json::from_slice::<Refusal>(&reply.body)
        .ok()
        .map(|r| r.error.code)
}

fn has_refusal(reply: &RawReply, status: StatusCode, code: &str) -> bool {
    reply.status == status && refusal_code(reply).as_deref() == Some(code)
}

fn refusal(reply: &RawReply, attestation: Option<&str>) -> Error {
    let status = reply.status;
    let error = serde_json::from_slice::<Refusal>(&reply.body).ok();
    let code = error.as_ref().map(|r| r.error.code.as_str());
    let (code, next_step) = match (status, code) {
        (StatusCode::FORBIDDEN, Some(ACCOUNT_DELETED)) => {
            return Error::CatalogTerminal {
                terminal: TerminalRefusal::Deleted,
                retry_after_s: reply.retry_after,
            };
        }
        (StatusCode::BAD_REQUEST, Some("name_invalid" | "statement_invalid")) => {
            let field = error
                .as_ref()
                .and_then(|r| r.error.detail.as_ref()?.field.as_deref())
                .and_then(|field| match field {
                    "public_key" => Some("public_key"),
                    "scope" => Some("scope"),
                    "org" => Some("org"),
                    "attestation" => Some("attestation"),
                    _ => None,
                })
                .filter(|field| !attestation.is_some_and(|secret| field.contains(secret)));
            let next_step = match field {
                Some(field) => format!("Check the `{field}` field and run the command again."),
                None => "Check the scope and organization arguments and run the command again.".into(),
            };
            let code = if code == Some("name_invalid") {
                "name_invalid"
            } else {
                "statement_invalid"
            };
            (code, next_step)
        }
        (StatusCode::NOT_FOUND, Some("scope_unknown")) => (
            "scope_unknown",
            "The scope is not claimed. Run the command again to claim it.".into(),
        ),
        (StatusCode::FORBIDDEN, Some("attestation_invalid")) => (
            "attestation_invalid",
            "Sign in as the scope's owner, or check that --org names the organization that owns it.".into(),
        ),
        (StatusCode::FORBIDDEN, Some("not_org_admin")) => (
            "not_org_admin",
            "Ask an admin of the organization that owns the scope to register the key.".into(),
        ),
        (StatusCode::CONFLICT, Some("attestation_spent")) => (
            "attestation_spent",
            "Run the command again to check the scope and, if needed, sign in again.".into(),
        ),
        (StatusCode::CONFLICT, Some("action_not_allowed")) => (
            "action_not_allowed",
            "The scope already has a key. Use key rotation, or recovery if the key is lost.".into(),
        ),
        (StatusCode::CONFLICT, Some("key_reused")) => (
            "key_reused",
            "This key was already used. Check its registration on the catalog website before replacing it.".into(),
        ),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")) => (
            "rate_limited",
            match reply.retry_after {
                Some(seconds) => format!("Wait {seconds} seconds (Retry-After), then run the command again."),
                None => "Wait before running the command again.".into(),
            },
        ),
        (StatusCode::SERVICE_UNAVAILABLE, Some("account_unavailable")) => (
            "account_unavailable",
            "The account service is temporarily unavailable. Try again later.".into(),
        ),
        (StatusCode::SERVICE_UNAVAILABLE, Some("key_unavailable")) => (
            "key_unavailable",
            "Catalog key registration is temporarily unavailable. Try again later.".into(),
        ),
        _ => return unexpected_status(reply),
    };
    let window_step = match code {
        "name_invalid" | "statement_invalid" => Some("Check the scope and organization details."),
        "scope_unknown" => Some("The scope is not claimed."),
        "attestation_invalid" => {
            Some("Sign in as the scope's owner or check which organization owns it.")
        }
        "attestation_spent" => Some("The sign-in approval was already used."),
        "rate_limited" => Some("The catalog is receiving too many requests. Try again later."),
        _ => None,
    };
    Error::Refused {
        code,
        next_step,
        window_step,
        retry_after_s: reply.retry_after,
    }
}

fn unexpected_status(reply: &RawReply) -> Error {
    Error::UnexpectedStatus {
        status: reply.status,
        retry_after_s: reply.retry_after,
    }
}

const ENTORHINAL_PRINCIPAL: &str = "reserved:entorhinal";

fn entorhinal_grant_command(key_id: &str, operation: &str) -> String {
    format!(
        "ck auth grant --principal {ENTORHINAL_PRINCIPAL} --selector-kind exact --selector {key_id} --operation {operation}"
    )
}

/// Grants Entorhinal exact `read` and `sign` access to this scope's publisher key,
/// the same pair the `@cortexkit` key `signing:cortexkit-publish:1` has, so `ck
/// packages publish` (which signs through the vault as `reserved:entorhinal`) can
/// publish with it. Returns whether both grants were already in place. `announced` says that the
/// person has read already that the vault may ask.
fn ensure_entorhinal_grants(
    signer: &VaultSigner,
    announced: bool,
    output: Output,
) -> Result<bool, Error> {
    let key_id = signer.credential_id().to_owned();
    let (have_read, have_sign) = existing_entorhinal_grants(signer, &key_id, output)?;
    // We list the vault's grants first and only grant the missing operations, so a
    // rerun with both grants present makes no `grant` calls at all. We do not rely
    // on `ck auth grant` treating a duplicate as success.
    if have_read && have_sign {
        return Ok(true);
    }
    if !announced {
        output.confirm();
    }
    if !have_read {
        grant_entorhinal(signer, &key_id, "read", output)?;
    }
    if !have_sign {
        grant_entorhinal(signer, &key_id, "sign", output)?;
    }
    Ok(false)
}

fn existing_entorhinal_grants(
    signer: &VaultSigner,
    key_id: &str,
    output: Output,
) -> Result<(bool, bool), Error> {
    let command = || "ck auth grants".to_owned();
    let failed = || Error::EntorhinalGrant { command: command() };
    let table = signer
        .grants()
        .map_err(|error| grant_error(error, command(), output))?;
    let granted = |operation| {
        vault_grants::granted(&table, "entorhinal", key_id, operation).ok_or_else(failed)
    };
    Ok((granted("read")?, granted("sign")?))
}

fn grant_entorhinal(
    signer: &VaultSigner,
    key_id: &str,
    operation: &str,
    output: Output,
) -> Result<(), Error> {
    signer
        .grant(ENTORHINAL_PRINCIPAL, operation)
        .map_err(|error| grant_error(error, entorhinal_grant_command(key_id, operation), output))
}

/// Names the command that a person can run by hand, unless `ck auth` itself is missing.
fn grant_error(error: machine::Error, command: String, output: Output) -> Error {
    match error {
        machine::Error::Helper(_) => error.into(),
        machine::Error::VaultDeclined
        | machine::Error::VaultCannotAsk
        | machine::Error::VaultLocked
            if output.is_json() =>
        {
            error.into()
        }
        _ => Error::EntorhinalGrant { command },
    }
}

/// The catalog never takes a former key back, so this computer needs a new one.
fn former_key_text(replaced: bool, scope: &str, org: Option<&str>, key_id: &str) -> String {
    let (reason, consequence) = if replaced {
        (
            "Another computer has replaced this computer's publisher key",
            " The other computer can't publish after that.",
        )
    } else {
        ("This computer's publisher key is no longer valid", "")
    };
    let org = org.map_or_else(String::new, |org| format!(" --org {org}"));
    format!(
        "{reason} for {scope}, so you can't publish from here. To publish from this computer again, run `ck auth remove --id {key_id}`, then `ck account publisher-key --scope {scope}{org}`.{consequence}"
    )
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("This computer isn't signed in to CortexKit.")]
    NotSignedIn,
    #[error(transparent)]
    BrowserSignIn(machine::Error),
    #[error("Publisher key sign-in does not accept a pasted completion code.")]
    PasteUnsupported,
    #[error("The scope already has a publisher key that isn't on this computer. Replacing it ends the other key's publishing access.")]
    OtherKeyExists,
    #[error(transparent)]
    Output(#[from] std::io::Error),
    #[error(transparent)]
    Vault(#[from] machine::Error),
    #[error(transparent)]
    SignIn(#[from] FlowError),
    #[error("Could not let Entorhinal publish with this key. Run `{command}` by hand, then run this command again.")]
    EntorhinalGrant { command: String },
    #[error("Could not reach the catalog. Check the connection and run the command again.")]
    CatalogRequest(#[source] ClientError),
    #[error("{terminal}")]
    CatalogTerminal {
        #[source]
        terminal: TerminalRefusal,
        retry_after_s: Option<u64>,
    },
    #[error("The catalog returned an invalid reply. Run the command again to check the scope.")]
    CatalogReply,
    #[error("The catalog returned an unsafe GitHub authorization URL. Run the command again.")]
    ClaimUrl,
    #[error("The catalog returned HTTP {status}. Run the command again to check the scope.")]
    UnexpectedStatus {
        status: StatusCode,
        retry_after_s: Option<u64>,
    },
    #[error("{}", former_key_text(*.replaced, .scope, .org.as_deref(), .key_id))]
    FormerKey {
        replaced: bool,
        scope: String,
        org: Option<String>,
        key_id: String,
    },
    #[error("The catalog refused the request ({code}). {next_step}")]
    Refused {
        code: &'static str,
        next_step: String,
        window_step: Option<&'static str>,
        retry_after_s: Option<u64>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_strips_one_leading_at_and_uses_the_bare_name() {
        assert_eq!(scope("studio-9").unwrap(), "studio-9");
        assert_eq!(scope("@studio-9").unwrap(), "studio-9");
        assert!(scope("@@studio-9").is_err());
        assert!(scope("@").is_err());
        assert!(scope("@cortexkit").is_err());
    }

    #[test]
    fn decodes_recorded_success_bodies_without_changing_their_bytes() {
        let vectors: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../tests/fixtures/catalog-keys-v1/keys-first.json"
        ))
        .unwrap();
        for (name, fingerprint) in [
            (
                "first-key-personal",
                "b17d864c1a54267fd6051bb6e00c69054f89e4a516fb61b029be9429d0c7d20b",
            ),
            (
                "first-key-org",
                "5ea3213bfa5409987e60e1f1438a4bcee9c8041a5bf6eb75770c4484131b2679",
            ),
        ] {
            let case = vectors["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["name"] == name)
                .unwrap();
            let reply = &case["reply"];
            let raw = RawReply {
                status: StatusCode::from_u16(reply["status"].as_u64().unwrap() as u16).unwrap(),
                retry_after: None,
                body: Zeroizing::new(reply["body"].as_str().unwrap().as_bytes().to_vec()),
            };
            let parsed: KeyReply = decode(&raw, StatusCode::CREATED, None).unwrap();
            let original_request: serde_json::Value =
                serde_json::from_str(case["request"]["body"].as_str().unwrap()).unwrap();
            assert_eq!(parsed.key.public_key, original_request["public_key"]);
            assert_eq!(parsed.key.fingerprint, fingerprint);
        }
    }

    #[test]
    fn decodes_reclaimed_scope_and_recovery_from_account_deletion_recording() {
        let vectors: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../tests/fixtures/account-deletion-v1/catalog.json"
        ))
        .unwrap();
        let raw = |name| {
            let reply = &vectors["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["name"] == name)
                .unwrap_or_else(|| panic!("missing account-deletion catalog sample {name:?}"))
                ["reply"];
            RawReply {
                status: StatusCode::from_u16(reply["status"].as_u64().unwrap() as u16).unwrap(),
                retry_after: None,
                body: Zeroizing::new(reply["body"].as_str().unwrap().as_bytes().to_vec()),
            }
        };

        assert!(matches!(
            decode::<KeyReply>(
                &raw("reclaimed-keys-first-refusal"),
                StatusCode::CREATED,
                None
            ),
            Err(Error::Refused {
                code: "action_not_allowed",
                ..
            })
        ));
        let recovered: KeyReply =
            decode(&raw("reclaimed-keys-recover"), StatusCode::CREATED, None).unwrap();
        assert_eq!(
            recovered.key.public_key,
            "5ce6e98f66d568363fd9caaec922434f3b25f2d206f46b1542a16c1feb1657a8"
        );
        assert_eq!(
            recovered.key.fingerprint,
            "2efa97b273fada15f8b32c862c7453bf84d29122392e42104be72e225e61620d"
        );

        let scope: ScopeReply = decode(&raw("reclaimed-scope"), StatusCode::OK, None).unwrap();
        assert_eq!(
            scope
                .keys
                .iter()
                .map(|key| key.fingerprint.as_str())
                .collect::<Vec<_>>(),
            [
                "92d3e44831c5101ccb3ea2af72a9993d1b0874d3c3dc78a154b06d92df56342c",
                "60844ef7e6bba49e1ce7158562399f7f3a48115d1e4ecf2f901a556065d5cc16",
                recovered.key.fingerprint.as_str(),
            ]
        );
        assert_eq!(scope.keys[2].public_key, recovered.key.public_key);
    }
}
