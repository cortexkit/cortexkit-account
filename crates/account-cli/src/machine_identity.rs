//! The identity from a completion challenge, and consent to enroll with that identity.
use crate::{
    connected_devices::{EnrollmentQuestion, SharedPermissions},
    flow::LoginMethod,
    machine::{ulid, Error},
    machine_listener::OpenedOnce,
};
use serde::Deserialize;
use std::io::{IsTerminal, Write};

#[derive(Debug)]
enum SignedInAs {
    Github(String),
    Email(String),
    Apple(Option<String>),
    Google(Option<String>),
    Passkey,
}

#[derive(Debug)]
pub struct Identity {
    pub account: String,
    signed_in_as: SignedInAs,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentityFields {
    method: String,
    #[serde(deserialize_with = "nullable_string")]
    email: Option<String>,
    #[serde(deserialize_with = "nullable_string")]
    github_login: Option<String>,
}

fn nullable_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}

impl Identity {
    pub fn method(&self) -> LoginMethod {
        match self.signed_in_as {
            SignedInAs::Github(_) => LoginMethod::Github,
            SignedInAs::Email(_) => LoginMethod::Email,
            SignedInAs::Apple(_) => LoginMethod::Apple,
            SignedInAs::Google(_) => LoginMethod::Google,
            SignedInAs::Passkey => LoginMethod::Passkey,
        }
    }

    #[cfg(feature = "test-seam")]
    pub(crate) fn decode(payload: &serde_json::Value) -> Result<Self, Error> {
        let account = payload["account"].as_str().ok_or(Error::Invalid)?;
        let fields = IdentityFields::deserialize(&payload["signed_in_as"])
            .map_err(|_| Error::InvalidIdentity)?;
        Self::from_fields(account.into(), fields)
    }

    pub(crate) fn from_fields(account: String, fields: IdentityFields) -> Result<Self, Error> {
        ulid(&account)?;
        let IdentityFields {
            method,
            email,
            github_login: login,
        } = fields;
        // Provider display names are not account identifiers. Use only the login or
        // address recorded by the sign-in callback, or the account id when neither exists.
        let signed_in_as = match method.as_str() {
            "github" if email.is_none() => {
                let login = login.ok_or(Error::InvalidIdentity)?;
                if !(1..=39).contains(&login.len())
                    || !login
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    || login.starts_with('-')
                    || login.ends_with('-')
                    || login.contains("--")
                {
                    return Err(Error::InvalidIdentity);
                }
                SignedInAs::Github(login)
            }
            "email" if login.is_none() => {
                SignedInAs::Email(validated_email(email.ok_or(Error::InvalidIdentity)?)?)
            }
            "apple" if login.is_none() => {
                SignedInAs::Apple(email.map(validated_email).transpose()?)
            }
            "google" if login.is_none() => {
                SignedInAs::Google(email.map(validated_email).transpose()?)
            }
            "passkey" if email.is_none() && login.is_none() => SignedInAs::Passkey,
            _ => return Err(Error::InvalidIdentity),
        };
        Ok(Self {
            account,
            signed_in_as,
        })
    }

    pub fn display_line(&self) -> String {
        match &self.signed_in_as {
            SignedInAs::Github(login) => {
                format!("This sign-in used GitHub as @{}.", escaped(login))
            }
            SignedInAs::Email(email) => {
                format!("This sign-in used the email address {}.", escaped(email))
            }
            SignedInAs::Apple(Some(email)) => {
                let relay = if email.split_once('@').is_some_and(|(_, domain)| {
                    domain.eq_ignore_ascii_case("privaterelay.appleid.com")
                }) {
                    " (Apple private relay address)"
                } else {
                    ""
                };
                format!("This sign-in used Apple as {}{relay}.", escaped(email))
            }
            SignedInAs::Apple(None) => {
                format!("This sign-in used Apple (account {}).", self.account)
            }
            SignedInAs::Google(Some(email)) => {
                format!("This sign-in used Google as {}.", escaped(email))
            }
            SignedInAs::Google(None) => {
                format!("This sign-in used Google (account {}).", self.account)
            }
            SignedInAs::Passkey => {
                format!("This sign-in used a passkey (account {}).", self.account)
            }
        }
    }

    /// Said in place of the question whether this computer joins the account.
    pub fn joins_line(&self) -> String {
        match self.shown_name() {
            Some(name) => format!("This computer joins {name}'s account."),
            None => format!("This computer joins account {}.", self.account),
        }
    }

    /// What a person knows this account by, ready to be shown, if the sign-in told anything.
    pub fn shown_name(&self) -> Option<String> {
        match &self.signed_in_as {
            SignedInAs::Github(login) => Some(format!("@{}", escaped(login))),
            SignedInAs::Email(email)
            | SignedInAs::Apple(Some(email))
            | SignedInAs::Google(Some(email)) => Some(escaped(email)),
            SignedInAs::Passkey | SignedInAs::Apple(None) | SignedInAs::Google(None) => None,
        }
    }

    fn account_value(&self) -> &str {
        match &self.signed_in_as {
            SignedInAs::Github(login) => login,
            SignedInAs::Email(email)
            | SignedInAs::Apple(Some(email))
            | SignedInAs::Google(Some(email)) => email,
            SignedInAs::Passkey | SignedInAs::Apple(None) | SignedInAs::Google(None) => {
                &self.account
            }
        }
    }

    fn matches(&self, expected: &str) -> bool {
        if self.account == expected {
            return true;
        }
        match &self.signed_in_as {
            SignedInAs::Github(login) => {
                login.eq_ignore_ascii_case(expected.strip_prefix('@').unwrap_or(expected))
            }
            SignedInAs::Email(email)
            | SignedInAs::Apple(Some(email))
            | SignedInAs::Google(Some(email)) => email.eq_ignore_ascii_case(expected),
            SignedInAs::Passkey | SignedInAs::Apple(None) | SignedInAs::Google(None) => false,
        }
    }
}

/// Saved state has the immutable account ID. It cannot confirm who owns a GitHub
/// username or email address now, so those selectors require a fresh sign-in.
pub fn require_saved_account(expected: Option<&str>, account: &str) -> Result<(), Error> {
    match expected {
        None => Ok(()),
        Some(expected) if expected == account => Ok(()),
        Some(expected) if ulid(expected).is_ok() => Err(Error::AccountMismatch {
            expected: expected.into(),
            actual: account.into(),
        }),
        Some(_) => Err(Error::UnprovenAccount),
    }
}

fn validated_email(email: String) -> Result<String, Error> {
    let (local, domain) = email.split_once('@').ok_or(Error::InvalidIdentity)?;
    if email.len() > 254 || local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(Error::InvalidIdentity);
    }
    Ok(email)
}

fn escaped(text: &str) -> String {
    crate::display::text(text, 254)
}

/// Tests supply the terminal and answer without a real person or timing assumptions.
pub trait Confirmer {
    fn interactive(&self) -> bool;
    fn show(&self, line: &str) -> Result<(), Error>;
    fn prompt(&self, question: &str) -> Result<String, Error>;
    /// The computer joins this account, and nobody is asked.
    fn joins(&self, identity: &Identity) -> Result<(), Error> {
        self.show(&identity.joins_line())
    }
}

pub struct LiveConfirmer;

impl Confirmer for LiveConfirmer {
    fn interactive(&self) -> bool {
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
    }
    fn show(&self, line: &str) -> Result<(), Error> {
        writeln!(std::io::stdout().lock(), "{line}")?;
        Ok(())
    }
    fn prompt(&self, question: &str) -> Result<String, Error> {
        crate::flow::prompt(question).map_err(Error::Flow)
    }
}

pub struct Confirmation<'a, C> {
    pub confirmer: &'a C,
    pub expected_account: Option<&'a str>,
    /// The account that this computer was in.
    pub previous_account: Option<&'a str>,
    /// The account in this computer's saved record. It can also be one that this computer only
    /// asked to join, so it is a reason for the question, but isn't called its former account.
    pub recorded_account: Option<&'a str>,
    pub expected_method: Option<LoginMethod>,
    /// The account Connected Devices on this computer is in, if only the vault key is
    /// being added there. The sign-in must be for the same account.
    pub connected_devices_account: Option<&'a str>,
    /// Set only when Connected Devices joins too: it can then ask the account question.
    pub shared_permissions: Option<&'a SharedPermissions<'a>>,
    /// An app opens the browser and shows the account, so this program asks nothing. What a
    /// question would be needed for is refused instead.
    pub for_app: bool,
}

impl<C: Confirmer> Confirmation<'_, C> {
    /// `opened_once` is the proof that nobody but the browser of this sign-in could finish it.
    /// Another user of this computer who takes the link signs in to his own account, and this
    /// computer would join him. So without the proof, somebody has to say yes to the account.
    pub(crate) async fn confirm(
        &self,
        identity: &Identity,
        opened_once: Option<&OpenedOnce>,
    ) -> Result<(), Error> {
        if self.for_app && opened_once.is_none() {
            return Err(Error::JoinNotConfirmed);
        }
        if self
            .expected_method
            .is_some_and(|method| method != identity.method())
        {
            return Err(Error::InvalidIdentity);
        }
        self.confirmer.show(&identity.display_line())?;
        if let Some(old) = self.previous_account.filter(|old| *old != identity.account) {
            ulid(old)?;
            self.confirmer
                .show(&format!("This computer was previously in account {old}."))?;
        }
        if let Some(expected) = self.expected_account {
            if !identity.matches(expected) {
                return Err(Error::AccountMismatch {
                    expected: escaped(expected),
                    actual: escaped(identity.account_value()),
                });
            }
        }
        if let Some(account) = self
            .connected_devices_account
            .filter(|account| *account != identity.account)
        {
            return Err(if self.for_app {
                Error::InOtherAccount {
                    account: account.into(),
                }
            } else {
                Error::ConnectedDevicesElsewhere
            });
        }
        if self.for_app {
            return self.confirmer.joins(identity);
        }
        if self.expected_account.is_some() {
            return Ok(());
        }
        if !self.confirmer.interactive() {
            return Err(Error::NeedsAccount);
        }
        // Show the sign-in identity before either question, and require an answer
        // before signing the completion even if Connected Devices asks instead.
        if let Some(permissions) = self.shared_permissions {
            match permissions.enrollment_question(&identity.account).await? {
                EnrollmentQuestion::AskHere => {}
                EnrollmentQuestion::ConnectedDevicesAsks => {
                    permissions
                        .confirm_delegated(&identity.account, false)
                        .await?;
                    return Ok(());
                }
                EnrollmentQuestion::AlreadyConfirmed => return Ok(()),
            }
        }
        // A changed account is never only told.
        let other_account = [self.previous_account, self.recorded_account]
            .into_iter()
            .flatten()
            .any(|account| account != identity.account);
        if opened_once.is_some() && !other_account {
            return self.confirmer.joins(identity);
        }
        let answer = self
            .confirmer
            .prompt("Join this computer to this account? [y/N] ")?;
        if !matches!(answer.trim(), "y" | "Y" | "yes" | "YES" | "Yes") {
            return Err(Error::JoinDeclined);
        }
        Ok(())
    }
}
