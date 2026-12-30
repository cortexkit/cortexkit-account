//! The identity from a completion challenge, and consent to enroll with that identity.
use crate::{
    connected_devices::{EnrollmentQuestion, SharedPermissions},
    flow::LoginMethod,
    machine::{ulid, Error},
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
    pub(crate) fn method(&self) -> LoginMethod {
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
    pub previous_account: Option<&'a str>,
    pub expected_method: Option<LoginMethod>,
    /// The account Connected Devices on this computer is in, if only the vault key is
    /// being added there. The sign-in must be for the same account.
    pub connected_devices_account: Option<&'a str>,
    /// Only explicit paired logins can delegate the account question to Connected Devices.
    pub shared_permissions: Option<&'a SharedPermissions<'a>>,
}

impl<C: Confirmer> Confirmation<'_, C> {
    pub(crate) async fn confirm(&self, identity: &Identity) -> Result<(), Error> {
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
        if self
            .connected_devices_account
            .is_some_and(|account| account != identity.account)
        {
            return Err(Error::ConnectedDevicesElsewhere);
        }
        if self.expected_account.is_some() {
            return Ok(());
        }
        if !self.confirmer.interactive() {
            return Err(Error::NeedsAccount);
        }
        // Loopback is shared by all local users: receiving the browser hand-back
        // does not prove that the computer's owner signed into the intended account.
        // Show the sign-in identity before either question, and require an answer
        // before signing the completion even if Connected Devices asks instead.
        if let Some(permissions) = self.shared_permissions {
            match permissions.enrollment_question(&identity.account).await? {
                EnrollmentQuestion::AskHere => {}
                EnrollmentQuestion::ConnectedDevicesAsks => {
                    permissions.confirm_delegated(&identity.account).await?;
                    return Ok(());
                }
                EnrollmentQuestion::AlreadyConfirmed => return Ok(()),
            }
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
