use super::*;
use crate::relay_vault::{KeyReason, RelayKey, RelayKeyState};

pub(super) fn has_own_key(key: &RelayKey, remote: &RemoteStatus, parent: &str) -> bool {
    let RelayKeyState::Own { credential_id } = &key.state else {
        return false;
    };
    remote.credentials.iter().any(|credential| {
        &credential.id == credential_id && credential.parent_key_id.as_deref() == Some(parent)
    })
}

pub(super) fn disconnect_outcome(
    source: Source,
    remote: &RemoteStatus,
    switched_off: bool,
    old_connection: Option<OldConnection>,
) -> DisconnectOutcome {
    let message = match (source, switched_off) {
        (Source::Github, true) => "Disconnected. None of your computers gets GitHub events any more. The GitHub App is still installed, so GitHub goes on sending its events to CortexKit until you uninstall it in your GitHub settings.",
        (Source::GithubApps, true) => "Disconnected GitHub Apps. None of your computers gets events from them any more. GitHub goes on sending their events to CortexKit until you uninstall the apps there.",
        (Source::Github, false) => "Disconnected. This computer gets no GitHub events any more, and neither do the computers that share their keys with it. The GitHub App is still installed, so GitHub goes on sending its events to CortexKit until you uninstall it in your GitHub settings.",
        (Source::GithubApps, false) => "Disconnected GitHub Apps. This computer and the computers that share their keys with it get no events from them any more. GitHub goes on sending their events to CortexKit until you uninstall the apps there.",
    };
    let mut installations = remote.installations.clone();
    for installation in &mut installations {
        installation.account_login = wire::display_text(&installation.account_login);
    }
    DisconnectOutcome {
        source: source.as_str().into(),
        message: message.into(),
        state: StatusState::NotConnected,
        installations,
        old_connection,
    }
}

fn key_problem(state: &RelayKeyState) -> &'static str {
    if matches!(state, RelayKeyState::Off) {
        return "GitHub events are switched off for your computers.";
    }
    match state.reason() {
        Some(KeyReason::NoAccount) => {
            "The Credential Vault has no CortexKit account for this computer."
        }
        Some(KeyReason::NotDeclared) => {
            "Service Connections isn't set up to use this computer's own key for GitHub events."
        }
        Some(KeyReason::NotConnected) => {
            "The Credential Vault did not find a connected GitHub App for this source."
        }
        Some(KeyReason::Limit) => "Your account has reached its limit of keys for GitHub events.",
        Some(KeyReason::Unreachable) => {
            "The Credential Vault could not reach the service to set up this computer's key for GitHub events."
        }
        Some(KeyReason::Refused) => "The service refused this computer's key for GitHub events.",
        Some(KeyReason::Waiting) => {
            "The Credential Vault is still setting up this computer's key for GitHub events."
        }
        _ => "The Credential Vault did not confirm this computer's key for GitHub events.",
    }
}

fn setup_error(problem: &str, source: Source, options: ConnectOptions, authorized: bool) -> Error {
    let rotate = if options.rotate { " --rotate" } else { "" };
    let repositories = if options.add_repositories {
        " --add-repositories"
    } else {
        ""
    };
    let resume = if authorized {
        " Your GitHub authorization is saved."
    } else {
        ""
    };
    Error::Vault {
        message: format!(
            "{problem}{resume} Run `{}{rotate}{repositories}` again to continue.",
            source.connect_command()
        ),
    }
}

impl Relay {
    pub(super) async fn switch(
        &self,
        source: Source,
        jwt: &Secret,
        off: bool,
    ) -> Result<bool, Error> {
        let verb = if off { "disconnect" } else { "reconnect" };
        wire::switch(
            &self.client,
            jwt,
            &format!("/v1/relay/{source}/{verb}", source = source.as_str()),
            off,
        )
        .await
    }

    pub(super) async fn reconnect_if_off(
        &self,
        source: Source,
        jwt: &Secret,
        remote: &RemoteStatus,
    ) -> Result<(), Error> {
        if remote.disconnected && !self.switch(source, jwt, false).await? {
            return Err(Error::Transport);
        }
        Ok(())
    }

    pub(super) async fn disconnect_own(
        &self,
        source: Source,
        jwt: &Secret,
        switched_off: bool,
        probe: Result<Option<RelayKey>, Error>,
    ) -> Result<DisconnectOutcome, Error> {
        if !switched_off {
            return Err(Error::DisconnectUnavailable {
                label: source.label(),
            });
        }
        // From here on, GitHub is disconnected, and every failure has to say so.
        let result = probe.and_then(|_| self.vault().relay_key(source, RelayKeyCommand::Ensure));
        if !matches!(
            result,
            Ok(Some(RelayKey {
                state: RelayKeyState::Off,
                ..
            }))
        ) {
            let problem = match result {
                Ok(Some(key)) => key_problem(&key.state).to_owned(),
                Ok(None) => {
                    "Service Connections isn't set up to use this computer's own key for GitHub events.".into()
                }
                Err(error) => error.to_string(),
            };
            return Err(Error::Vault {
                message: format!("{} is disconnected, but the Credential Vault did not confirm it. {problem} Run `ck account relay disconnect {}` again to retry.", source.label(), source.as_str()),
            });
        }
        let remote = self.remote(source, jwt).await?;
        Ok(disconnect_outcome(source, &remote, true, None))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn authorize_connection(
        &self,
        source: Source,
        jwt: &Secret,
        state: &mut State,
        remote: &RemoteStatus,
        options: ConnectOptions,
        working: bool,
        progress: &mut impl FnMut(Progress),
        notice: impl FnOnce(&str) -> bool,
    ) -> Result<(Vec<Installation>, bool), Error> {
        let mut installations = remote.installations.clone();
        let has_installations = !installations.is_empty();
        let saved_attempt = state
            .sources
            .get(source.as_str())
            .is_some_and(|s| s.attempt.is_some());
        // Replacing or repairing a local credential must not wait for an old browser tab.
        let authorize = source == Source::Github
            && (!has_installations
                || options.add_repositories
                || (saved_attempt && (options.restart || working)));
        if !authorize {
            return Ok((installations, false));
        }
        let Some(result) = self
            .authorize(jwt, state, options, has_installations, progress, notice)
            .await?
        else {
            return Ok((installations, false));
        };
        // A completed authorization can update several installations.
        for linked in result
            .checked_installations()
            .ok_or(Error::InvalidResponse)?
        {
            if !public_login(&linked.account_login, jwt) {
                return Err(Error::InvalidResponse);
            }
            installations.retain(|i| i.installation_id != linked.installation_id);
            installations.push(linked);
        }
        installations.sort_by_key(|i| i.installation_id);
        Ok((installations, true))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn connect_own(
        &self,
        source: Source,
        jwt: &Secret,
        cleanup: &CleanupContext<'_>,
        state: &mut State,
        options: ConnectOptions,
        probe: Result<Option<RelayKey>, Error>,
        progress: &mut impl FnMut(Progress),
        notice: impl FnOnce(&str) -> bool,
    ) -> Result<ConnectOutcome, Error> {
        let rotate = options.rotate || options.saved == SavedConnection::Refused;
        let working = probe.as_ref().is_ok_and(|key| {
            key.as_ref()
                .is_some_and(|key| has_own_key(key, cleanup.remote, cleanup.current_key_id))
        });
        let already_authorized = !options.restart
            && !cleanup.remote.installations.is_empty()
            && state
                .sources
                .get(source.as_str())
                .and_then(|record| record.attempt.as_ref())
                .is_some_and(|attempt| attempt.authorized);
        let (installations, authorized) = if already_authorized {
            (cleanup.remote.installations.clone(), true)
        } else {
            self.authorize_connection(
                source,
                jwt,
                state,
                cleanup.remote,
                options,
                working && !rotate,
                progress,
                notice,
            )
            .await?
        };
        // Keep the completed attempt until local setup succeeds. If the relay already shows
        // its installations on retry, we don't need to wait for GitHub again.
        if authorized && !already_authorized {
            if let Some(attempt) = state
                .sources
                .get_mut(source.as_str())
                .and_then(|record| record.attempt.as_mut())
            {
                attempt.authorized = true;
                self.save(state)?;
            }
        }
        let problem = |problem: &str| setup_error(problem, source, options, authorized);
        let before = probe
            .map_err(|error| problem(&error.to_string()))?
            .ok_or(Error::State)?;
        self.reconnect_if_off(source, jwt, cleanup.remote).await?;

        self.protect_own_key(source, state, &before, cleanup)?;
        self.reconcile(source, jwt, state, cleanup, false).await?;
        let saving = rotate || !working;
        if saving {
            say(
                progress,
                "Saving this machine's relay credential in the vault...",
            );
            progress(Progress::Saving);
        }
        let command = if rotate {
            RelayKeyCommand::Replace
        } else {
            RelayKeyCommand::Ensure
        };
        let after = self
            .vault()
            .relay_key(source, command)
            .map_err(|error| problem(&error.to_string()))?
            .ok_or_else(|| {
                problem("Service Connections isn't set up to use this computer's own key for GitHub events.")
            })?;
        if !matches!(after.state, RelayKeyState::Own { .. }) {
            return Err(problem(key_problem(&after.state)));
        }
        self.protect_own_key(source, state, &after, cleanup)?;

        let shared_mint = if rotate {
            after.shared && recorded_shared_key(source, state, cleanup)
        } else if !after.shared {
            // Read after ensure so the decision includes keys brought up while the vault worked.
            let other_keys = self.active_other_keys(cleanup.current_key_id).await;
            if other_keys.is_empty() {
                false
            } else {
                let snapshot = self.remote(source, jwt).await?;
                other_keys.iter().any(|key_id| {
                    !snapshot
                        .credentials
                        .iter()
                        .any(|c| c.parent_key_id.as_ref() == Some(key_id))
                })
            }
        } else {
            false
        };
        let mut left_elsewhere = Vec::new();
        let mut granted = false;
        if shared_mint {
            if !saving {
                say(
                    progress,
                    "Saving this machine's relay credential in the vault...",
                );
                progress(Progress::Saving);
            }
            let vault_id = source.vault_id();
            let readable = self.vault().readable(&vault_id)?;
            left_elsewhere = self
                .mint_store(source, jwt, cleanup, state, after.shared)
                .await?;
            if !readable {
                say(
                    progress,
                    "Granting Plexus read access to the relay credential...",
                );
                self.vault().grant("grant", &vault_id)?;
                granted = true;
            }
        } else if after.shared && recorded_shared_key(source, state, cleanup) {
            // A previous run may have stored the shared key but stopped before granting access.
            let vault_id = source.vault_id();
            if !self.vault().readable(&vault_id)? {
                say(
                    progress,
                    "Granting Plexus read access to the relay credential...",
                );
                self.vault().grant("grant", &vault_id)?;
                granted = true;
            }
        }
        if let Some(record) = state.sources.get_mut(source.as_str()) {
            if authorized {
                record.attempt = None;
            }
            for id in &left_elsewhere {
                record.forget(id);
            }
            self.save(state)?;
        }
        let connection =
            if saving || authorized || cleanup.remote.disconnected || shared_mint || granted {
                ConnectionState::Connected
            } else {
                ConnectionState::AlreadyConnected
            };
        let mut outcome = connect_outcome(source.as_str(), installations, connection)?;
        outcome.old_connection =
            (!left_elsewhere.is_empty()).then_some(OldConnection::InAnotherAccount);
        Ok(outcome)
    }

    fn protect_own_key(
        &self,
        source: Source,
        state: &mut State,
        key: &RelayKey,
        cleanup: &CleanupContext<'_>,
    ) -> Result<(), Error> {
        let RelayKeyState::Own { credential_id } = &key.state else {
            return Ok(());
        };
        let Some(record) = state.sources.get_mut(source.as_str()) else {
            return Ok(());
        };
        if let Some(pending) = &record.pending_mint {
            if pending_child(pending, cleanup)?.is_some_and(|child| &child.id == credential_id) {
                return Err(Error::State);
            }
        }
        // An older CLI may have adopted any child it saw under this machine key.
        if record.ids.contains(credential_id) || record.current.as_ref() == Some(credential_id) {
            record.forget(credential_id);
            self.save(state)?;
        }
        Ok(())
    }

    async fn active_other_keys(&self, current_key_id: &str) -> Vec<String> {
        let Ok(keys) = self.machine_keys().await else {
            return Vec::new();
        };
        // A list without this computer doesn't prove anything about this account.
        let active = |key: &&crate::status::MachineKey| key.revoked_at_ms.is_none();
        if !keys
            .keys
            .iter()
            .filter(active)
            .any(|key| key.key_id == current_key_id)
        {
            return Vec::new();
        }
        keys.keys
            .iter()
            .filter(active)
            .filter(|key| key.key_id != current_key_id)
            .map(|key| key.key_id.clone())
            .collect()
    }
}

fn recorded_shared_key(source: Source, state: &State, cleanup: &CleanupContext<'_>) -> bool {
    let Some(id) = state
        .sources
        .get(source.as_str())
        .and_then(|record| record.current.as_ref())
    else {
        return false;
    };
    cleanup.remote.credentials.iter().any(|credential| {
        &credential.id == id
            && credential
                .parent_key_id
                .as_deref()
                .is_none_or(|parent| parent == cleanup.current_key_id)
    })
}
