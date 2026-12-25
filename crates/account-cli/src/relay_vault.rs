use std::time::Duration;

use crate::{
    helper::Helper,
    helper_io::{run_bounded, RunError},
    relay::Error,
    relay_secret::Secret,
};

const VAULT_FAILED: &str = "ck-auth could not complete the vault operation.";

pub(crate) struct Vault<'a> {
    pub helper: &'a Helper,
    pub deadline: Option<std::time::Instant>,
}

impl Vault<'_> {
    pub fn command(&self, args: &[&str], secret: Option<&Secret>) -> Result<String, Error> {
        let mut command = self.helper.command()?;
        command.args(args);
        let (status, stdout) = run_bounded(
            command,
            secret.map(|secret| secret.0.as_bytes()),
            Duration::from_secs(120),
            self.deadline,
        )
        .map_err(|error| match error {
            RunError::Spawn => Error::AuthUnavailable,
            RunError::Input => Error::Payload,
            _ => Error::Vault {
                message: VAULT_FAILED.into(),
            },
        })?;
        if !status.success() {
            return Err(Error::Vault {
                message: VAULT_FAILED.into(),
            });
        }
        // Only inventory commands return text.
        match args.first().copied() {
            Some("list") => std::str::from_utf8(&stdout)
                .map(str::to_owned)
                .map_err(|_| unrecognizable()),
            Some("grants") => Ok(String::from_utf8_lossy(&stdout).into_owned()),
            _ => Ok(String::new()),
        }
    }

    pub fn put(&self, id: &str, secret: &Secret, replace: bool) -> Result<(), Error> {
        let mut args = vec!["put", "--id", id, "--kind", "opaque", "--payload-file", "-"];
        if replace {
            args.push("--replace");
        }
        self.command(&args, Some(secret))?;
        Ok(())
    }

    pub fn grant(&self, verb: &str, id: &str) -> Result<(), Error> {
        self.command(
            &[
                verb,
                "--principal",
                "reserved:plexus",
                "--selector-kind",
                "exact",
                "--selector",
                id,
                "--operation",
                "read",
            ],
            None,
        )?;
        Ok(())
    }
}

impl Vault<'_> {
    pub fn inventory(&self) -> Result<Vec<String>, Error> {
        parse_inventory(&self.command(&["list", "--json"], None)?)
    }

    pub fn present(&self, id: &str) -> Result<bool, Error> {
        Ok(self.inventory()?.iter().any(|entry| entry == id))
    }

    pub fn granted(&self, id: &str) -> Result<bool, Error> {
        parse_grants(&self.command(&["grants"], None)?, id)
    }
}

fn unrecognizable() -> Error {
    Error::Vault {
        message: "Could not understand ck-auth inventory. Update ck-auth and try again.".into(),
    }
}

fn parse_inventory(text: &str) -> Result<Vec<String>, Error> {
    let inventory: serde_json::Value = serde_json::from_str(text).map_err(|_| unrecognizable())?;
    if inventory["v"].as_u64() != Some(1) {
        return Err(unrecognizable());
    }
    inventory["credentials"]
        .as_array()
        .ok_or_else(unrecognizable)?
        .iter()
        .map(|entry| {
            let id = entry["id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .ok_or_else(unrecognizable)?;
            // An existing credential occupies its ID in every state, also in one that a
            // newer vault adds.
            match entry["state"].as_str() {
                Some(_) => Ok(id.to_owned()),
                None => Err(unrecognizable()),
            }
        })
        .collect()
}

fn parse_grants(text: &str, id: &str) -> Result<bool, Error> {
    if text.trim() == "no grants" {
        return Ok(false);
    }
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    if lines
        .next()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        != Some(vec![
            "KIND",
            "PRINCIPAL",
            "SELECTOR",
            "KIND",
            "SELECTOR",
            "OP",
            "REACHES",
            "GRANTED",
        ])
    {
        return Err(unrecognizable());
    }
    let mut found = false;
    for line in lines {
        let fields: Vec<_> = line.split_whitespace().collect();
        // Other modules' grants aren't read here, so a kind of row this version doesn't
        // know (REACHES has already grown words such as `token`) can't hide this one.
        if fields.get(..5) != Some(&["reserved", "plexus", "exact", id, "read"][..]) {
            continue;
        }
        if fields.len() != 8
            || fields[5].parse::<u64>().is_err()
            || !valid_granted(fields[6], fields[7])
        {
            return Err(unrecognizable());
        }
        found = true;
    }
    Ok(found)
}

fn valid_granted(date: &str, time: &str) -> bool {
    let wire = format!("{date}T{time}.000Z");
    serde_json::from_value::<crate::relay_wire::Timestamp>(serde_json::Value::String(wire)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str =
        "KIND      PRINCIPAL  SELECTOR KIND  SELECTOR      OP    REACHES  GRANTED\n";

    #[test]
    fn grants_match_exact_read_only_not_category() {
        let category = format!("{HEADER}reserved  plexus     category       relay:github  read        1  1970-01-01 00:00:00\n");
        assert!(!parse_grants(&category, "relay:github").unwrap());
        let exact = format!("{category}reserved  plexus     exact          relay:github  read        1  1970-01-01 00:00:00\n");
        assert!(parse_grants(&exact, "relay:github").unwrap());
        assert!(!parse_grants("no grants\n", "relay:github").unwrap());
        // Other modules' rows must not make the table unreadable, whatever they hold. The
        // first `token` and the first `account` in REACHES each did.
        let others = "reserved  sample  audience  cortexkit-runners  account_token  token  2026-10-19 15:20:33\n\
             reserved  sample  audience  cortexkit-account  account_identity  account  2026-12-17 09:59:04\n\
             reserved  sample  a future kind of row\n";
        assert!(parse_grants(&format!("{exact}{others}"), "relay:github").unwrap());
        assert!(!parse_grants(&format!("{HEADER}{others}"), "relay:github").unwrap());
        for row in [
            "reserved plexus exact relay:github read 1 1970-01-01",
            "reserved plexus exact relay:github read 1 1970-02-30 00:00:00",
            "reserved plexus exact relay:github read many 1970-01-01 00:00:00",
        ] {
            assert!(parse_grants(&format!("{HEADER}{row}"), "relay:github").is_err());
        }
    }

    #[test]
    fn inventory_reads_credentials_with_plan_start_dates() {
        let text = r#"{
            "v": 1,
            "credentials": [{
                "id": "antigravity:google:example",
                "state": "active",
                "record_version": 402,
                "categories": ["antigravity-native", "llm-provider"],
                "provider": "google",
                "plan_tier": "sample-tier",
                "plan_tier_since_ms": 1735689600000,
                "creator": "reserved:cerebellum"
            }],
            "future_member": {"value": true}
        }"#;
        assert_eq!(
            parse_inventory(text).unwrap(),
            ["antigravity:google:example"]
        );
    }

    #[test]
    fn inventory_includes_ids_in_every_listed_state() {
        let text = r#"{"v":1,"credentials":[
            {"id":"relay:github","state":"active"},
            {"id":"relay:github-other","state":"needs_reauth"},
            {"id":"retired-id","state":"retired"},
            {"id":"corrupt-id","state":"corrupt"},
            {"id":"later-id","state":"a_state_of_a_later_vault"}
        ]}"#;
        let ids = parse_inventory(text).unwrap();
        assert_eq!(
            ids,
            [
                "relay:github",
                "relay:github-other",
                "retired-id",
                "corrupt-id",
                "later-id"
            ]
        );
        assert!(!ids.iter().any(|id| id == "relay:git"));
        assert!(parse_inventory(r#"{"v":1,"credentials":[]}"#)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn inventory_refuses_malformed_or_unsupported_replies() {
        for text in [
            r#"{"v":1,"credentials":["#,
            r#"{"v":2,"credentials":[]}"#,
            r#"{"v":"1","credentials":[]}"#,
            r#"{"credentials":[]}"#,
            r#"{"v":1}"#,
            r#"{"v":1,"credentials":{}}"#,
            r#"{"v":1,"credentials":[["relay:github","active"]]}"#,
            r#"{"v":1,"credentials":[{"state":"active"}]}"#,
            r#"{"v":1,"credentials":[{"id":7,"state":"active"}]}"#,
            r#"{"v":1,"credentials":[{"id":"","state":"active"}]}"#,
            r#"{"v":1,"credentials":[{"id":"relay:github"}]}"#,
            r#"{"v":1,"credentials":[{"id":"relay:github","state":null}]}"#,
        ] {
            let error = parse_inventory(text).unwrap_err();
            assert_eq!(
                error.to_string(),
                "Could not understand ck-auth inventory. Update ck-auth and try again.",
                "{text}"
            );
        }
    }
}
