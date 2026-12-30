use cortexkit_causes::Cause;
use serde_json::{json, Value};

pub type Fact = (&'static str, &'static str, Option<&'static str>);

pub(crate) fn checked(fact: Fact) -> Option<Value> {
    let (code, group, started) = fact;
    let mut cause = Cause::new(code, group);
    if let Some(started) = started {
        cause = cause.with_started(started);
    }
    (cause.group.known() && cause.check().is_ok()).then(|| json!([cause]))
}

/// Adds a checked fact from a producer's allowlist, without changing its event on failure.
pub fn add(event: &mut Value, fact: Option<Fact>) {
    if let Some(causes) = fact.and_then(checked) {
        event["causes"] = causes;
    }
}
