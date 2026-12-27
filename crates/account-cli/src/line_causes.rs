use cortexkit_causes::Cause;
use serde_json::{json, Value};

pub(crate) type Fact = (&'static str, &'static str, &'static str);

/// Adds a checked fact from a producer's allowlist, without changing its event on failure.
pub(crate) fn add(event: &mut Value, fact: Option<Fact>) {
    if let Some((code, group, started)) = fact {
        let cause = Cause::new(code, group).with_started(started);
        if cause.group.known() && cause.check().is_ok() {
            event["causes"] = json!([cause]);
        }
    }
}
