use cortexkit_causes::{CauseList, Causes};
use serde_json::{json, Value};
use std::sync::OnceLock;

pub fn with_cause(mut event: Value, code: &str, group: &str, started: &str) -> Value {
    event["causes"] = json!([{"code": code, "group": group, "started": started}]);
    event
}

pub fn assert_declared(event: &Value) {
    if let Some(raw) = event.get("causes") {
        static LIST: OnceLock<CauseList> = OnceLock::new();
        let list = LIST.get_or_init(|| {
            CauseList::parse(include_bytes!("../../../../causes-account.json")).unwrap()
        });
        let parsed = Causes::from_object(event).unwrap();
        assert_eq!(parsed.len(), 1, "{event}");
        let cause = parsed.first();
        assert_eq!(json!([cause]), *raw, "{event}");
        cause.check().unwrap();
        list.allows(cause).unwrap();
    }
}
