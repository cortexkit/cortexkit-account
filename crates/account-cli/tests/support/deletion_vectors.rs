use std::{collections::BTreeMap, sync::OnceLock};

use serde::Deserialize;
use serde_json::Value;

use super::standin::Step;

pub const ACCOUNT: &str = include_str!("../fixtures/account-deletion-v1/account.json");
pub const CATALOG: &str = include_str!("../fixtures/account-deletion-v1/catalog.json");

#[derive(Deserialize)]
struct Recording {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
pub struct Case {
    name: String,
    pub request: Request,
    pub reply: Reply,
}

#[derive(Deserialize)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub body: Option<String>,
}

#[derive(Deserialize)]
pub struct Reply {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl Case {
    pub fn step(&'static self) -> Step {
        self.reply.apply(Step::new(
            &self.request.method,
            &self.request.path,
            Value::Null,
        ))
    }
}

impl Reply {
    pub fn apply(&self, step: Step) -> Step {
        let step = step.status(self.status).raw_reply(&self.body);
        self.headers
            .iter()
            .fold(step, |step, (name, value)| step.header(name, value))
    }
}

fn case(recording: &'static OnceLock<Recording>, raw: &str, name: &str) -> &'static Case {
    recording
        .get_or_init(|| serde_json::from_str(raw).expect("valid account-deletion recording"))
        .cases
        .iter()
        .find(|case| case.name == name)
        .unwrap_or_else(|| panic!("missing account-deletion sample {name:?}"))
}

pub fn account(name: &str) -> &'static Case {
    static RECORDING: OnceLock<Recording> = OnceLock::new();
    case(&RECORDING, ACCOUNT, name)
}

pub fn catalog(name: &str) -> &'static Case {
    static RECORDING: OnceLock<Recording> = OnceLock::new();
    case(&RECORDING, CATALOG, name)
}
