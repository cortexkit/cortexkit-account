use reqwest::Url;
use serde_json::{json, Value};
use std::io;

pub(crate) fn write(value: &Value) -> io::Result<()> {
    cortexkit_cli_output::write_all(format!("{value}\n").as_bytes())
}

pub(crate) fn link(url: &Url) -> Value {
    json!({"event": "link", "url": url.as_str(), "sensitive": true})
}
