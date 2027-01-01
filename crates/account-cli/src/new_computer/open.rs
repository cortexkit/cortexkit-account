//! Whether a new computer may show a code at all. It's in no account yet, so the account service
//! can't refuse the code of somebody whose account doesn't have this way: they would learn it only
//! after scanning. So an app asks before it offers the code.

use std::time::Duration;

use reqwest::Method;
use serde::Deserialize;

use crate::pair_login::{Rendezvous, RENDEZVOUS_ORIGIN};

/// An app waits for this before it can show its first page.
const ANSWERS: Duration = Duration::from_secs(2);

/// Set by us in a trial with chosen accounts. It opens nothing: the account service decides about
/// every code itself.
const TRIAL: &str = "CK_ACCOUNT_ADD_TRIAL";

/// No answer, and every answer that this version doesn't know, count as closed. The sign-in in the
/// browser always works.
pub async fn open_to_all() -> bool {
    match tokio::time::timeout(ANSWERS, ask()).await {
        Ok(Some(open)) => {
            open == "on" || open == "some" && std::env::var_os(TRIAL).is_some_and(|set| set == "1")
        }
        _ => false,
    }
}

async fn ask() -> Option<String> {
    #[derive(Deserialize)]
    struct Reply {
        open: String,
    }

    let client = Rendezvous::new(&origin()).ok()?.into_client();
    let reply = client
        .add_request(Method::GET, "/v1/adds", None, None)
        .await
        .ok()?;
    let reply: Reply = serde_json::from_slice(&reply.body).ok()?;
    Some(reply.open)
}

fn origin() -> String {
    #[cfg(feature = "test-seam")]
    if let Ok(origin) = std::env::var("CK_ACCOUNT_TEST_ADDS_ORIGIN") {
        return origin;
    }
    RENDEZVOUS_ORIGIN.into()
}
