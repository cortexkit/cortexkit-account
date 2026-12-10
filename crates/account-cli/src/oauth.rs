//! Pins for the browser authorization URLs that the CLI opens directly.

use std::collections::BTreeMap;

use reqwest::Url;

use crate::client::AccountClient;

#[derive(Clone, Copy)]
pub enum Provider {
    RelayGithub,
    CatalogGithub,
    HumanApple,
}

#[derive(Clone, Copy)]
struct Route {
    endpoint: &'static str,
    client_id: &'static str,
    redirect_uri: &'static str,
    apple: bool,
}

// These pins mirror the services' production configuration. The service owner
// tells us before a value changes so the client and service can be updated together.
const PRODUCTION: [Route; 3] = [
    Route {
        endpoint: "https://github.com/login/oauth/authorize",
        client_id: "Iv23liYJYQDHNotesltr",
        redirect_uri: "https://hooks.cortexkit.io/v1/github/setup",
        apple: false,
    },
    Route {
        endpoint: "https://github.com/login/oauth/authorize",
        client_id: "Iv23liYJYQDHNotesltr",
        redirect_uri: "https://catalog.cortexkit.io/v1/github/claim/callback",
        apple: false,
    },
    Route {
        endpoint: "https://appleid.apple.com/auth/authorize",
        client_id: "io.cortexkit.account",
        redirect_uri: "https://account.cortexkit.io/v1/login/apple/callback",
        apple: true,
    },
];

#[cfg(feature = "test-seam")]
const FIXTURES: [Route; 3] = [
    Route {
        client_id: "test-app-id",
        ..PRODUCTION[0]
    },
    Route {
        redirect_uri: "https://catalog.example.test/v1/github/claim/callback",
        ..PRODUCTION[1]
    },
    PRODUCTION[2],
];

pub fn authorization_url(
    raw: &str,
    provider: Provider,
    client: &AccountClient,
    apple_handle: Option<&str>,
    secrets: &[&str],
) -> Option<Url> {
    let route = PRODUCTION[provider as usize];
    #[cfg(feature = "test-seam")]
    let route = if client
        .url("/")
        .ok()
        .as_ref()
        .is_some_and(crate::client::is_loopback)
    {
        FIXTURES[provider as usize]
    } else {
        route
    };
    #[cfg(not(feature = "test-seam"))]
    let _ = client;
    validate(raw, route, apple_handle, secrets)
}

fn validate(raw: &str, route: Route, apple_handle: Option<&str>, secrets: &[&str]) -> Option<Url> {
    // Compare the literal endpoint before URL parsing can normalize userinfo, path
    // segments or backslashes. Both the implicit HTTPS port and explicit 443 are valid.
    let (endpoint, query) = raw.split_once('?')?;
    let (host, path) = route.endpoint.strip_prefix("https://")?.split_once('/')?;
    if (endpoint != route.endpoint && endpoint != format!("https://{host}:443/{path}"))
        || raw.len() > 4096
        || raw.bytes().any(|byte| !byte.is_ascii_graphic())
        || query.split('&').any(|member| !member.contains('='))
    {
        return None;
    }
    let contains_secret = |value: &str| {
        secrets
            .iter()
            .any(|secret| !secret.is_empty() && value.contains(secret))
    };
    let url = Url::parse(raw).ok()?;
    if contains_secret(raw) || url.fragment().is_some() {
        return None;
    }
    let mut members = BTreeMap::new();
    for (key, value) in url.query_pairs() {
        if value.is_empty()
            || contains_secret(&key)
            || contains_secret(&value)
            || value.chars().any(|ch| ch.is_control() || ch == '\u{fffd}')
            || members.insert(key, value).is_some()
        {
            return None;
        }
    }
    let get = |key| members.get(key).map(|value| value.as_ref());
    if get("client_id") != Some(route.client_id) || get("redirect_uri") != Some(route.redirect_uri)
    {
        return None;
    }
    let state = get("state")?;
    if route.apple {
        if members.len() != 7
            || Some(state) != apple_handle
            || get("nonce").is_none()
            || get("response_type") != Some("code id_token")
            || get("scope") != Some("name email")
            || get("response_mode") != Some("form_post")
        {
            return None;
        }
    } else if members.len() != 3 {
        return None;
    }
    Some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_requires_the_exact_product_client_callback_and_query_keys() {
        for route in [PRODUCTION[0], PRODUCTION[1]] {
            let url = format!(
                "{}?state=one-use&redirect_uri={}&client_id={}",
                route.endpoint, route.redirect_uri, route.client_id
            );
            assert!(validate(&url, route, None, &[]).is_some());
            for bad in [
                url.replace(route.client_id, "different-client"),
                url.replace(route.redirect_uri, "https://different.example/callback"),
                url.replace("github.com/", "github.com:444/"),
                url.replace("login/oauth/authorize", "apps/cortexkit/installations/new"),
                format!("{url}&%73tate=duplicate"),
                format!("{url}&scope=repo"),
            ] {
                assert!(validate(&bad, route, None, &[]).is_none(), "{bad}");
            }
            assert!(validate(&url, route, None, &["one-use"]).is_none());
        }
    }

    #[test]
    fn apple_state_matches_the_login_handle_and_apple_query_has_exact_shape() {
        let route = PRODUCTION[2];
        let url = format!("{}?state=handle&nonce=opaque&redirect_uri={}&client_id={}&scope=name+email&response_type=code+id_token&response_mode=form_post", route.endpoint, route.redirect_uri, route.client_id);
        assert!(validate(&url, route, Some("handle"), &[]).is_some());
        assert!(validate(&url, route, Some("different-handle"), &[]).is_none());
        for bad in [
            url.replace("&nonce=opaque", ""),
            url.replace("form_post", "query"),
            url.replace("code+id_token", "code"),
            format!("{url}&nonce=duplicate"),
        ] {
            assert!(
                validate(&bad, route, Some("handle"), &[]).is_none(),
                "{bad}"
            );
        }
    }
}
