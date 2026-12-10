//! Rendering and validation at the boundary between wire data and CLI output.

pub fn unsafe_character(ch: char) -> bool {
    ch.is_control()
        || matches!(ch,
        '\u{00ad}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}' | '\u{070f}'
        | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
        | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
}

pub fn text(value: &str, max_chars: usize) -> String {
    value
        .chars()
        .filter(|ch| !unsafe_character(*ch))
        .take(max_chars)
        .collect()
}

pub fn contains_secret(value: &str, secrets: &[&str]) -> bool {
    secrets
        .iter()
        .any(|secret| !secret.is_empty() && value.contains(secret))
        || value.contains("ckwr_")
}

pub fn label(value: &str, max_chars: usize, secrets: &[&str]) -> String {
    let clean = text(value, max_chars);
    if clean.trim().is_empty()
        || contains_secret(value, secrets)
        || contains_secret(&clean, secrets)
    {
        "[unavailable]".into()
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_labels_strip_format_controls_and_do_not_reflect_active_credentials() {
        assert_eq!(text("ab\u{1b}\n\u{202e}\u{200b}\u{2028}cd", 3), "abc");
        assert_eq!(label("on secret.jwt", 40, &["secret.jwt"]), "[unavailable]");
        assert_eq!(
            label("sec\u{200b}ret.jwt", 40, &["secret.jwt"]),
            "[unavailable]"
        );
    }
}
