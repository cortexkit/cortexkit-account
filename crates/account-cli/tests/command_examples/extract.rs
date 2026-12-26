#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Form {
    Inline,
    Fence,
    Usage,
    Prose,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Example {
    pub line: usize,
    pub domain: String,
    pub display: String,
    pub args: Vec<String>,
    pub form: Form,
}

pub(super) fn markdown(text: &str) -> Vec<Example> {
    let mut examples = Vec::new();
    let mut fence = None;
    let mut start = 0;
    for (offset, line) in lines_with_offsets(text) {
        let trimmed = line.trim_start();
        let marker = |c| trimmed.chars().take_while(|&ch| ch == c).count();
        if let Some((c, len)) = fence {
            if marker(c) >= len && trimmed.trim_end().trim_end_matches(c).is_empty() {
                collect(
                    &text[start..offset],
                    Form::Fence,
                    |i| line_at(text, start + i),
                    &mut examples,
                );
                fence = None;
            }
        } else if let Some(c) = ['`', '~'].into_iter().find(|&c| marker(c) >= 3) {
            fence = Some((c, marker(c)));
            start = offset + line.len();
        } else {
            collect(
                line,
                Form::Prose,
                |i| line_at(text, offset + i),
                &mut examples,
            );
        }
    }
    if fence.is_some() {
        collect(
            &text[start..],
            Form::Fence,
            |i| line_at(text, start + i),
            &mut examples,
        );
    }
    examples
}

fn lines_with_offsets(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.split_inclusive('\n').scan(0, |offset, line| {
        let start = *offset;
        *offset += line.len();
        Some((start, line))
    })
}

fn line_at(text: &str, pos: usize) -> usize {
    1 + text.as_bytes()[..pos]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
}

fn collect(text: &str, form: Form, line_at: impl Fn(usize) -> usize, out: &mut Vec<Example>) {
    // Keep prose separate from inline code so words after the closing backtick
    // cannot become extra arguments. Match the length of the opening run.
    let mut at = 0;
    while let Some(tick) = text[at..].find('`').filter(|_| form == Form::Prose) {
        let tick = at + tick;
        collect_span(&text[at..tick], form, at, &line_at, out);
        let len = text[tick..].bytes().take_while(|&b| b == b'`').count();
        let opening = tick + len;
        let closing = text[opening..]
            .match_indices(&text[tick..opening])
            .find_map(|(i, _)| {
                let i = opening + i;
                (text.as_bytes().get(i - 1) != Some(&b'`')
                    && text.as_bytes().get(i + len) != Some(&b'`'))
                .then_some(i)
            });
        if let Some(closing) = closing {
            collect_span(
                &text[opening..closing],
                Form::Inline,
                opening,
                &line_at,
                out,
            );
            at = closing + len;
        } else {
            at = opening;
        }
    }
    collect_span(&text[at..], form, at, &line_at, out);
}

fn collect_span(
    text: &str,
    form: Form,
    offset: usize,
    line_at: &impl Fn(usize) -> usize,
    out: &mut Vec<Example>,
) {
    for (at, _) in text.match_indices("ck") {
        if text[..at].ends_with(|c: char| c.is_alphanumeric() || "_-/".contains(c)) {
            continue;
        }
        let tail = &text[at + 2..];
        let (domain, tail) = if let Some(tail) = tail
            .strip_prefix("-account")
            .filter(|s| s.is_empty() || s.starts_with(char::is_whitespace))
        {
            ("account", tail)
        } else if tail.starts_with([' ', '\t']) {
            let tail = tail.trim_start_matches([' ', '\t']);
            let len = tail
                .bytes()
                .take_while(|b| b.is_ascii_lowercase() || *b == b'-')
                .count();
            if len == 0
                || !tail
                    .get(len..)
                    .is_some_and(|s| s.is_empty() || s.starts_with(char::is_whitespace))
            {
                continue;
            }
            (&tail[..len], &tail[len..])
        } else {
            continue;
        };
        let before = text[..at].rsplit('\n').next().unwrap().trim();
        let form = if form == Form::Fence && before == "Usage:" {
            Form::Usage
        } else {
            form
        };
        if form == Form::Prose
            && !(before.is_empty()
                || before.ends_with(':')
                || before.ends_with("run")
                || before.ends_with("Run")
                || before.ends_with("offer")
                || before.ends_with(", and"))
        {
            continue;
        }
        let (args, used) = words(tail, form);
        // A bare binary name is a mention, except `ck account` itself in code:
        // the dispatcher supports that invocation without a subcommand.
        if args.is_empty() && (form == Form::Prose || text[at..].starts_with("ck-account")) {
            continue;
        }
        let end = text.len() - tail.len() + used;
        out.push(Example {
            line: line_at(offset + at),
            domain: domain.into(),
            display: text[at..end].trim().into(),
            args,
            form,
        });
    }
}

fn words(text: &str, form: Form) -> (Vec<String>, usize) {
    let mut args = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut quote = None;
    let mut brackets = 0;
    let mut at = 0;
    while at < text.len() {
        let tail = &text[at..];
        let c = tail.chars().next().unwrap();
        let next = at + c.len_utf8();
        match (quote, c) {
            (Some(q), c) if q == c => quote = None,
            (Some('\''), _) => word.push(c),
            (_, '\\') if tail.len() > 1 => {
                let escaped = text[next..].chars().next().unwrap();
                at = next + escaped.len_utf8();
                if escaped != '\n' {
                    started = true;
                    word.push(escaped);
                }
                continue;
            }
            (_, '$' | '(') if tail.starts_with("$(") || (quote.is_none() && c == '(') => {
                // A substitution supplies one value; its inner command is also
                // found independently by collect_span.
                let open = at + usize::from(c == '$');
                if let Some(close) = group_end(text, open, '(', ')') {
                    word.push_str("<substitution>");
                    started = true;
                    at = close;
                    continue;
                }
                break;
            }
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (None, '<') => {
                if let Some(end) = tail
                    .find('>')
                    .filter(|&end| end > 1 && !tail[1..end].contains(char::is_whitespace))
                {
                    word.push_str(&tail[..=end]);
                    started = true;
                    at += end + 1;
                    continue;
                }
                break;
            }
            (None, '{')
                if tail
                    .find('}')
                    .is_some_and(|end| !tail[..end].contains(char::is_whitespace)) =>
            {
                let end = tail.find('}').unwrap() + 1;
                word.push_str(&tail[..end]);
                started = true;
                at += end;
                continue;
            }
            (None, '[') if form != Form::Prose && !started => brackets += 1,
            (None, ']') if brackets > 0 => brackets -= 1,
            (None, '|') if brackets > 0 => word.push(c),
            (None, '|' | '&' | ';' | '>' | ')' | '`') => break,
            (None, '#' | ',') if !started || form == Form::Prose => break,
            (None, '.')
                if form == Form::Prose
                    && !word.ends_with('.')
                    && (next == text.len() || text[next..].starts_with(char::is_whitespace)) =>
            {
                break
            }
            (None, '\n')
                if !(form == Form::Fence
                    && text[next..].starts_with([' ', '\t'])
                    && text[next..]
                        .trim_start_matches([' ', '\t'])
                        .starts_with(['[', '-'])) =>
            {
                break
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    args.push(std::mem::take(&mut word));
                    started = false;
                }
                if form == Form::Prose && prose_tail(text[next..].trim_start()) {
                    break;
                }
            }
            _ => {
                started = true;
                word.push(c);
            }
        }
        at = next;
    }
    if started {
        if !word.is_empty() || form != Form::Prose {
            args.push(word);
        }
    }
    args.retain(|word| word != "OPTIONS" || form != Form::Usage);
    (args, at)
}

fn prose_tail(text: &str) -> bool {
    // These words introduce the rest of a sentence after an unquoted hint.
    ["again", "for", "with", "will", "doesn't", "ended"]
        .into_iter()
        .any(|word| {
            text.strip_prefix(word)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with([' ', '.', ',']))
        })
}

fn group_end(text: &str, start: usize, open: char, close: char) -> Option<usize> {
    let (mut depth, mut quote, mut escaped) = (0, None, false);
    for (at, c) in text[start..].char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, c) {
            (Some(q), c) if q == c => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(c),
            (None, c) if c == open => depth += 1,
            (None, c) if c == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(start + at + c.len_utf8());
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn rust(text: &str) -> Vec<Example> {
    let mut examples = Vec::new();
    let mut at = 0;
    let mut test_item = None;
    while at < text.len() {
        let tail = &text[at..];
        if tail.starts_with("//") {
            at += tail.find('\n').unwrap_or(tail.len());
            continue;
        }
        if tail.starts_with("/*") {
            let mut depth = 1;
            at += 2;
            while depth != 0 && at < text.len() {
                let rest = &text.as_bytes()[at..];
                if rest.starts_with(b"/*") {
                    depth += 1;
                    at += 2;
                } else if rest.starts_with(b"*/") {
                    depth -= 1;
                    at += 2;
                } else {
                    at += 1;
                }
            }
            continue;
        }
        if tail.starts_with("#[cfg(test)]") || tail.starts_with("#[cfg(all(test,") {
            test_item.get_or_insert(0);
        }
        if let Some((start, end, after, raw)) = rust_literal(tail) {
            let literal = &tail[start..end];
            if test_item.is_none() && literal.contains("ck ") {
                let initial_line = line_at(text, at + start);
                let (decoded, lines) = decode_literal(literal, raw, initial_line);
                collect(&decoded, Form::Prose, |i| lines[i], &mut examples);
            }
            at += after;
            continue;
        }
        if let Some(depth) = &mut test_item {
            match tail.as_bytes()[0] {
                b'{' => *depth += 1,
                b'}' if *depth == 1 => test_item = None,
                b'}' => *depth -= 1,
                b';' if *depth == 0 => test_item = None,
                _ => {}
            }
        }
        at += tail.chars().next().unwrap().len_utf8();
    }
    examples
}

// Identify strings and skip character literals (a quote can also be a lifetime).
fn rust_literal(tail: &str) -> Option<(usize, usize, usize, bool)> {
    if let Some(raw) = tail.strip_prefix('r') {
        let hashes = raw.bytes().take_while(|&b| b == b'#').count();
        if raw.as_bytes().get(hashes) == Some(&b'"') {
            let start = hashes + 2;
            let end = start + tail[start..].find(&format!("\"{}", &raw[..hashes]))?;
            return Some((start, end, end + hashes + 1, true));
        }
    }
    if let Some(rest) = tail.strip_prefix('"') {
        let mut escaped = false;
        for (i, c) in rest.char_indices() {
            if c == '"' && !escaped {
                return Some((1, i + 1, i + 2, false));
            }
            escaped = c == '\\' && !escaped;
        }
    }
    if let Some(rest) = tail.strip_prefix('\'') {
        let len = if rest.starts_with('\\') {
            rest.char_indices().skip(2).find(|&(_, c)| c == '\'')?.0
        } else {
            rest.chars().next()?.len_utf8()
        };
        if rest.as_bytes().get(len) == Some(&b'\'') {
            return Some((0, 0, len + 2, false));
        }
    }
    None
}

fn decode_literal(mut text: &str, raw: bool, mut line: usize) -> (String, Vec<usize>) {
    let mut decoded = String::new();
    let mut lines = Vec::new();
    while let Some(mut c) = text.chars().next() {
        text = &text[c.len_utf8()..];
        let source_line = line;
        if c == '\n' {
            line += 1;
        }
        if !raw && c == '\\' {
            let escape = text.chars().next().unwrap();
            text = &text[escape.len_utf8()..];
            c = match escape {
                '\n' | '\r' => {
                    let rest = text.trim_start();
                    line += 1 + text[..text.len() - rest.len()]
                        .bytes()
                        .filter(|&b| b == b'\n')
                        .count();
                    text = rest;
                    continue;
                }
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            };
        }
        decoded.push(c);
        lines.extend(std::iter::repeat_n(source_line, c.len_utf8()));
    }
    (decoded, lines)
}

#[test]
fn markdown_keeps_shell_values_and_checks_both_sides_of_a_pipe() {
    let text = r#"Use `ck account devices cancel <id>` or `ck account relay`.
~~~fish
$ ck account rename "two words" | ck account status --json
set file $(ck account status --json)
ck account human-token --output "$dir/token" \
  --signin-context-output (mktemp)
~~~
An owner command: `ck auth grants --declared`.
"#;
    let examples = markdown(text);
    let actual: Vec<_> = examples
        .iter()
        .map(|ex| {
            (
                ex.line,
                ex.domain.as_str(),
                ex.args.iter().map(String::as_str).collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(
        actual,
        vec![
            (1, "account", vec!["devices", "cancel", "<id>"]),
            (1, "account", vec!["relay"]),
            (3, "account", vec!["rename", "two words"]),
            (3, "account", vec!["status", "--json"]),
            (4, "account", vec!["status", "--json"]),
            (
                5,
                "account",
                vec![
                    "human-token",
                    "--output",
                    "$dir/token",
                    "--signin-context-output",
                    "<substitution>"
                ]
            ),
            (8, "auth", vec!["grants", "--declared"]),
        ]
    );
}

#[test]
fn rust_counts_literals_not_comments_or_test_items_and_preserves_line_numbers() {
    let text = r##"// "ck account comment"
/* "ck account outer" /* "ck account inner" */ */
#[cfg(all(test, unix))]
mod examples { const S: &str = "ck account test-only"; }
const FIRST: &str = "The hint:\nck account rename \"two words\"";
const SECOND: &str = r#"Use `ck account devices list`, then \
`ck account login --pair`."#;
const THIRD: &str = "A hint: ck account status. Other words.";
"##;
    let examples = rust(text);
    let actual: Vec<_> = examples
        .iter()
        .map(|ex| {
            (
                ex.line,
                ex.args.iter().map(String::as_str).collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(
        actual,
        vec![
            (5, vec!["rename", "two words"]),
            (6, vec!["devices", "list"]),
            (7, vec!["login", "--pair"]),
            (8, vec!["status"]),
        ]
    );
}
