use super::Cli;
use clap::{Command, CommandFactory};
use std::{
    fs,
    path::{Path, PathBuf},
};

const PREFIX: &str = "ck account ";

fn words(text: &str) -> impl Iterator<Item = &str> {
    let (mut close, mut stop) = (None, false);
    text.split(move |c: char| {
        match (close, c) {
            _ if stop => return true,
            (Some(end), c) if c == end || (end == '>' && c.is_whitespace()) => {
                close = None;
                return c.is_whitespace();
            }
            (Some(_), _) => {}
            (None, '\'' | '"') => close = Some(c),
            (None, '{') => close = Some('}'),
            (None, '<') => close = Some('>'),
            (None, '|' | ';' | '&' | '>' | '(' | ')' | '#') => stop = true,
            (None, c) => return c.is_whitespace(),
        }
        stop
    })
    .filter(|word| !word.is_empty())
}

fn check(mut cmd: &Command, text: &str, internal: bool) -> Result<(), String> {
    if super::standalone_reply(text).is_some() {
        return Ok(());
    }
    let mut args = words(text).peekable();
    while let Some(word) = args.next() {
        if word == "--" {
            break;
        }
        if word.starts_with('-') && word != "-" {
            let mut parts = word.splitn(2, '=');
            let flag = parts.next().unwrap();
            let arg = cmd
                .get_arguments()
                .find(|arg| match flag.strip_prefix("--") {
                    Some(long) => {
                        arg.get_long() == Some(long)
                            || arg.get_all_aliases().is_some_and(|a| a.contains(&long))
                    }
                    None => arg
                        .get_short()
                        .is_some_and(|s| flag.len() == 2 && flag.ends_with(s)),
                })
                .ok_or_else(|| format!("unknown option `{flag}` for {}", cmd.get_name()))?;
            if arg.get_action().takes_values() {
                let value = parts
                    .next()
                    .or_else(|| args.next_if(|s| !s.starts_with('-') || *s == "-"));
                if value.is_none_or(str::is_empty) {
                    return Err(format!("missing value for `{flag}`"));
                }
            }
        } else if cmd.has_subcommands() {
            // A format field may supply the whole verb or append to a literal verb.
            let verb = word.split('{').next().unwrap();
            if !verb.is_empty() {
                cmd = cmd
                    .find_subcommand(verb)
                    .filter(|child| internal || !child.is_hide_set())
                    .ok_or_else(|| format!("unknown or hidden verb `{verb}`"))?;
            }
        }
    }
    Ok(())
}

fn files(dir: &Path, extension: &str, recurse: bool) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for path in fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
        if recurse && path.is_dir() {
            paths.extend(files(&path, extension, true));
        } else if path.extension().is_some_and(|ext| ext == extension) {
            paths.push(path);
        }
    }
    paths
}

#[test]
fn command_examples_exist() {
    let krate = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = krate.parent().unwrap().parent().unwrap();
    let latest = files(&root.join(".cortexkit/release-notes"), "md", false)
        .into_iter()
        .max_by_key(|path| {
            let name = path.file_stem().unwrap().to_str().unwrap();
            name[1..]
                .split('.')
                .map(|n| n.parse::<u64>().unwrap())
                .collect::<Vec<_>>()
        })
        .unwrap();
    let mut paths = vec![root.join("README.md"), latest];
    paths.extend(files(krate, "md", false));
    paths.extend(files(&root.join("docs"), "md", true));
    paths.extend(files(&krate.join("src"), "rs", true));
    paths.sort();
    let mut cli = Cli::command();
    cli.build();
    let (mut total, mut failures) = (0, Vec::new());
    for path in paths {
        let name = path.strip_prefix(root).unwrap().display().to_string();
        let internal = name.ends_with("-design.md");
        let mut fenced = false;
        for (i, line) in fs::read_to_string(&path).unwrap().lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                fenced = !fenced;
                continue;
            }
            let prompt = trimmed.strip_prefix("$ ").unwrap_or(trimmed);
            let inline = line.split('`').skip(1).step_by(2);
            let spans = inline.chain(fenced.then_some(prompt));
            for text in spans.filter_map(|s| s.strip_prefix(PREFIX)) {
                total += 1;
                if let Err(reason) = check(&cli, text, internal) {
                    failures.push(format!("{name}:{}: `{PREFIX}{text}`: {reason}", i + 1));
                }
            }
        }
    }
    assert!(total >= 100, "only {total} account command examples");
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    println!("Checked {total} account command examples");
}

#[test]
fn checks_good_and_bad_spans() {
    let mut cli = Cli::command();
    cli.build();
    let good = [
        "--causes",
        "--version",
        "devices remove",
        "relay connect <source> --json",
        "relay status{argument}",
        "--no-browser devices list",
        "devices remove 'name | suffix' --method … | jq --raw-output",
    ];
    let bad = [
        "--causes login",
        "login --causes",
        "devcies list",
        "devices missing",
        "relay connect <source> --bogus",
        "devices remove 'name | suffix' --method | jq",
        "human-token --output=",
    ];
    for (spans, valid) in [(good, true), (bad, false)] {
        for span in spans {
            let result = check(&cli, span, false);
            assert_eq!(result.is_ok(), valid, "{span}: {result:?}");
        }
    }
}
