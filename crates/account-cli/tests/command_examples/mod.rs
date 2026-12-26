mod extract;

use super::Cli;
use clap::{builder::NonEmptyStringValueParser, error::ErrorKind, Command, CommandFactory};
use extract::{Example, Form};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

fn files(dir: &Path, extension: &str, recursive: bool) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display())) {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            if recursive && path.file_name().unwrap() != "tests" {
                paths.extend(files(&path, extension, true));
            }
        } else if path.extension().is_some_and(|ext| ext == extension) {
            paths.push(path);
        }
    }
    paths.sort();
    paths
}

// Release notes are named vMAJOR.MINOR.PATCH; lexical order gets v0.1.10 wrong.
fn release_version(path: &Path) -> Vec<u64> {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .and_then(|stem| stem.strip_prefix('v'))
        .unwrap_or_else(|| panic!("expected a versioned release note: {}", path.display()))
        .split('.')
        .map(|part| part.parse().expect("numeric release version"))
        .collect()
}

const EXCEPTIONS: &[(&str, &str, ErrorKind, &str)] = &[(
    "crates/account-cli/src/pair_login.rs",
    "ck account human-token",
    ErrorKind::MissingRequiredArgument,
    "The fallback names the command and explains both output flags separately so no \
     shell can copy a fake path into the current directory for these sign-in files.",
)];

#[test]
fn printed_and_documented_commands_parse() {
    let krate = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = krate.join("../..");
    let release = files(&root.join(".cortexkit/release-notes"), "md", false)
        .into_iter()
        .max_by_key(|path| release_version(path))
        .expect("a current release note");
    let mut cli = Cli::command();
    cli.build();
    let shape = command_shape(Cli::command());
    let mut failures = Vec::new();
    let mut external = BTreeMap::new();
    let mut used = vec![0; EXCEPTIONS.len()];
    for (group, paths, minimum) in [
        ("README", vec![root.join("README.md")], 12),
        ("crate pages", files(krate, "md", false), 9),
        ("docs", files(&root.join("docs"), "md", true), 6),
        ("latest release", vec![release], 20),
        ("source", files(&krate.join("src"), "rs", true), 70),
    ] {
        let mut count = 0;
        for path in paths {
            if group == "source" && path.file_name().unwrap() == "tests.rs" {
                continue;
            }
            let name = path
                .strip_prefix(&root)
                .unwrap_or_else(|_| path.strip_prefix(krate).unwrap());
            let name = if path.starts_with(&root) {
                name.display().to_string()
            } else {
                format!("crates/account-cli/{}", name.display())
            };
            let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{name}: {err}"));
            let examples = if group == "source" {
                extract::rust(&text)
            } else {
                extract::markdown(&text)
            };
            let internal = group == "docs" && name.ends_with("-design.md");
            let mut in_file = 0;
            for example in examples {
                let location = format!("{name}:{}", example.line);
                if example.domain != "account" {
                    let args: Vec<_> = example
                        .args
                        .iter()
                        .map(|arg| {
                            if arg.starts_with('{') && arg.ends_with('}') {
                                "<value>"
                            } else {
                                arg
                            }
                        })
                        .collect();
                    let command = format!("ck {} {}", example.domain, args.join(" "));
                    external
                        .entry(command.trim_end().to_owned())
                        .or_insert(location);
                    continue;
                }
                in_file += 1;
                if let Err((kind, reason)) = check_example(&cli, &shape, &example, internal) {
                    if let Some((i, (_, _, _, why))) =
                        EXCEPTIONS
                            .iter()
                            .enumerate()
                            .find(|(_, (file, command, expected, _))| {
                                name == *file
                                    && example.display == *command
                                    && kind == Some(*expected)
                            })
                    {
                        used[i] += 1;
                        println!("exception: {location}: `{}`: {why}", example.display);
                    } else {
                        failures.push(format!("{location}: `{}`: {reason}", example.display));
                    }
                }
            }
            count += in_file;
            if in_file != 0 || group != "source" {
                println!("{name}: {in_file} account examples");
            }
        }
        println!("{group}: {count} account examples");
        if count < minimum {
            failures.push(format!(
                "{group}: found only {count} account examples (minimum {minimum})"
            ));
        }
    }
    for (command, location) in external {
        println!("other owner: `{command}` ({location})");
    }
    for ((file, command, _, why), uses) in EXCEPTIONS.iter().zip(used) {
        if uses != 1 {
            failures.push(format!(
                "{file}: expected one exception for `{command}`, found {uses}: {why}"
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

// Keep Clap's grammar, including required arguments and conflicts, but don't ask
// value parsers to interpret documentation placeholders as real IDs or paths.
fn command_shape(mut cmd: Command) -> Command {
    let args: Vec<_> = cmd
        .get_arguments()
        .filter(|arg| arg.get_action().takes_values())
        .map(|arg| arg.get_id().clone())
        .collect();
    for id in args {
        cmd = cmd.mut_arg(id, |arg| arg.value_parser(NonEmptyStringValueParser::new()));
    }
    cmd.mut_subcommands(command_shape)
}

fn check_example(
    cli: &Command,
    shape: &Command,
    example: &Example,
    internal: bool,
) -> Result<(), (Option<ErrorKind>, String)> {
    let mut args = example.args.clone();
    let help = args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"));
    let mut command = cli;
    let mut path_only = true;
    for word in &args {
        if let Some(sub) = command.find_subcommand(word) {
            if sub.is_hide_set() && !internal {
                return Err((
                    None,
                    format!("hidden verb `{word}` belongs only on internal pages"),
                ));
            }
            command = sub;
        } else if !matches!(word.as_str(), "-h" | "--help") {
            path_only = false;
        }
    }
    if !internal {
        for word in args.iter().take_while(|word| word.as_str() != "--") {
            let long = word
                .strip_prefix("--")
                .map(|flag| flag.split('=').next().unwrap());
            let short = word.strip_prefix('-').filter(|flag| !flag.starts_with('-'));
            if command.get_arguments().any(|arg| {
                arg.is_hide_set()
                    && (long.is_some_and(|flag| {
                        arg.get_long() == Some(flag)
                            || arg
                                .get_all_aliases()
                                .is_some_and(|aliases| aliases.contains(&flag))
                    }) || short.is_some_and(|flags| {
                        arg.get_short().is_some_and(|flag| flags.starts_with(flag))
                    }))
            }) {
                return Err((
                    None,
                    format!("hidden option `{word}` belongs only on internal pages"),
                ));
            }
        }
    }
    // In a generated usage synopsis, <COMMAND> stands for a child of a group.
    if example.form == Form::Usage
        && command.has_subcommands()
        && args.last().is_some_and(|arg| arg == "<COMMAND>")
    {
        args.pop();
        path_only = args.iter().all(|arg| !arg.starts_with('-')) && command.has_subcommands();
    }
    let parse = |args: &[String]| {
        shape.clone().try_get_matches_from(
            std::iter::once("ck account").chain(args.iter().map(String::as_str)),
        )
    };
    let mut result = parse(&args);
    if help
        && result
            .as_ref()
            .is_err_and(|err| err.kind() == ErrorKind::DisplayHelp)
    {
        // Help can stop Clap before a later typo. Check the rest too, but a
        // bare help request does not need the command's required arguments.
        args.retain(|arg| !matches!(arg.as_str(), "-h" | "--help"));
        result = parse(&args);
        if path_only
            && result.as_ref().is_err_and(|err| {
                matches!(
                    err.kind(),
                    ErrorKind::MissingRequiredArgument
                        | ErrorKind::MissingSubcommand
                        | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
                )
            })
        {
            return Ok(());
        }
    }
    match result {
        Ok(_) => Ok(()),
        Err(err)
            if path_only
                && matches!(example.form, Form::Inline | Form::Usage)
                && command.has_subcommands()
                && matches!(
                    err.kind(),
                    ErrorKind::MissingSubcommand
                        | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
                ) =>
        {
            Ok(())
        }
        Err(err) => {
            let detail = err.to_string();
            let detail = detail.split("\n\nUsage:").next().unwrap().trim();
            Err((Some(err.kind()), detail.to_owned()))
        }
    }
}

#[test]
fn command_shape_checks_the_parser_without_running_commands() {
    let mut cli = Cli::command();
    cli.build();
    let shape = command_shape(Cli::command());
    let check = |command: &str, internal| {
        let examples = extract::markdown(&format!("`{command}`"));
        assert_eq!(examples.len(), 1, "{command}");
        check_example(&cli, &shape, &examples[0], internal)
    };
    for valid in [
        "ck account relay",
        "ck account relay connect --help",
        "ck account devices remove <name> --method …",
        "ck account relay unbind <installation-id>",
        "ck account human-token --output $(mktemp)",
    ] {
        assert_eq!(check(valid, false), Ok(()), "{valid}");
    }
    for invalid in [
        "ck account relai",
        "ck account relay stats",
        "ck account relay status --rotate",
        "ck account relay status --help --not-a-flag",
        "ck account devices remove <name> --method",
        "ck account devices remove",
        "ck account devices remove first second",
        "ck account human-token --output=",
    ] {
        assert!(check(invalid, false).is_err(), "accepted `{invalid}`");
    }
    assert!(check("ck account login --finish", false).is_err());
    assert_eq!(check("ck account login --finish", true), Ok(()));
}
