#[path = "support/platform.rs"]
mod platform;
#[path = "support/standin.rs"]
mod standin;

use serde_json::{json, Value};
use standin::{StandIn, Step};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
#[cfg(feature = "test-seam")]
use std::{
    io::Read,
    net::{TcpListener, TcpStream},
    path::Path,
    thread,
};

#[cfg(feature = "test-seam")]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
#[cfg(feature = "test-seam")]
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

/// `ck account` exists only while `ck-account --ck-domain` exits 0 with exactly one
/// non-empty line; anything else and the dispatcher refuses to route to this binary.
/// The probe must need nothing, so it runs with HOME pointed at an empty directory.
#[test]
fn the_ck_domain_probe_answers_with_one_line_and_needs_nothing() {
    let home = platform::tempdir();
    let out = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .arg("--ck-domain")
        .env("HOME", home.path())
        .env("LOCALAPPDATA", home.path())
        .env_remove("XDG_STATE_HOME")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "exactly one headline line: {lines:?}");

    // Only the exact one-argument form is the probe, so the flag can't shadow real work.
    let longer = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["--ck-domain", "login"])
        .output()
        .unwrap();
    assert!(
        !longer.status.success(),
        "--ck-domain inside a longer command line must not answer as the probe"
    );
}

/// Users reach this binary as `ck account`, so `--help` must name that command and
/// list the status operation alongside the existing subcommands. Bare invocation is
/// covered by the isolated-state account-status tests because it now reads live status.
#[test]
fn help_names_ck_account_and_lists_status() {
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let help = run(&["--help"]);
    assert!(help.contains("Usage: ck account"), "{help}");
    assert!(!help.contains("ck-account"), "{help}");
    for name in [
        "status",
        "delete",
        "forget",
        "login",
        "link",
        "devices",
        "relay",
        "human-token",
    ] {
        assert!(
            help.lines()
                .any(|line| line.trim_start().starts_with(&format!("{name} "))),
            "no {name} line in --help:\n{help}"
        );
    }
    let login_help = run(&["login", "--help"]);
    assert!(
        help.contains("GitHub, Google, Apple, Passkey or Email"),
        "{help}"
    );
    assert!(
        login_help.contains("GitHub, Google, Apple, Passkey or Email"),
        "{login_help}"
    );
    assert!(
        login_help.contains("github (default), google, apple, passkey or email"),
        "{login_help}"
    );
    assert!(
        login_help.contains("verified email from Email, Apple or Google"),
        "{login_help}"
    );
    assert!(
        login_help.contains("Usage: ck account login"),
        "{login_help}"
    );
    assert!(login_help.contains("--methods"));
}

#[test]
fn closing_stdout_only_succeeds_for_help_and_version_probes() {
    for args in [
        &["-h"][..],
        &["--help"],
        &["relay", "status", "--help"],
        &["-V"],
        &["--version"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(args)
            .stdout(platform::closed_stdout())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    }
    for arg in ["--causes", "--ck-domain"] {
        let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .arg(arg)
            .stdout(platform::closed_stdout())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{arg}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .starts_with("ck account: The output could not be written: "),
            "{output:?}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_real_stdout_error_is_not_treated_as_a_closed_reader() {
    for arg in ["--help", "--version", "--causes", "--ck-domain"] {
        let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .arg(arg)
            .stdout(
                fs::OpenOptions::new()
                    .write(true)
                    .open("/dev/full")
                    .unwrap(),
            )
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{arg}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .starts_with("ck account: The output could not be written: "),
            "{output:?}"
        );
    }
}

#[cfg(feature = "test-seam")]
fn read_request(stream: &mut std::net::TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0_u8; 1024];
    loop {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&bytes);
        if let Some(headers_end) = text.find("\r\n\r\n") {
            let content_length = text[..headers_end]
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(str::to_string)
                })
                .and_then(|raw| raw.parse::<usize>().ok())
                .unwrap_or(0);
            if bytes.len() >= headers_end + 4 + content_length {
                break;
            }
        }
    }
    String::from_utf8(bytes).unwrap()
}

#[cfg(feature = "test-seam")]
fn respond(stream: &mut std::net::TcpStream, body: &str) {
    respond_status(stream, "200 OK", body);
}

#[cfg(feature = "test-seam")]
fn respond_status(stream: &mut std::net::TcpStream, status: &str, body: &str) {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .unwrap();
}

#[test]
fn login_methods_prints_the_offline_recording_without_touching_state() {
    let home = platform::tempdir();
    let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
    #[cfg(feature = "test-seam")]
    command.arg("--base-url").arg("not-an-account-origin");
    let output = command
        .args(["login", "--methods"])
        .env("HOME", home.path())
        .env("LOCALAPPDATA", home.path())
        .env(platform::STATE_ENV, home.path())
        .env("CK_AUTH_BIN", home.path().join("missing-vault"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    // The same line as before `--new` existed.
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        include_str!("fixtures/login-email-json-v1/methods.jsonl")
    );
    assert!(output.stderr.is_empty());
    assert!(fs::read_dir(home.path()).unwrap().next().is_none());
}

/// A new computer may show a code only when the account service says that it works for everybody.
#[cfg(feature = "test-seam")]
#[test]
fn login_methods_offers_a_code_only_when_it_works_for_everybody() {
    use std::io::{Read, Write};

    let without = include_str!("fixtures/login-email-json-v1/methods.jsonl");
    let with = include_str!("fixtures/login-pair-new-computer-v1/methods.jsonl");
    let ok = |body: &str| ("200 OK", Some(body.to_owned()));
    let hangs = || ("", None);
    for ((status, body), trial, expected) in [
        (ok(r#"{"open":"on"}"#), None, with),
        (ok(r#"{"open":"on","since_ms":1}"#), None, with),
        (ok(r#"{"open":"on"}"#), Some("1"), with),
        (ok(r#"{"open":"some"}"#), None, without),
        (ok(r#"{"open":"some"}"#), Some("0"), without),
        (ok(r#"{"open":"some"}"#), Some("1"), with),
        (ok(r#"{"open":"off"}"#), Some("1"), without),
        (ok(r#"{"open":"later"}"#), Some("1"), without),
        (ok("on"), Some("1"), without),
        (
            ("404 Not Found", Some(r#"{"open":"on"}"#.to_owned())),
            Some("1"),
            without,
        ),
        (hangs(), Some("1"), without),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let reply = body.clone();
        let service = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut part = [0; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                let read = stream.read(&mut part).unwrap();
                assert_ne!(read, 0, "the request ended early");
                request.extend_from_slice(&part[..read]);
            }
            match reply {
                Some(body) => write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap(),
                // Stays open until the program has given up.
                None => drop(stream.read(&mut part)),
            }
            String::from_utf8(request).unwrap()
        });
        let home = tempfile::tempdir().unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command
            .args(["login", "--methods", "--new"])
            .env(platform::STATE_ENV, home.path())
            .env("CK_ACCOUNT_TEST_ADDS_ORIGIN", &origin)
            .env_remove("CK_ACCOUNT_ADD_TRIAL");
        if let Some(trial) = trial {
            command.env("CK_ACCOUNT_ADD_TRIAL", trial);
        }
        let output = command.output().unwrap();
        let case = format!("{status} {body:?} {trial:?}");
        assert_eq!(output.status.code(), Some(0), "{case}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            expected,
            "{case}"
        );
        assert!(output.stderr.is_empty(), "{case}");
        let request = service.join().unwrap().to_ascii_lowercase();
        assert!(request.starts_with("get /v1/adds http/1.1\r\n"), "{case}");
        assert!(!request.contains("authorization:"), "{case}");
    }
}

/// Released apps take a line that comes after a second for one without any method.
#[cfg(feature = "test-seam")]
#[test]
fn plain_login_methods_never_asks_the_account_service() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["login", "--methods"])
        .env(
            "CK_ACCOUNT_TEST_ADDS_ORIGIN",
            format!("http://{}", listener.local_addr().unwrap()),
        )
        .env("CK_ACCOUNT_ADD_TRIAL", "1")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        include_str!("fixtures/login-email-json-v1/methods.jsonl")
    );
    let error = listener.accept().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
}

#[test]
fn login_methods_conflicts_with_all_login_options() {
    for flags in [
        &["--method", "email"][..],
        &["--account", "example@example.test"],
        &["--paste"],
        &["--no-browser"],
        &["--pair"],
        &["--finish"],
        &["--pair", "--json"],
        &["--pair", "--json", "--signed-in"],
        &["--pair", "--resume"],
        &["--pair", "--json", "--new"],
        &["--new", "--name", "Build server"],
    ] {
        for leading in [false, true] {
            if leading && !matches!(flags[0], "--paste" | "--no-browser") {
                continue;
            }
            let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
            if leading {
                command.args(flags).args(["login", "--methods"]);
            } else {
                command.args(["login", "--methods"]).args(flags);
            }
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(2), "option: {}", flags[0]);
            assert!(output.stdout.is_empty());
            assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with"));
        }
    }
}

#[test]
fn login_help_explains_when_email_can_add_a_computer() {
    let help = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["login", "--help"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains(
        "Email can add a computer only when the account asks one of its devices for approval."
    ));
    assert!(text.contains("--paste"));
    // `ck setup` runs `login --pair` on a new computer, so the flag is part of
    // the documented command now that the account service serves pairing.
    assert!(text.contains("--pair"));
    assert!(!text.contains("--output"));
}

/// Rendezvous device enrollment accepts only a token from a person who just signed in,
/// so `human-token` must run an ordinary sign-in (no `intent`, no machine key, no vault)
/// and leave the token only in the owner-only file it was asked for.
#[test]
fn human_token_runs_an_ordinary_sign_in_and_writes_only_the_owner_only_file() {
    const TOKEN: &str = "human.account.jwt";
    let server = email_server(json!({"status":"complete", "account_jwt":TOKEN}).to_string());

    // The writer refuses any symlink in the path, and macOS's temp dir sits under /var,
    // a symlink to /private/var, so root the test at the resolved path.
    let home = platform::tempdir();
    let output = home.path().join("nested/enroll.jwt");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["--base-url", &server.base, "human-token"])
        .args(["--method", "email", "--email", "person@example.com"])
        .arg("--output")
        .arg(&output)
        .env("HOME", home.path())
        .env("LOCALAPPDATA", home.path())
        .env_remove("XDG_STATE_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"11111111\n")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    server.finish();
    assert!(!String::from_utf8_lossy(&result.stdout).contains(TOKEN));
    assert!(!String::from_utf8_lossy(&result.stderr).contains(TOKEN));

    // The writer ends the file with a newline, as the login-state file always has.
    assert_eq!(fs::read_to_string(&output).unwrap(), format!("{TOKEN}\n"));
    platform::assert_private_file(&output);
    platform::assert_private_dir(output.parent().unwrap());
    // No other copy: the default login-state file is never written.
    assert!(!home
        .path()
        .join(".local/state/cortexkit/account/account.jwt")
        .exists());
    assert!(!home.path().join("cortexkit/account/account.jwt").exists());
}

#[test]
fn human_token_refuses_stdout_and_requires_an_output_file() {
    for args in [
        vec!["human-token", "--output", "-"],
        vec!["human-token"],
        vec![
            "human-token",
            "--output",
            "token.jwt",
            "--signin-context-output",
            "-",
        ],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(["--base-url", "http://127.0.0.1:9"])
            .args(&args)
            .output()
            .unwrap();
        assert!(!result.status.success(), "{args:?} must be refused");
    }
}

const HUMAN_JWT: &str = "human.account.jwt";
const SIGNIN_CONTEXT: &str = "eyJ2IjoxfQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// A private directory to sign in with as HOME. The writer refuses any symlink in the
/// path and macOS's temp dir sits under /var, a symlink to /private/var, so it is rooted
/// at the resolved temp path, or at `CK_ACCOUNT_TEST_HOME_ROOT` when a checkout whose
/// own temp dir the machine keeps off limits wants to point somewhere else.
fn human_token_temp() -> tempfile::TempDir {
    let base = std::env::var_os("CK_ACCOUNT_TEST_HOME_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().canonicalize().unwrap())
        .canonicalize()
        .unwrap();
    platform::tempdir_in(&base)
}

/// If the command exits before sending a request, `finish` reports the missing step
/// instead of waiting for a connection that will never come.
fn email_server(verify_body: String) -> StandIn {
    StandIn::new(vec![
        Step::new(
            "POST",
            "/v1/login/email/start",
            json!({"login_handle":"human-flow", "status":"sent", "expires_in":600}),
        )
        .expect(|request| {
            assert_eq!(request.body()["email"], "person@example.com");
            assert!(request.body().get("intent").is_none());
        }),
        Step::new("POST", "/v1/login/verify", Value::Null)
            .raw_reply(verify_body)
            .expect(|request| {
                assert_eq!(request.body()["login_handle"], "human-flow");
                assert_eq!(request.body()["code"], "11111111");
            }),
    ])
}

/// Runs one ordinary email sign-in against a stand-in that answers the verify call with
/// `verify_body`; `extra_args` before the shared context path stand in for the flag name.
fn sign_in_with_verify_reply(
    verify_body: String,
    extra_args: &[&str],
    temp: &tempfile::TempDir,
) -> (std::process::Output, std::path::PathBuf, std::path::PathBuf) {
    let server = email_server(verify_body);

    let home = temp.path();
    let jwt_path = home.join("secrets/account.jwt");
    let context_path = home.join("secrets/enroll.context");
    let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
    command
        .args(["--base-url", &server.base, "human-token"])
        .args(["--method", "email", "--email", "person@example.com"])
        .arg("--output")
        .arg(&jwt_path)
        .env("HOME", home)
        .env("LOCALAPPDATA", home)
        .env_remove("XDG_STATE_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The context path is passed only with the flag, because the flag's value is the
    // path: without it there is no argument to pass.
    if !extra_args.is_empty() {
        command.args(extra_args).arg(&context_path);
    }
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"11111111\n")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    server.finish();
    (result, jwt_path, context_path)
}

fn assert_neither_secret_reached_output(result: &std::process::Output) {
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    for secret in [HUMAN_JWT, SIGNIN_CONTEXT] {
        assert!(!stdout.contains(secret), "stdout carried a secret");
        assert!(!stderr.contains(secret), "stderr carried a secret");
    }
}

/// An enforced account refuses enrollment without the sign-in context the login reply
/// carries, so the flag must put it in an owner-only file the enroll command can read.
#[test]
fn human_token_writes_the_signin_context_it_was_asked_for() {
    let verify = format!(
        r#"{{"status":"complete","account_jwt":"{HUMAN_JWT}","signin_context":"{SIGNIN_CONTEXT}"}}"#
    );
    let temp = human_token_temp();
    let (result, jwt_path, context_path) =
        sign_in_with_verify_reply(verify, &["--signin-context-output"], &temp);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{stderr}");
    assert_neither_secret_reached_output(&result);

    // Both files hold exactly what the server sent, followed by the writer's newline.
    assert_eq!(
        fs::read_to_string(&jwt_path).unwrap(),
        format!("{HUMAN_JWT}\n")
    );
    assert_eq!(
        fs::read_to_string(&context_path).unwrap(),
        format!("{SIGNIN_CONTEXT}\n")
    );
    for path in [&jwt_path, &context_path] {
        platform::assert_private_file(path);
    }
    platform::assert_private_dir(context_path.parent().unwrap());
    // The person is told the pair expires and how to use it.
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        stdout.contains(&format!(
            "Sign-in context written securely to {}",
            context_path.display()
        )),
        "{stdout}"
    );
    assert!(stdout.contains("five minutes"), "{stdout}");
    assert!(stdout.contains("--signin-context-file"), "{stdout}");
}

/// Without the flag nothing new is written and only the token is reported, so scripts
/// that ask only for a token behave exactly as they did.
#[test]
fn human_token_without_the_flag_writes_only_the_token() {
    let verify = format!(
        r#"{{"status":"complete","account_jwt":"{HUMAN_JWT}","signin_context":"{SIGNIN_CONTEXT}"}}"#
    );
    let temp = human_token_temp();
    let (result, jwt_path, context_path) = sign_in_with_verify_reply(verify, &[], &temp);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{stderr}");
    assert_neither_secret_reached_output(&result);
    assert_eq!(
        fs::read_to_string(&jwt_path).unwrap(),
        format!("{HUMAN_JWT}\n")
    );
    assert!(!context_path.exists(), "no context file may be written");
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(!stdout.contains("Sign-in context"), "{stdout}");
}

/// A reply missing the requested context cannot replace either half of an older pair.
#[test]
fn human_token_leaves_both_outputs_untouched_if_context_is_missing() {
    let verify = format!(r#"{{"status":"complete","account_jwt":"{HUMAN_JWT}"}}"#);
    let temp = human_token_temp();
    use cortexkit_account_cli::secret_file::write_secret_atomic;
    write_secret_atomic(&temp.path().join("secrets/account.jwt"), b"previous JWT").unwrap();
    write_secret_atomic(
        &temp.path().join("secrets/enroll.context"),
        b"previous context",
    )
    .unwrap();
    let (result, jwt_path, context_path) =
        sign_in_with_verify_reply(verify, &["--signin-context-output"], &temp);
    assert!(!result.status.success(), "a missing context must fail");
    assert_neither_secret_reached_output(&result);
    assert_eq!(fs::read_to_string(&jwt_path).unwrap(), "previous JWT\n");
    assert_eq!(
        fs::read_to_string(&context_path).unwrap(),
        "previous context\n"
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains(
            "the account service sent no sign-in context; enforced enrollment will be refused"
        ),
        "{stderr}"
    );
}

/// Only the sealed `payload.signature` pair the service mints is accepted, so a value
/// that cannot be one is a protocol error and is never written anywhere.
#[test]
fn human_token_refuses_a_malformed_signin_context() {
    // One over the service's 4096-byte cap, built so each segment still decodes: only
    // the length is wrong.
    let over_cap = format!("{}.{}", "A".repeat(4000), "A".repeat(96));
    assert_eq!(over_cap.len(), 4097);
    let malformed = [
        "",
        "not-a-sealed-context",
        "only-one-segment",
        "three.segments.here",
        "eyJ2IjoxfQ.",
        ".AAAAAAAA",
        "eyJ2IjoxfQ.AAAA.AAAA",
        "eyJ2IjoxfQ==.AAAAAAAA",
        "eyJ2Ijox fQ.AAAAAAAA",
        over_cap.as_str(),
    ];
    for value in malformed {
        let verify = format!(
            r#"{{"status":"complete","account_jwt":"{HUMAN_JWT}","signin_context":"{value}"}}"#
        );
        let temp = human_token_temp();
        let (result, jwt_path, context_path) =
            sign_in_with_verify_reply(verify, &["--signin-context-output"], &temp);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success(), "{value:?} must be refused");
        assert!(
            stderr.contains("returned malformed JSON"),
            "{value:?}: {stderr}"
        );
        assert_neither_secret_reached_output(&result);
        assert!(!context_path.exists(), "{value:?} wrote a context file");
        // The ill-formed reply is refused before anything is saved, so no token leaks
        // into a file either.
        assert!(!jwt_path.exists(), "{value:?} wrote a token file");
    }
}

#[test]
fn token_and_link_outputs_are_checked_before_the_first_request() {
    let temp = human_token_temp();
    let destination = temp.path().join("not-a-file");
    fs::create_dir(&destination).unwrap();
    for args in [
        &[
            "human-token",
            "--method",
            "email",
            "--email",
            "person@example.com",
        ][..],
        &["link", "--primary", "email", "--secondary", "google"][..],
    ] {
        let server = StandIn::new(vec![]);
        let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(["--base-url", &server.base, "--no-browser"])
            .args(args)
            .arg("--output")
            .arg(&destination)
            .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("non-file"));
        assert!(
            server.requests().is_empty(),
            "a refused output sent a request"
        );
        server.finish();
    }
}

#[test]
#[cfg(unix)]
fn shared_output_folder_is_refused_before_token_or_link_requests() {
    use std::os::unix::fs::PermissionsExt;

    let temp = human_token_temp();
    let shared = temp.path().join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    for args in [
        &[
            "human-token",
            "--method",
            "email",
            "--email",
            "person@example.com",
        ][..],
        &["link", "--primary", "github", "--secondary", "google"][..],
    ] {
        let server = StandIn::new(vec![]);
        let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(["--base-url", &server.base, "--no-browser"])
            .args(args)
            .arg("--output")
            .arg(shared.join("written"))
            .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains(&shared.display().to_string()), "{stderr}");
        assert!(server.requests().is_empty(), "{args:?} sent a request");
        server.finish();
    }
}

#[test]
fn browser_sign_in_retries_only_the_poll_after_disconnect_busy_and_unavailable() {
    let poll = |reply| {
        Step::new("POST", "/v1/login/poll", reply).expect(|request| {
            assert!(request.body()["login_handle"] == "browser-flow");
        })
    };
    let server = StandIn::new(vec![
        Step::new(
            "POST",
            "/v1/login/start",
            json!({"login_handle":"browser-flow", "user_code":"GOOG-CODE", "verification_uri":"https://www.google.com/device", "interval":1, "expires_in":30}),
        ),
        poll(Value::Null).disconnect(),
        poll(Value::Null)
            .refusal(429, "rate_limited")
            .header("Retry-After", "1"),
        poll(Value::Null).status(502).raw_reply("Bad Gateway"),
        poll(Value::Null).refusal(503, "authentication_unavailable"),
        poll(json!({"status":"complete", "account_jwt":HUMAN_JWT})),
    ]);
    let temp = human_token_temp();
    let path = temp.path().join("token");
    let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            &server.base,
            "--no-browser",
            "human-token",
            "--method",
            "google",
            "--output",
        ])
        .arg(&path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "a short outage ended browser sign-in"
    );
    assert!(fs::read_to_string(path).unwrap().trim() == HUMAN_JWT);
    assert_neither_secret_reached_output(&output);
    server.finish();
}

#[test]
fn link_refuses_redirected_stdin_before_network_access() {
    let temp = human_token_temp();
    let result = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            "http://127.0.0.1:9",
            "link",
            "--primary",
            "github",
            "--secondary",
            "google",
        ])
        .env("HOME", temp.path())
        .env("LOCALAPPDATA", temp.path())
        .env_remove("XDG_STATE_HOME")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("requires an interactive terminal"),
        "{stderr}"
    );
    assert!(!stderr.contains("connection"), "{stderr}");
}

#[tokio::test]
async fn remote_error_messages_never_reach_output() {
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/enroll/start",
        json!({"error":"provider_error", "message":"secret.account.jwt"}),
    )
    .status(502)]);
    let error = server
        .client()
        .post::<serde_json::Value, _>("/v1/machine/enroll/start", &serde_json::json!({}))
        .await
        .unwrap_err();
    server.finish();
    assert!(error.to_string().contains("provider_error"));
    assert!(!error.to_string().contains("secret.account.jwt"));
}

#[cfg(feature = "test-seam")]
fn request_body(request: &str) -> Value {
    serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap()
}

#[cfg(feature = "test-seam")]
fn unsigned_jwt(payload: Value) -> String {
    format!(
        "{}.{}.AA",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap()),
    )
}

#[cfg(feature = "test-seam")]
fn verify_client_proof(
    public_key: &str,
    body: &Value,
    action: u8,
    jti: &str,
    handle: &str,
    method: &str,
) {
    let key_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(public_key)
        .unwrap()
        .try_into()
        .unwrap();
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(body["client_nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let signature = Signature::from_slice(
        &URL_SAFE_NO_PAD
            .decode(body["client_signature"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let mut transcript = b"cortexkit-account/link-client-proof/v1\0".to_vec();
    transcript.push(action);
    for field in [jti, handle, method] {
        transcript.extend_from_slice(&(field.len() as u32).to_be_bytes());
        transcript.extend_from_slice(field.as_bytes());
    }
    transcript.extend_from_slice(&nonce);
    VerifyingKey::from_bytes(&key_bytes)
        .unwrap()
        .verify(&transcript, &signature)
        .unwrap();
}

/// The whole `ck account link` ceremony against a stand-in that answers the commit
/// request with `commit_reply`. Returns the finished process output, the path the
/// ceremony asked the program to write its session to, and the temporary directory that
/// holds it. The directory is deleted when that value is dropped, so a caller that reads
/// the session file keeps it alive until then.
#[cfg(feature = "test-seam")]
fn run_link(commit_reply: String) -> (std::process::Output, std::path::PathBuf, tempfile::TempDir) {
    run_link_with_status("200 OK", commit_reply)
}

#[cfg(feature = "test-seam")]
fn run_link_with_status(
    status: &'static str,
    commit_reply: String,
) -> (std::process::Output, std::path::PathBuf, tempfile::TempDir) {
    run_link_until_commit(None::<fn(&mut TcpStream)>, move |mut stream, _| {
        respond_status(&mut stream, status, &commit_reply);
    })
}

#[cfg(feature = "test-seam")]
fn run_link_until_commit(
    mut recovery: Option<impl FnOnce(&mut TcpStream) + Send + 'static>,
    finish: impl FnOnce(TcpStream, &Path) + Send + 'static,
) -> (std::process::Output, std::path::PathBuf, tempfile::TempDir) {
    const HANDLE: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const AUTH_JTI: &str = "auth-operation-jti";
    const LINK_JTI: &str = "link-operation-jti";

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let temp = human_token_temp();
    let output_path = temp.path().join("state/account.jwt");
    let server_output_path = output_path.clone();
    let (exited, done) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let (mut prepare_stream, _) = listener.accept().unwrap();
        let prepare_request = read_request(&mut prepare_stream);
        assert!(prepare_request.starts_with("POST /v1/account/link/prepare "));
        let prepare_body = request_body(&prepare_request);
        let public_key = prepare_body["client_pubkey"].as_str().unwrap().to_string();
        assert_eq!(prepare_body["secondary_method"], "google");
        respond(
            &mut prepare_stream,
            &json!({"link_handle": HANDLE, "expires_in": 300}).to_string(),
        );

        let (mut primary_start_stream, _) = listener.accept().unwrap();
        let primary_start = read_request(&mut primary_start_stream);
        let primary_start_body = request_body(&primary_start);
        assert_eq!(primary_start_body["intent"], "link_primary");
        assert!(primary_start_body["link_handle"] == HANDLE);
        respond(
            &mut primary_start_stream,
            r#"{"login_handle":"primary-flow","status":"sent","expires_in":600}"#,
        );

        let (mut primary_verify_stream, _) = listener.accept().unwrap();
        let primary_verify = request_body(&read_request(&mut primary_verify_stream));
        assert!(primary_verify["code"] == "11111111");
        let authorization = unsigned_jwt(json!({
            "jti": AUTH_JTI,
            "link_handle": HANDLE,
            "secondary_method": "google",
            "primary_method": "email",
            "primary_email": "primary@example.com",
            "client_pubkey": public_key.clone(),
        }));
        respond(
            &mut primary_verify_stream,
            &json!({"status": "complete", "link_authorization": authorization}).to_string(),
        );

        let (mut secondary_start_stream, _) = listener.accept().unwrap();
        let secondary_start = request_body(&read_request(&mut secondary_start_stream));
        verify_client_proof(&public_key, &secondary_start, 1, AUTH_JTI, HANDLE, "google");
        respond(
            &mut secondary_start_stream,
            r#"{"login_handle":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB","user_code":"GOOG-CODE","verification_uri":"https://www.google.com/device","interval":1,"expires_in":30}"#,
        );

        let (mut poll_stream, _) = listener.accept().unwrap();
        let request = read_request(&mut poll_stream);
        assert!(request.starts_with("POST /v1/login/poll "));
        assert!(request_body(&request)["login_handle"] == HANDLE);
        respond(
            &mut poll_stream,
            r#"{"status":"confirmation_required","confirmation":"email","email_hint":"s***@example.com"}"#,
        );

        let (mut secondary_verify_stream, _) = listener.accept().unwrap();
        let secondary_verify = request_body(&read_request(&mut secondary_verify_stream));
        assert!(secondary_verify["code"] == "22222222");
        verify_client_proof(
            &public_key,
            &secondary_verify,
            2,
            AUTH_JTI,
            HANDLE,
            "google",
        );
        let link_token = unsigned_jwt(json!({
            "jti": LINK_JTI,
            "link_handle": HANDLE,
            "secondary_method": "google",
            "secondary_email": "secondary@example.com",
            "primary_method": "email",
            "primary_email": "primary@example.com",
        }));
        respond(
            &mut secondary_verify_stream,
            &json!({"status": "complete", "link_token": link_token}).to_string(),
        );

        let (mut commit_stream, _) = listener.accept().unwrap();
        let request = read_request(&mut commit_stream);
        assert!(request.starts_with("POST /v1/account/link "));
        let commit = request_body(&request);
        let body_bytes = request.split_once("\r\n\r\n").unwrap().1;
        assert!(commit["link_token"] == link_token);
        verify_client_proof(&public_key, &commit, 3, LINK_JTI, HANDLE, "google");
        finish(commit_stream, &server_output_path);

        // Keep accepting until the child exits, so an extra send can't hide
        // behind a connection refusal from this stand-in.
        listener.set_nonblocking(true).unwrap();
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let reply = recovery
                        .take()
                        .expect("unexpected request after link commit");
                    stream.set_nonblocking(false).unwrap();
                    let request = read_request(&mut stream);
                    assert!(request.starts_with("POST /v1/account/link "));
                    let repeated_body = request.split_once("\r\n\r\n").unwrap().1;
                    assert!(
                        body_bytes == repeated_body,
                        "the retry changed the commit body"
                    );
                    reply(&mut stream);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("could not check for another link request: {error}"),
            }
            match done.recv_timeout(std::time::Duration::from_millis(5)) {
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                _ => break,
            }
        }
        assert!(recovery.is_none(), "the link commit was not retried");
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            &format!("http://{address}"),
            "--no-browser",
            "link",
            "--primary",
            "email",
            "--secondary",
            "google",
            "--primary-email",
            "primary@example.com",
            "--output",
            output_path.to_str().unwrap(),
        ])
        .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
        // Before the date in the recorded link.
        .env("CK_ACCOUNT_TEST_NOW_MS", "1800000000000")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"LINK\n11111111\n22222222\nLINK\n")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    let _ = exited.send(());
    server.join().unwrap();
    (result, output_path, temp)
}

#[cfg(feature = "test-seam")]
const COMMITTED_LINK: &str = r#"{"status":"committed","operation_id":"link-operation-jti","account_id":"01PRIMARY","absorbed_account_id":"01SECONDARY","primary_method":"email","secondary_method":"google","account_jwt":"final.account.jwt"}"#;

#[cfg(feature = "test-seam")]
#[test]
fn link_recovers_a_lost_reply_with_the_same_commit_body() {
    let first_replies: [fn(TcpStream, &Path); 5] = [
        |_, _| {},
        |mut stream, _| respond(&mut stream, "not JSON"),
        |mut stream, _| {
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{{"
            )
            .unwrap();
        },
        |mut stream, _| {
            let len = 1024 * 1024 + 1;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let _ = stream.write_all(&vec![b' '; len]);
        },
        |mut stream, _| {
            respond_status(
                &mut stream,
                "503 Service Unavailable",
                r#"{"error":"authentication_unavailable"}"#,
            )
        },
    ];
    for (case, first) in first_replies.into_iter().enumerate() {
        let (output, path, _temp) = run_link_until_commit(
            Some(|stream: &mut TcpStream| respond(stream, COMMITTED_LINK)),
            first,
        );
        assert!(output.status.success(), "recovery case {case} failed");
        assert!(fs::read_to_string(path).unwrap().trim() == "final.account.jwt");
        assert_link_recovery_reported(&output);
    }
}

#[cfg(feature = "test-seam")]
#[test]
fn link_warns_if_both_commit_replies_are_lost() {
    let (output, path, _temp) = run_link_until_commit(Some(|_: &mut TcpStream| {}), |_, _| {});
    assert_link_reply_lost(&output, &path);
}

#[cfg(feature = "test-seam")]
#[test]
fn an_expired_result_after_a_lost_commit_reply_leaves_the_link_uncertain() {
    let (output, path, _temp) = link_with_recovery_refusal("410 Gone", "result_expired");
    assert_link_reply_lost(&output, &path);
}

#[cfg(feature = "test-seam")]
#[test]
fn link_recovery_only_uses_refusals_that_rule_out_an_earlier_commit() {
    for (status, error) in [
        ("401 Unauthorized", "auth_failed"),
        ("409 Conflict", "account_in_use"),
    ] {
        let (output, path, _temp) = link_with_recovery_refusal(status, error);
        assert_eq!(output.status.code(), Some(1));
        assert_link_recovery_reported(&output);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(&format!("[{error}]")));
        assert!(!stderr.contains("The link may have succeeded"));
        assert!(!path.exists());
    }
    for (status, error) in [
        ("429 Too Many Requests", "rate_limited"),
        ("503 Service Unavailable", "approval_unavailable"),
        ("409 Conflict", "account_deletion_pending"),
        ("403 Forbidden", "account_deleted"),
        ("409 Conflict", "primary_not_active"),
        ("409 Conflict", "secondary_not_active"),
        ("403 Forbidden", "account_not_active"),
        ("409 Conflict", "unknown_refusal"),
    ] {
        let (output, path, _temp) = link_with_recovery_refusal(status, error);
        assert_link_reply_lost(&output, &path);
    }
}

#[cfg(feature = "test-seam")]
fn link_with_recovery_refusal(
    status: &'static str,
    error: &'static str,
) -> (std::process::Output, std::path::PathBuf, tempfile::TempDir) {
    run_link_until_commit(
        Some(move |stream: &mut TcpStream| {
            respond_status(stream, status, &json!({"error":error}).to_string())
        }),
        |_, _| {},
    )
}

#[cfg(feature = "test-seam")]
#[test]
fn a_committed_replay_without_a_session_is_still_a_known_link() {
    for (error, message) in [
        ("fresh_login_required", "the merge is already recorded"),
        (
            "primary_not_active",
            "The link was recorded, but the primary account is not active",
        ),
    ] {
        let (output, path, _temp) = run_link_until_commit(
            Some(move |stream: &mut TcpStream| {
                respond(stream, &json!({"status":"committed", "operation_id":"link-operation-jti", "error_code":error}).to_string());
            }),
            |_, _| {},
        );
        assert_eq!(output.status.code(), Some(1));
        assert_link_recovery_reported(&output);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message));
        assert!(!stderr.contains("The link may have succeeded"));
        assert!(!path.exists());
    }
}

#[cfg(feature = "test-seam")]
fn assert_link_recovery_reported(output: &std::process::Output) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr
            .matches("The answer got lost on the way. Asking for it again.")
            .count(),
        1
    );
}

#[cfg(feature = "test-seam")]
fn assert_link_reply_lost(output: &std::process::Output, path: &Path) {
    assert_eq!(output.status.code(), Some(1));
    assert_link_recovery_reported(output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("The link may have succeeded"));
    assert!(stderr.contains("Sign in once and check your account's sign-in methods."));
    assert!(!stderr.contains("try again"));
    assert!(!path.exists());
}

#[cfg(feature = "test-seam")]
#[test]
fn link_reports_success_if_the_rechecked_session_output_became_unsafe() {
    let (output, path, _temp) =
        run_link_until_commit(None::<fn(&mut TcpStream)>, |mut stream, path| {
            // This destination was absent during preflight. It must not be overwritten now.
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::create_dir(path).unwrap();
            respond(&mut stream, COMMITTED_LINK);
        });
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("Account JWT written securely"));
    assert!(!stdout.contains("01PRIMARY") && !stdout.contains("01SECONDARY"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("The link succeeded, but the session file could not be saved"));
    assert!(stderr.contains("ck account human-token --output"));
    assert!(!stderr.contains("final.account.jwt"));
    assert!(path.is_dir());
}

#[cfg(feature = "test-seam")]
#[test]
fn link_surfaces_deletion_refusals_without_persisting_a_session() {
    for (status, error, code, next) in [
        ("403 Forbidden", "account_deleted", 5, "ck account forget"),
        (
            "409 Conflict",
            "account_deletion_pending",
            6,
            "ck account delete --cancel",
        ),
    ] {
        let (output, path, _temp) =
            run_link_with_status(status, json!({"error":error}).to_string());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{stderr}");
        assert!(stderr.contains(next), "{stderr}");
        assert!(!path.exists());
    }
}

#[cfg(feature = "test-seam")]
#[test]
fn link_says_how_to_confirm_an_email_address_when_an_account_has_none() {
    let (output, path, _temp) = run_link_with_status(
        "409 Conflict",
        json!({"error": "security_email_unavailable"}).to_string(),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("CortexKit has no confirmed email address for one of the two accounts, so it can't send the warning that this step needs. Sign in to that account with an email code once, then try again."), "{stderr}");
    assert!(!path.exists());
}

/// An account that holds something isn't merged away.
#[cfg(feature = "test-seam")]
#[test]
fn a_link_to_an_account_in_use_says_that_nothing_was_changed() {
    let (output, path, _temp) = run_link_with_status(
        "409 Conflict",
        json!({"error": "account_in_use"}).to_string(),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("Nothing was changed. If you want to keep that account, start there and add the other way to sign in to it."), "{stderr}");
    assert!(!path.exists());
}

#[cfg(feature = "test-seam")]
#[test]
fn full_link_cli_uses_all_three_sender_proofs_and_persists_only_final_jwt() {
    let reply = String::from(
        r#"{"status":"committed","operation_id":"link-operation-jti","account_id":"01PRIMARY","absorbed_account_id":"01SECONDARY","primary_method":"email","secondary_method":"google","account_jwt":"final.account.jwt"}"#,
    );
    let (result, output_path, _temp) = run_link(reply);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    // The program reports that it saved the session, and the success line names both
    // sides of the merge.
    assert!(
        output.contains("Account JWT written securely to "),
        "{output}"
    );
    assert!(
        output.contains("You can now sign in to your account with Google, too. Account 01PRIMARY (operation link-operation-jti).\nThe separate account 01SECONDARY that it opened is gone."),
        "{output}"
    );
    // Before the first LINK the person reads what becomes of an account behind the new way.
    assert!(
        output.contains("This adds Google to the account that you open with an emailed code.")
            && output
                .contains("the other account is deleted, and its computers have to join again"),
        "{output}"
    );
    assert!(!output.contains("passkey"), "{output}");
    // The session file holds the final token followed by a newline, and nothing else, at
    // the path the program reports.
    assert!(
        output.contains(&format!(
            "Account JWT written securely to {}",
            output_path.display()
        )),
        "{output}"
    );
    assert_eq!(
        fs::read_to_string(&output_path).unwrap(),
        "final.account.jwt\n"
    );
    // The token itself, the link authorization and the link token never reach output.
    assert!(!output.contains("final.account.jwt"));
    assert!(!output.contains("link_authorization"));
    assert!(!output.contains("link_token"));
}

/// A recorded service reply for one `/v1/account/link` case, exactly as the server sent it.
#[cfg(feature = "test-seam")]
fn recorded_link_reply(case: &str) -> String {
    let bytes = fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/device-approval-server/machine-replies.json"),
    )
    .unwrap();
    let cases: Vec<Value> = serde_json::from_slice(&bytes).unwrap();
    cases
        .iter()
        .find(|reply| reply["route"] == "POST /v1/account/link" && reply["case"] == case)
        .unwrap_or_else(|| panic!("no recorded /v1/account/link reply for {case}"))["reply_bytes"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// A merge committed while the primary account is no longer active comes back with
/// `error_code: "primary_not_active"` and no `account_jwt`. The merge happened, but there
/// is no session to save, so the person gets one plain sentence and a failed exit, and
/// never the success line.
#[cfg(feature = "test-seam")]
#[test]
fn a_committed_link_with_an_inactive_primary_reports_no_session_and_never_success() {
    let (result, output_path, _temp) = run_link(recorded_link_reply(
        "committed replay, primary no longer active",
    ));
    let stdout = String::from_utf8_lossy(&result.stdout).to_string();
    let stderr = String::from_utf8_lossy(&result.stderr).to_string();
    assert!(!result.status.success(), "no session means a failed exit");
    assert!(
        !stdout.contains("You can now sign in to your account"),
        "the success line must never print: {stdout}"
    );
    assert!(
        stderr.contains(
            "The link was recorded, but the primary account is not active, so no session was saved."
        ),
        "{stderr}"
    );
    assert!(
        !stderr.contains("committed result omitted"),
        "the reply is explained, not reported as a bare omission: {stderr}"
    );
    assert!(
        stderr.contains("Sign in to the primary account again once it is active."),
        "{stderr}"
    );
    assert!(
        !stdout.contains("Account JWT written securely"),
        "no session may be written: {stdout}"
    );
    assert!(!output_path.exists(), "no session file may exist");
}

/// An account with a device is never linked at once: the service answers with the time at
/// which it links the two by itself. That is a success, and the person reads when it
/// happens, what works until then, and how to stop it.
#[cfg(feature = "test-seam")]
#[test]
fn a_link_that_waits_says_when_it_happens_and_how_to_stop_it() {
    let recorded = fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/device-approval-server/merge-list-replies.json"),
    )
    .unwrap();
    let cases: Vec<Value> = serde_json::from_slice(&recorded).unwrap();
    let list = cases
        .iter()
        .find(|case| case["case"] == "two-item")
        .unwrap();
    let list: Value = serde_json::from_str(list["reply_bytes"].as_str().unwrap()).unwrap();
    let mut merge = list["merges"][1].clone();
    assert_eq!(merge["state"], "pending");
    let run = |status: &str, merge: &Value| {
        let (result, session, _temp) =
            run_link(json!({"status": status, "merge": merge}).to_string());
        assert!(!session.exists(), "there is no session yet");
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).to_string();
        (
            result.status.success(),
            text(&result.stdout),
            text(&result.stderr),
        )
    };

    let (success, stdout, stderr) = run("pending", &merge);
    assert!(success, "{stderr}");
    for part in [
        "The two aren't linked yet.",
        "They are linked by themselves at ",
        " unless cancelled. You don't need to run anything again.",
        "Until then, sign in to your account with email code. Afterwards, Google works, too.",
        "ck account link cancel 01ARZ3NDEKTSV4RRFFQ69G5FAX",
        "No session was written, because the accounts aren't linked yet.",
    ] {
        assert!(stdout.contains(part), "{part}: {stdout}");
    }

    // Waiting alone doesn't end this hold, so no time may be promised.
    merge["automatic_hold"] = json!("recipient_unusable");
    let (success, stdout, _) = run("pending", &merge);
    assert!(success);
    assert!(
        stdout.contains("This can't finish by itself yet, because one of your computers hasn't fetched the warning. Run `ck account devices list` on each of your computers."),
        "{stdout}"
    );
    assert!(!stdout.contains("by themselves"), "{stdout}");

    merge["automatic_hold"] = Value::Null;
    merge["state"] = json!("cancelled");
    let (success, _, stderr) = run("cancelled", &merge);
    assert!(!success);
    assert!(stderr.contains("This link was cancelled"), "{stderr}");
}

/// The ordinary committed reply still prints the success line and saves the session, so
/// the sentence above is about that one reply and not about links in general.
#[cfg(feature = "test-seam")]
#[test]
fn a_committed_link_with_a_live_primary_still_prints_success_and_saves_the_session() {
    let (result, output_path, _temp) = run_link(recorded_link_reply("committed"));
    let stdout = String::from_utf8_lossy(&result.stdout).to_string();
    let stderr = String::from_utf8_lossy(&result.stderr).to_string();
    assert!(result.status.success(), "{stderr}");
    assert!(
        stdout.contains(
            "You can now sign in to your account with an emailed code, too. Account 01K000000000000000000MR005 (operation 01MH164GG0A4V2QSW1TSFDV1ZT).\nThe separate account 01K000000000000000000MR006 that it opened is gone."
        ),
        "{stdout}"
    );
    assert!(stdout.contains("Account JWT written securely"), "{stdout}");
    let recorded: Value = serde_json::from_str(&recorded_link_reply("committed")).unwrap();
    assert_eq!(
        fs::read_to_string(&output_path).unwrap(),
        format!("{}\n", recorded["account_jwt"].as_str().unwrap())
    );
}

/// A mistyped code costs one more line, not the whole sign-in. Each answer that the service has
/// for a code has a sentence of its own.
#[test]
fn a_wrong_code_is_asked_for_again_and_every_refusal_says_why() {
    const AGAIN: &str = "This code isn't right. Type it again, or press Enter to stop.";
    for (typed, replies, said, ended) in [
        (
            "1234\n11111111\n22222222\n",
            &["invalid", "complete"][..],
            &["The confirmation code has exactly eight digits. Type it again", AGAIN][..],
            None,
        ),
        ("11111111\n\n", &["invalid"], &[AGAIN], Some("This code isn't right.")),
        ("11111111\n", &["invalid"], &[AGAIN], Some("This code isn't right.")),
        (
            "11111111\n11111111\n11111111\n11111111\n11111111\n22222222\n",
            &["invalid", "invalid", "invalid", "invalid", "too_many_attempts"],
            &[AGAIN],
            Some("The code was wrong too many times. Run the command again to get a new one."),
        ),
        (
            "11111111\n22222222\n",
            &["expired"],
            &[],
            Some("This code has expired or belongs to another sign-in. Run the command again to get a new one."),
        ),
        ("\n", &[], &[], Some("The confirmation code has exactly eight digits.")),
    ] {
        // Only one start is allowed. A short code never reaches the service, and an
        // extra line of input must not cause another attempt after a final refusal.
        let mut steps = vec![Step::new(
            "POST",
            "/v1/login/email/start",
            json!({"login_handle":"human-flow", "status":"sent", "expires_in":600}),
        )];
        for &status in replies {
            let (code, body) = if status == "complete" {
                ("22222222", json!({"status":status,"account_jwt":HUMAN_JWT}))
            } else {
                ("11111111", json!({"status":status}))
            };
            steps.push(Step::new("POST", "/v1/login/verify", body).expect(move |request| {
                assert_eq!(request.body()["login_handle"], "human-flow");
                assert_eq!(request.body()["code"], code);
            }));
        }
        let server = StandIn::new(steps);
        let home = human_token_temp();
        let path = home.path().join("nested/account.jwt");
        let mut child = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(["--base-url", &server.base, "human-token"])
            .args(["--method", "email", "--email", "person@example.com"])
            .arg("--output")
            .arg(&path)
            .env("HOME", home.path())
            .env("LOCALAPPDATA", home.path())
            .env_remove("XDG_STATE_HOME")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(typed.as_bytes()).unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        server.finish();
        assert_neither_secret_reached_output(&output);
        if ended.is_none() {
            assert_eq!(fs::read_to_string(path).unwrap(), format!("{HUMAN_JWT}\n"));
        } else {
            assert!(!path.exists());
        }
        let shown = String::from_utf8_lossy(&output.stdout);
        let error = String::from_utf8_lossy(&output.stderr);
        for line in said {
            assert!(shown.contains(line), "{typed:?}: {shown}");
        }
        assert_eq!(output.status.success(), ended.is_none(), "{typed:?}: {error}");
        assert!(ended.is_none_or(|ended| error.contains(ended)), "{typed:?}: {error}");
        assert!(!error.contains("doesn't know the reason"), "{error}");
    }
}
