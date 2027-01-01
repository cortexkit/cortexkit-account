use super::{connect_json_stream::*, *};

fn sequence(source: &'static str) -> Vec<Step> {
    if source == GITHUB_APPS {
        return vec![
            github_apps_case("pending", ""),
            github_apps_case("credential-mint", OLD),
            github_apps_case("status-with-credential", OLD),
            github_apps_case("status-with-credential", OLD),
            github_apps_case("credential-mint", ID),
            github_apps_case("credential-revoke", OLD),
            github_apps_case("status-with-credential", ID),
            github_apps_case("status-with-credential", ID),
            github_apps_case("credential-revoke", ID),
        ];
    }
    let mut first_mint = mint();
    first_mint.body["id"] = json!(OLD);
    vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step("GET", "/connect/attempt_1", 200, attempt("connected")),
        first_mint,
        step("GET", "/status", 200, status(&[OLD], true, false)),
        step("GET", "/status", 200, status(&[OLD], true, false)),
        mint(),
        revoke(OLD),
        step("GET", "/status", 200, status(&[ID], true, false)),
        step("GET", "/status", 200, status(&[ID], true, false)),
        revoke(ID),
    ]
}

fn recording(undeclared: bool) -> Value {
    let mut runs = Vec::new();
    for source in ["github", GITHUB_APPS] {
        for json_output in [false, true] {
            let mut h = Harness::new_for_source(source, sequence(source));
            if undeclared {
                let reply = json!({
                    "verb":"status", "exit":1, "reply":{
                        "v":1,"source":source,"state":"shared_only","shared":true,"reason":"not_declared"
                    }
                });
                fs::write(
                    h.dir.path().join("relay-key-replies.json"),
                    json!(vec![reply; 5]).to_string(),
                )
                .unwrap();
            }
            let home = cli_state_home(&h, true);
            let mut output = Vec::new();
            for (verb, flags) in [
                ("connect", &[][..]),
                ("connect", &[][..]),
                ("connect", &["--rotate"][..]),
                ("status", &[][..]),
                ("disconnect", &[][..]),
            ] {
                let mut args = flags.to_vec();
                if json_output {
                    args.push("--json");
                }
                let run = run_text(relay_command(&h, &home, verb, source, &args));
                assert_eq!(run.code, Some(0), "{source} {verb} {run:?}");
                h.assert_private(&run.stdout);
                output.push(
                    json!({"verb":verb, "flags":args, "stdout":run.stdout, "stderr":run.stderr}),
                );
            }
            h.finish();
            if undeclared {
                assert_eq!(
                    fs::read_to_string(h.dir.path().join("relay-key-replies.json")).unwrap(),
                    "[]"
                );
            }
            let log = h.log();
            let probe = format!("auth relay-key {source} status --json");
            let missing_switch = format!("http POST /v1/relay/{source}/disconnect HTTP/1.1");
            assert_eq!(log.lines().filter(|line| *line == probe).count(), 5);
            assert_eq!(
                log.lines().filter(|line| *line == missing_switch).count(),
                1
            );
            let machine_requests = fs::read_to_string(h.dir.path().join("machine-requests.log"))
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            runs.push(json!({
                "source":source,
                "json":json_output,
                "output":output,
                "machine_requests":machine_requests,
                // Compare every request except the two compatibility checks: the read-only
                // vault probe and the switch POST that returned 404.
                "relay_and_vault_requests":log.lines().filter(|line| *line != probe && *line != missing_switch).collect::<Vec<_>>(),
            }));
        }
    }
    json!(runs)
}

#[test]
fn legacy_commands_match_the_released_recording() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/relay-legacy-workflow.json");
    let expected: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    for undeclared in [false, true] {
        assert_eq!(
            recording(undeclared),
            expected,
            "not_declared: {undeclared}"
        );
    }
}
