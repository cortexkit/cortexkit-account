use super::*;
use std::{
    io::Read,
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
};

fn lose_stdout(mut peer: &UnixStream, after_link: bool) {
    // At this point the CLI is waiting for the reply, so all earlier output is
    // available and it cannot race ahead to write the required text.
    peer.set_nonblocking(true).unwrap();
    let mut prefix = Vec::new();
    let error = peer.read_to_end(&mut prefix).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(
        String::from_utf8_lossy(&prefix).contains("/v1/machine/enroll?"),
        after_link
    );
    peer.shutdown(Shutdown::Both).unwrap();
}

#[test]
fn losing_stdout_after_discovery_or_signin_stops_before_the_next_signature() {
    for after_link in [false, true] {
        let (writer, reader) = UnixStream::pair().unwrap();
        let ceremony = Ceremony::new("email", HandoffMode::Paste);
        let warned = Impact {
            warning: true,
            ..PAIRED
        };
        let steps = if after_link {
            let mut steps = ceremony.through_completion(TARGET, PAIRED);
            steps.extend(reexchange());
            steps.push(
                warned.headers(
                    ceremony
                        .challenge(serde_json::to_value(signed_challenge(EXPIRES)).unwrap())
                        .expect(move |req| {
                            assert!(req.bearer() == Some(FRESH_BEARER));
                            lose_stdout(&reader, true);
                        }),
                ),
            );
            steps
        } else {
            let mut steps = discovery(TARGET);
            steps.push(
                warned.headers(
                    ceremony
                        .start()
                        .expect(move |_| lose_stdout(&reader, false)),
                ),
            );
            steps
        };
        let run = run_cli_with_stdout(
            steps,
            &[TARGET, "--method", "email"],
            Input::AssumeTerminal,
            HandoffMode::Paste,
            &format!("{CODE}\nyes\n"),
            Stdio::from(OwnedFd::from(writer)),
        );
        assert_eq!(run.status.code(), Some(1));
        run.counts(
            1,
            if after_link {
                [1, 1, 1, 1, 0, 0, 0]
            } else {
                [1, 0, 0, 0, 0, 0, 0]
            },
        );
        run.text("The output could not be written");
        run.omits("panicked");
        assert_eq!(run.signatures, 0);
    }
}
