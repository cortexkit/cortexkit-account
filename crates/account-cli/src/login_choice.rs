//! The terminal sign-in questions for joining a computer and confirming a change.
//! Cancelling a question never starts a sign-in. Flags that answer a question skip it.

use crate::{
    client::{AccountClient, ClientError},
    flow::{prompt, prompt_optional, terminal_assumed, FlowError, LoginMethod},
    status,
};

/// Methods that can confirm a change. An emailed code is not enough for confirmation.
const CONFIRMATION_METHODS: [(LoginMethod, &str); 4] = [
    (LoginMethod::Github, "GitHub"),
    (LoginMethod::Google, "Google"),
    (LoginMethod::Apple, "Apple"),
    (LoginMethod::Passkey, "Passkey"),
];

/// Methods that can confirm the removal of a computer in one step: the account has them already.
const REMOVAL_METHODS: [(LoginMethod, &str); 5] = [
    (LoginMethod::Github, "GitHub"),
    (LoginMethod::Google, "Google"),
    (LoginMethod::Apple, "Apple"),
    (LoginMethod::Passkey, "Passkey"),
    (LoginMethod::Email, "Email"),
];

/// Methods offered for a new computer. The browser checks whether the account can use email. For
/// somebody without an account the list says which way needs nothing else.
const ENROLLMENT_METHODS: [(LoginMethod, &str); 5] = [
    (LoginMethod::Github, "GitHub"),
    (LoginMethod::Google, "Google"),
    (LoginMethod::Apple, "Apple"),
    (LoginMethod::Passkey, "Passkey (needs no other account)"),
    (
        LoginMethod::Email,
        "Email (only if you have a CortexKit account already)",
    ),
];

pub fn enrolls_computers(method: LoginMethod) -> bool {
    ENROLLMENT_METHODS
        .iter()
        .any(|(offered, _)| *offered == method)
}

/// A versioned description of this CLI's menus, independent of any account. `new_computer` says
/// whether a new computer may show a code now.
pub fn methods_json_line(new_computer: bool) -> String {
    #[derive(serde::Serialize)]
    struct Methods {
        v: u8,
        computer: Vec<&'static str>,
        confirm: Vec<&'static str>,
        /// `ck account login --pair --json --new` exists, and its code works for everybody.
        #[serde(skip_serializing_if = "Option::is_none")]
        new_computer: Option<u8>,
    }

    let names =
        |list: &[(LoginMethod, &str)]| list.iter().map(|(method, _)| method.as_str()).collect();
    let mut line = serde_json::to_string(&Methods {
        v: 1,
        computer: names(&ENROLLMENT_METHODS),
        confirm: names(&CONFIRMATION_METHODS),
        new_computer: new_computer.then_some(1),
    })
    .expect("a version and method names can be serialized");
    line.push('\n');
    line
}

/// What the command line already decided before any question is asked.
pub struct Requested {
    pub method: Option<LoginMethod>,
    pub paste: bool,
    pub no_browser: bool,
}

/// How the new sign-in runs.
#[derive(Debug, PartialEq, Eq)]
pub struct SignIn {
    pub method: LoginMethod,
    pub paste: bool,
    pub no_browser: bool,
    /// False when the person just chose to open the browser on this computer, so the
    /// handoff opens it without asking them to press Enter for the same decision.
    pub ask_before_opening: bool,
}

/// The terminal the questions are asked on; tests supply scripted answers.
pub trait Terminal {
    fn show(&mut self, line: &str);
    fn ask(&mut self, label: &str) -> Result<String, FlowError>;

    fn show_line(&mut self, line: &str) -> Result<(), FlowError> {
        self.show(line);
        Ok(())
    }
}

pub struct LiveTerminal;

impl Terminal for LiveTerminal {
    fn show(&mut self, line: &str) {
        println!("{line}");
    }

    fn ask(&mut self, label: &str) -> Result<String, FlowError> {
        prompt(label)
    }
}

/// Whether login may ask questions: both input and output are a terminal. Scripts
/// and `--json` callers keep the unprompted behaviour, where GitHub is the default.
pub fn interactive(json: bool) -> bool {
    use std::io::IsTerminal;
    !json
        && ((std::io::stdin().is_terminal() && std::io::stdout().is_terminal())
            || terminal_assumed())
}

const OPEN_HERE: &str = "Open browser here";
const SHOW_LINK: &str = "Show link to copy (sign in on another device)";

pub const PAIR_TIP: &str = "To connect this computer to your other devices with one sign-in, run `ck account login --pair`.";

pub fn offer_pairing() -> Result<Option<bool>, FlowError> {
    Ok(
        prompt_optional("Also connect this computer to your other devices? [Y/n] ")?.map(
            |answer| {
                answer.is_empty()
                    || answer.eq_ignore_ascii_case("y")
                    || answer.eq_ignore_ascii_case("yes")
            },
        ),
    )
}

fn browser_here(terminal: &mut impl Terminal) -> Result<bool, FlowError> {
    terminal.show("Where should the sign-in page open?");
    Ok(pick(terminal, &[OPEN_HERE, SHOW_LINK])? == 0)
}

/// A returning computer's Connected Devices sign-in uses the ordinary sign-in flow,
/// which already accepts a link opened elsewhere without a local redirect.
pub fn returning_no_browser(
    paste: bool,
    no_browser: bool,
    terminal: &mut impl Terminal,
) -> Result<bool, FlowError> {
    Ok(paste || no_browser || !browser_here(terminal)?)
}

/// Explains the copied-link handoff before it starts. The words match what the
/// handoff prints: "Your code" is the one to compare, and "Terminal user code" is
/// the short code the sign-in page asks for before it shows the completion code.
const LINK_STEPS: [&str; 5] = [
    "To sign in on another device:",
    "  1. Open the link this terminal shows next on that device, and sign in.",
    "  2. Approve only if the page shows the same code as \"Your code\" here.",
    "  3. When the page asks, type the \"Terminal user code\" shown here.",
    "  4. The page then shows a completion code. Paste it back into this terminal.",
];

pub const EMAIL_APPROVAL: &str = "Email works only for an account that you already have; to make one, choose Passkey: it needs no other account. One of your devices has to allow this computer. If nobody answers, it gets in after 48 hours, or up to 7 days.";

pub fn choose(
    requested: Requested,
    interactive: bool,
    terminal: &mut impl Terminal,
) -> Result<SignIn, FlowError> {
    let mut sign_in = SignIn {
        method: requested.method.unwrap_or(LoginMethod::Github),
        paste: requested.paste,
        no_browser: requested.no_browser || requested.paste,
        ask_before_opening: true,
    };
    if !interactive {
        return Ok(sign_in);
    }
    if !sign_in.no_browser {
        if browser_here(terminal)? {
            sign_in.ask_before_opening = false;
        } else {
            // The other device can't reach this computer's local redirect, so the
            // completion code comes back by pasting.
            sign_in.paste = true;
            sign_in.no_browser = true;
            for line in LINK_STEPS {
                terminal.show(line);
            }
        }
    }
    if requested.method.is_none() {
        sign_in.method = pick_method(terminal, &ENROLLMENT_METHODS)?;
    }
    Ok(sign_in)
}

/// Chooses the method for one more sign-in to the account that this computer is in. The one that
/// it joined with comes first, because another one can belong to another account of the same
/// person.
pub fn once_more(
    requested: Option<LoginMethod>,
    joined_with: Option<&str>,
    terminal: &mut impl Terminal,
) -> Result<LoginMethod, FlowError> {
    if let Some(method) = requested {
        return Ok(method);
    }
    let mut offered = CONFIRMATION_METHODS.to_vec();
    if let Some(first) = joined_with.and_then(|method| method.parse::<LoginMethod>().ok()) {
        match offered.iter().position(|(method, _)| *method == first) {
            Some(index) => offered[..=index].rotate_right(1),
            None => offered.insert(0, (first, "Email")),
        }
    }
    pick_method(terminal, &offered)
}

/// Discovery has already read the account. Email can confirm removal when it
/// uses this computer's account key, but not in the older flow.
pub(crate) fn for_removal(
    requested: Option<LoginMethod>,
    account: Option<&status::AccountSelf>,
    one_step: bool,
) -> Result<LoginMethod, FlowError> {
    let methods: &[_] = if one_step {
        &REMOVAL_METHODS
    } else {
        &CONFIRMATION_METHODS
    };
    if let Some(method) = requested {
        return if methods.iter().any(|(offered, _)| *offered == method) {
            Ok(method)
        } else {
            Err(FlowError::MethodCannotConfirm)
        };
    }

    struct RemovalTerminal;
    impl Terminal for RemovalTerminal {
        fn show(&mut self, line: &str) {
            LiveTerminal.show(line);
        }

        fn show_line(&mut self, line: &str) -> Result<(), FlowError> {
            Ok(cortexkit_cli_output::write_all(
                format!("{line}\n").as_bytes(),
            )?)
        }

        fn ask(&mut self, label: &str) -> Result<String, FlowError> {
            prompt(label)
        }
    }
    confirmation_method(methods, account, interactive(false), &mut RemovalTerminal)
}

/// Chooses one method for both the fresh sign-in and the confirmation that follows it. A method
/// that works only for the sign-in is refused now, before the person types a code in vain.
pub(crate) async fn for_confirmation(
    client: &AccountClient,
    requested: Option<LoginMethod>,
    account_id: &str,
    jwt: Option<&str>,
) -> Result<LoginMethod, FlowError> {
    match requested {
        Some(method)
            if CONFIRMATION_METHODS
                .iter()
                .any(|(offered, _)| *offered == method) =>
        {
            return Ok(method);
        }
        Some(_) => return Err(FlowError::MethodCannotConfirm),
        None => {}
    }
    let account = if let Some(jwt) = jwt {
        match status::read_account(client, jwt).await {
            Err(error @ ClientError::Terminal(_)) => return Err(error.into()),
            read => read.ok().filter(|account| account.account_id == account_id),
        }
    } else {
        None
    };
    confirmation_method(
        &CONFIRMATION_METHODS,
        account.as_ref(),
        interactive(false),
        &mut LiveTerminal,
    )
}

fn confirmation_method(
    methods: &[(LoginMethod, &str)],
    account: Option<&status::AccountSelf>,
    interactive: bool,
    terminal: &mut impl Terminal,
) -> Result<LoginMethod, FlowError> {
    let mut offered = methods.to_vec();
    if let Some(account) = account {
        offered.retain(|(method, _)| {
            account
                .methods
                .iter()
                .any(|entry| entry.kind.login_method() == Some(*method))
        });
        if let [(method, name)] = offered.as_slice() {
            let name = match method {
                LoginMethod::Passkey => "your passkey",
                _ => name,
            };
            terminal.show_line(&format!("Sign in with {name} to confirm."))?;
        }
        if offered.is_empty() {
            return Err(FlowError::NoConfirmationMethod);
        }
    }
    if offered.len() == 1 || !interactive {
        Ok(offered[0].0)
    } else {
        pick_method(terminal, &offered)
    }
}

fn pick_method(
    terminal: &mut impl Terminal,
    offered: &[(LoginMethod, &str)],
) -> Result<LoginMethod, FlowError> {
    terminal.show_line("Sign in with:")?;
    let names: Vec<_> = offered.iter().map(|(_, name)| *name).collect();
    Ok(offered[pick(terminal, &names)?].0)
}

/// Lists numbered options and returns the index chosen. An empty answer or end of
/// input cancels; anything other than a listed number asks again. Nothing is chosen
/// for the person.
fn pick(terminal: &mut impl Terminal, options: &[&str]) -> Result<usize, FlowError> {
    for (index, option) in options.iter().enumerate() {
        terminal.show_line(&format!("  {}. {option}", index + 1))?;
    }
    loop {
        let answer = terminal.ask(&format!(
            "Select 1-{}, or press Enter to cancel: ",
            options.len()
        ))?;
        if answer.trim().is_empty() {
            return Err(FlowError::SignInNotChosen);
        }
        match answer.trim().parse::<usize>() {
            Ok(number) if (1..=options.len()).contains(&number) => return Ok(number - 1),
            _ => terminal.show_line(&format!(
                "Please type a number from 1 to {}.",
                options.len()
            ))?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers each question in turn and records everything shown, so a test can
    /// check which questions were asked.
    struct Scripted {
        answers: Vec<String>,
        shown: Vec<String>,
        asked: usize,
    }

    impl Scripted {
        fn new(answers: &[&str]) -> Self {
            Self {
                answers: answers.iter().map(|answer| answer.to_string()).collect(),
                shown: Vec::new(),
                asked: 0,
            }
        }
    }

    impl Terminal for Scripted {
        fn show(&mut self, line: &str) {
            self.shown.push(line.to_owned());
        }

        fn ask(&mut self, label: &str) -> Result<String, FlowError> {
            self.shown.push(label.to_owned());
            self.asked += 1;
            // Running out of answers behaves like end of input: an empty line.
            Ok(if self.answers.is_empty() {
                String::new()
            } else {
                self.answers.remove(0)
            })
        }
    }

    fn requested(method: Option<LoginMethod>, paste: bool, no_browser: bool) -> Requested {
        Requested {
            method,
            paste,
            no_browser,
        }
    }

    fn sign_in(method: LoginMethod, paste: bool, no_browser: bool, ask: bool) -> SignIn {
        SignIn {
            method,
            paste,
            no_browser,
            ask_before_opening: ask,
        }
    }

    #[test]
    fn without_a_terminal_nothing_is_asked_and_flags_keep_their_meaning() {
        for (method, paste, no_browser) in [
            (None, false, false),
            (None, true, false),
            (None, false, true),
            (Some(LoginMethod::Apple), true, true),
        ] {
            let mut terminal = Scripted::new(&["2", "3"]);
            let chosen =
                choose(requested(method, paste, no_browser), false, &mut terminal).unwrap();
            assert_eq!(
                chosen,
                sign_in(
                    method.unwrap_or(LoginMethod::Github),
                    paste,
                    no_browser || paste,
                    true
                )
            );
            assert_eq!(terminal.asked, 0);
            assert!(terminal.shown.is_empty());
        }
    }

    #[test]
    fn a_bare_login_asks_where_then_which_method() {
        for (index, (method, name)) in ENROLLMENT_METHODS.iter().enumerate() {
            let number = (index + 1).to_string();
            let mut terminal = Scripted::new(&["1", &number]);
            let chosen = choose(requested(None, false, false), true, &mut terminal).unwrap();
            assert_eq!(chosen, sign_in(*method, false, false, false));
            assert_eq!(terminal.asked, 2);
            assert_eq!(terminal.shown[0], "Where should the sign-in page open?");
            assert!(terminal.shown.contains(&format!("  {number}. {name}")));
            assert!(!terminal
                .shown
                .iter()
                .any(|line| line.contains("another device:")));

            let mut terminal = Scripted::new(&["2", &number]);
            let chosen = choose(requested(None, false, false), true, &mut terminal).unwrap();
            assert_eq!(chosen, sign_in(*method, true, true, true));
            let steps = terminal
                .shown
                .iter()
                .position(|line| line == LINK_STEPS[0])
                .unwrap();
            let methods = terminal
                .shown
                .iter()
                .position(|line| line == "Sign in with:")
                .unwrap();
            assert!(steps < methods, "the link steps come before the method");
        }
    }

    #[test]
    fn only_the_enrollment_question_offers_email_as_the_fifth_method() {
        let four = ["  1. GitHub", "  2. Google", "  3. Apple", "  4. Passkey"];
        let mut confirmation = Scripted::new(&["1"]);
        pick_method(&mut confirmation, &CONFIRMATION_METHODS).unwrap();
        assert_eq!(confirmation.shown[1..5], four);
        assert_eq!(
            confirmation.shown[5..],
            ["Select 1-4, or press Enter to cancel: "]
        );

        let mut enrollment = Scripted::new(&["5"]);
        let chosen = choose(requested(None, true, false), true, &mut enrollment).unwrap();
        assert_eq!(chosen.method, LoginMethod::Email);
        assert_eq!(enrollment.shown[1..4], four[..3]);
        assert_eq!(
            enrollment.shown[4..],
            [
                "  4. Passkey (needs no other account)",
                "  5. Email (only if you have a CortexKit account already)",
                "Select 1-5, or press Enter to cancel: "
            ]
        );
    }

    #[test]
    fn sign_in_questions_only_accept_listed_numbers() {
        for answer in ["6", "email", "0", "-1", "1.0"] {
            let mut terminal = Scripted::new(&["1", answer]);
            assert!(matches!(
                choose(requested(None, false, false), true, &mut terminal),
                Err(FlowError::SignInNotChosen)
            ));
            // Asked where, which, and which again; the empty answer then cancels.
            assert_eq!(terminal.asked, 3, "{answer}");
        }
        let mut terminal = Scripted::new(&["7", "1", "x", "3"]);
        let chosen = choose(requested(None, false, false), true, &mut terminal).unwrap();
        assert_eq!(chosen, sign_in(LoginMethod::Apple, false, false, false));
        assert_eq!(terminal.asked, 4);
    }

    #[test]
    fn flags_skip_only_the_question_they_answer() {
        // --method skips the method question.
        let mut terminal = Scripted::new(&["2"]);
        let chosen = choose(
            requested(Some(LoginMethod::Passkey), false, false),
            true,
            &mut terminal,
        )
        .unwrap();
        assert_eq!(chosen, sign_in(LoginMethod::Passkey, true, true, true));
        assert_eq!(terminal.asked, 1);
        assert!(!terminal.shown.contains(&"Sign in with:".to_owned()));

        // Either flag already says to print the link instead of opening a browser.
        for (paste, no_browser) in [(true, false), (false, true), (true, true)] {
            let mut terminal = Scripted::new(&["3"]);
            let chosen = choose(requested(None, paste, no_browser), true, &mut terminal).unwrap();
            assert_eq!(chosen, sign_in(LoginMethod::Apple, paste, true, true));
            assert_eq!(terminal.asked, 1);
            assert!(!terminal
                .shown
                .contains(&"Where should the sign-in page open?".to_owned()));
        }

        // Every question answered by flags: nothing is asked.
        let mut terminal = Scripted::new(&[]);
        let chosen = choose(
            requested(Some(LoginMethod::Google), true, false),
            true,
            &mut terminal,
        )
        .unwrap();
        assert_eq!(chosen, sign_in(LoginMethod::Google, true, true, true));
        assert_eq!(terminal.asked, 0);
    }

    #[test]
    fn one_more_sign_in_offers_the_method_that_the_computer_joined_with_first() {
        for (joined_with, first, offered) in [
            (Some("apple"), LoginMethod::Apple, 4),
            (Some("github"), LoginMethod::Github, 4),
            (Some("email"), LoginMethod::Email, 5),
            (None, LoginMethod::Github, 4),
        ] {
            let mut terminal = Scripted::new(&["1"]);
            let chosen = once_more(None, joined_with, &mut terminal).unwrap();
            assert_eq!(chosen, first, "{joined_with:?}");
            let options = terminal.shown.iter().filter(|line| line.starts_with("  "));
            assert_eq!(options.count(), offered, "{:?}", terminal.shown);
        }
        // The others keep their order, and --method asks nothing.
        let mut terminal = Scripted::new(&["2"]);
        let chosen = once_more(None, Some("apple"), &mut terminal).unwrap();
        assert_eq!(chosen, LoginMethod::Github);
        let mut terminal = Scripted::new(&[]);
        let chosen = once_more(Some(LoginMethod::Google), Some("apple"), &mut terminal).unwrap();
        assert_eq!(chosen, LoginMethod::Google);
        assert_eq!(terminal.asked, 0);
        assert!(matches!(
            once_more(None, Some("apple"), &mut terminal),
            Err(FlowError::SignInNotChosen)
        ));
    }

    #[test]
    fn cancelling_either_question_chooses_nothing() {
        for answers in [&[][..], &["2"][..], &["1", ""][..], &["x"][..]] {
            let mut terminal = Scripted::new(answers);
            assert!(matches!(
                choose(requested(None, false, false), true, &mut terminal),
                Err(FlowError::SignInNotChosen)
            ));
        }
    }
}
