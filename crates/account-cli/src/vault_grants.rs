//! Reads the tables that `ck auth grants` prints. The relay and the publisher key commands
//! each look for their own rows in them.

const HEADER: [&str; 8] = [
    "KIND",
    "PRINCIPAL",
    "SELECTOR",
    "KIND",
    "SELECTOR",
    "OP",
    "REACHES",
    "GRANTED",
];

const DECLARED_HEADER: [&str; 8] = [
    "MODULE", "SELECTOR", "KIND", "SELECTOR", "OP", "REACHES", "FIRST", "SEEN",
];

/// Whether the reserved `principal` may do `operation` on exactly the vault entry `id`.
/// `None` means that the table, or the row that answers the question, can't be read.
pub fn granted(text: &str, principal: &str, id: &str, operation: &str) -> Option<bool> {
    if text.trim() == "no grants" {
        return Some(false);
    }
    let mut rows = rows(text);
    if rows.next()? != HEADER {
        return None;
    }
    find(rows, &["reserved", principal, "exact", id, operation])
}

/// The same question for the grants that a module declares for itself, which
/// `ck auth grants --declared` prints under a title line.
pub fn declared(text: &str, module: &str, id: &str, operation: &str) -> Option<bool> {
    let mut rows = rows(text).skip_while(|fields| *fields != DECLARED_HEADER);
    rows.next()?;
    find(rows, &[module, "exact", id, operation])
}

fn rows(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|fields| !fields.is_empty())
}

/// Whether one of the rows starts with `key`. After it come REACHES, a date and a time.
fn find<'a>(rows: impl Iterator<Item = Vec<&'a str>>, key: &[&str]) -> Option<bool> {
    let mut found = false;
    for fields in rows {
        // Other modules' grants aren't read here, so a kind of row this version doesn't
        // know (REACHES has already grown words such as `token`) can't hide this one.
        if fields.get(..key.len()) != Some(key) {
            continue;
        }
        let [reaches, date, time] = &fields[key.len()..] else {
            return None;
        };
        if reaches.parse::<u64>().is_err() || !valid_granted(date, time) {
            return None;
        }
        found = true;
    }
    Some(found)
}

fn valid_granted(date: &str, time: &str) -> bool {
    let wire = format!("{date}T{time}.000Z");
    serde_json::from_value::<crate::relay_wire::Timestamp>(serde_json::Value::String(wire)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_operation_is_answered_by_its_own_row() {
        let id = "signing:catalog-publisher:studio-9";
        let table = |rows: &str| {
            format!("KIND PRINCIPAL SELECTOR KIND SELECTOR OP REACHES GRANTED\n{rows}")
        };
        let row = |operation: &str| {
            format!("reserved  entorhinal  exact  {id}  {operation}  1  1970-01-01 00:00:00\n")
        };
        let ask = |text: &str, operation| granted(text, "entorhinal", id, operation);
        assert_eq!(ask("no grants\n", "read"), Some(false));
        assert_eq!(ask(&table(&row("read")), "read"), Some(true));
        assert_eq!(ask(&table(&row("read")), "sign"), Some(false));
        let both = table(&(row("read") + &row("sign")));
        assert_eq!(ask(&both, "read"), Some(true));
        assert_eq!(ask(&both, "sign"), Some(true));
        for unreadable in ["", "another table\n"] {
            assert_eq!(ask(unreadable, "read"), None);
        }
    }

    #[test]
    fn a_declared_grant_is_read_from_its_own_table() {
        const TITLE: &str = "declared grants (last declaration each module presented):\n";
        const COLUMNS: &str = "MODULE  SELECTOR KIND  SELECTOR      OP    REACHES  FIRST SEEN\n";
        const ROW: &str =
            "plexus  exact          relay:github  read  1        2026-12-24 20:26:37\n";
        let ask = |text: &str| declared(text, "plexus", "relay:github", "read");
        assert_eq!(ask(&format!("{TITLE}{COLUMNS}{ROW}")), Some(true));
        // Other modules, kinds, entries and operations don't answer, whatever their rows hold.
        let others = "other  exact  relay:github  read  1  2026-12-24 20:26:37\n\
             plexus  category  relay:github  read  1  2026-12-24 20:26:37\n\
             plexus  exact  relay:github-apps  read  1  2026-12-24 20:26:37\n\
             plexus  exact  relay:github  sign  1  2026-12-24 20:26:37\n\
             other  a future kind of row\n";
        assert_eq!(ask(&format!("{TITLE}{COLUMNS}{others}")), Some(false));
        assert_eq!(ask(&format!("{TITLE}{COLUMNS}{others}{ROW}")), Some(true));
        // The table of the grants that somebody made isn't mistaken for this one.
        let made = "KIND PRINCIPAL SELECTOR KIND SELECTOR OP REACHES GRANTED\n";
        for unreadable in ["", "no grants\n", TITLE, &format!("{made}{ROW}")] {
            assert_eq!(ask(unreadable), None, "{unreadable}");
        }
        for damaged in [
            ROW.replace("20:26:37", ""),
            ROW.replace("  1  ", "  many  "),
        ] {
            assert_eq!(ask(&format!("{TITLE}{COLUMNS}{damaged}")), None);
        }
    }
}
