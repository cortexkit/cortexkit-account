//! Reads the table that `ck auth grants` prints. The relay and the publisher key commands
//! each look for their own rows in it.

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

/// Whether the reserved `principal` may do `operation` on exactly the vault entry `id`.
/// `None` means that the table, or the row that answers the question, can't be read.
pub fn granted(text: &str, principal: &str, id: &str, operation: &str) -> Option<bool> {
    if text.trim() == "no grants" {
        return Some(false);
    }
    let mut rows = text
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|fields| !fields.is_empty());
    if rows.next()? != HEADER {
        return None;
    }
    let mut found = false;
    for fields in rows {
        // Other modules' grants aren't read here, so a kind of row this version doesn't
        // know (REACHES has already grown words such as `token`) can't hide this one.
        if fields.get(..5) != Some(&["reserved", principal, "exact", id, operation][..]) {
            continue;
        }
        if fields.len() != 8
            || fields[5].parse::<u64>().is_err()
            || !valid_granted(fields[6], fields[7])
        {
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
}
