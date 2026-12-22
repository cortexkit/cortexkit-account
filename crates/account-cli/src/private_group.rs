//! Whether a group belongs to one person alone.
//!
//! Debian and Ubuntu give each person a group of their own and create folders with
//! group write permission (umask 002), so an ordinary `~/.local` has mode 0775. Such a
//! folder is as private as one with mode 0755, but only if nobody else is in the group.
//! The local account files must prove that; a group from a directory service, or one
//! these files describe unclearly, doesn't count.

/// True if the caller's effective group has the caller as its only possible member.
pub(crate) fn is_private_to_caller(gid: u32) -> bool {
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if gid != egid {
        return false;
    }
    let (Ok(passwd), Ok(group)) = (
        std::fs::read_to_string("/etc/passwd"),
        std::fs::read_to_string("/etc/group"),
    ) else {
        return false;
    };
    proves_private_group(&passwd, &group, euid, egid)
}

fn records<const FIELDS: usize>(text: &str) -> Option<Vec<[&str; FIELDS]>> {
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .map(|line| {
            let fields: [&str; FIELDS] = line.split(':').collect::<Vec<_>>().try_into().ok()?;
            let named = !fields[0].is_empty() && !fields[0].contains(char::is_whitespace);
            (named && fields[2].parse::<u32>().is_ok()).then_some(fields)
        })
        .collect()
}

fn proves_private_group(passwd: &str, group: &str, euid: u32, egid: u32) -> bool {
    let (Some(users), Some(groups)) = (records::<7>(passwd), records::<4>(group)) else {
        return false;
    };
    let is = |field: &str, id: u32| field.parse() == Ok(id);
    let mut callers = users.iter().filter(|user| is(user[2], euid));
    let mut matching = groups.iter().filter(|entry| is(entry[2], egid));
    let (Some(caller), None, Some(own), None) = (
        callers.next(),
        callers.next(),
        matching.next(),
        matching.next(),
    ) else {
        return false;
    };
    let only_member = own[3].is_empty() || own[3].split(',').all(|name| name == caller[0]);
    // A person's primary group isn't listed in the group file, so look for others who
    // have this one. An unreadable id could be one of them.
    only_member
        && users.iter().all(|user| {
            is(user[2], euid) || user[3].parse::<u32>().is_ok_and(|primary| primary != egid)
        })
}

#[cfg(test)]
mod tests {
    use super::proves_private_group;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
        alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash\n\
        bob:x:1001:1001::/home/bob:/bin/bash\n";
    const GROUP: &str = "root:x:0:\nalice:x:1000:\nbob:x:1001:\nusers:x:100:alice,bob\n";

    #[test]
    fn a_group_of_ones_own_is_private() {
        assert!(proves_private_group(PASSWD, GROUP, 1000, 1000));
        let listed = GROUP.replace("alice:x:1000:", "alice:x:1000:alice");
        assert!(proves_private_group(PASSWD, &listed, 1000, 1000));
    }

    #[test]
    fn another_member_makes_it_shared() {
        let member = GROUP.replace("alice:x:1000:", "alice:x:1000:alice,bob");
        assert!(!proves_private_group(PASSWD, &member, 1000, 1000));
        let primary = PASSWD.replace("bob:x:1001:1001", "bob:x:1001:1000");
        assert!(!proves_private_group(&primary, GROUP, 1000, 1000));
        assert!(!proves_private_group(PASSWD, GROUP, 1000, 100));
    }

    #[test]
    fn unclear_account_files_prove_nothing() {
        for (passwd, group) in [
            ("", GROUP),
            (PASSWD, ""),
            ("alice:x:1000\n", GROUP),
            (PASSWD, "alice:x:not-a-number:\n"),
            (PASSWD, "alice:x:1000:\nalso:x:1000:bob\n"),
        ] {
            assert!(!proves_private_group(passwd, group, 1000, 1000));
        }
        // Two names for one uid: the listed member could be the other account.
        let twice = format!("{PASSWD}twin:x:1000:1000::/home/twin:/bin/sh\n");
        assert!(!proves_private_group(&twice, GROUP, 1000, 1000));
        let unreadable = PASSWD.replace("bob:x:1001:1001", "bob:x:1001:?");
        assert!(!proves_private_group(&unreadable, GROUP, 1000, 1000));
    }
}
