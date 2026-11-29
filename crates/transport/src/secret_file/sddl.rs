//! Minimal SDDL DACL inspection (pure; tested on every platform).

/// Well-known principals that must never be granted access to a key, as
/// SDDL aliases and as SID strings.
const BROAD_PRINCIPALS: &[&str] = &[
    "WD",
    "S-1-1-0", // Everyone
    "BU",
    "S-1-5-32-545", // Users
    "AU",
    "S-1-5-11", // Authenticated Users
    "BG",
    "S-1-5-32-546", // Guests
    "AN",
    "S-1-5-7", // Anonymous
    "IU",
    "S-1-5-4", // Interactive
    "NU",
    "S-1-5-2", // Network
];

/// Returns `true` if the DACL in `sddl` allows any broad principal, has a
/// null DACL, or cannot be understood (fail closed).
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "used on Windows only; unit-tested everywhere")
)]
pub(crate) fn grants_broad_access(sddl: &str) -> bool {
    let Some(dacl) = dacl_section(sddl) else {
        return true;
    };
    if dacl.contains("NO_ACCESS_CONTROL") {
        return true;
    }
    dacl.split('(').skip(1).any(|ace| {
        let ace = ace.split(')').next().unwrap_or_default();
        let fields: Vec<&str> = ace.split(';').collect();
        match (fields.first(), fields.get(5)) {
            (Some(kind), Some(sid)) => {
                kind.starts_with('A')
                    && !kind.starts_with("AU")
                    && !kind.starts_with("AL")
                    && BROAD_PRINCIPALS.contains(sid)
            }
            _ => true,
        }
    })
}

/// Extracts the text after `D:` up to an optional `S:` (SACL) section.
fn dacl_section(sddl: &str) -> Option<&str> {
    let mut rest = sddl;
    loop {
        let idx = rest.find("D:")?;
        // Must start a section: at position 0 or right after the previous
        // section's value (never inside an ACE).
        let before = rest.get(..idx)?;
        let inside_ace = before.matches('(').count() > before.matches(')').count();
        if !inside_ace {
            let after = rest.get(idx + 2..)?;
            let end = after
                .find("S:")
                .filter(|&i| !after.get(..i).is_some_and(|p| p.ends_with('(')));
            return Some(end.map_or(after, |i| after.get(..i).unwrap_or(after)));
        }
        rest = rest.get(idx + 2..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::grants_broad_access;

    #[test]
    fn owner_only_dacl_is_accepted() {
        let sddl = "O:S-1-5-21-1-2-3-1001G:S-1-5-21-1-2-3-513D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-21-1-2-3-1001)";
        assert!(!grants_broad_access(sddl));
    }

    #[test]
    fn broad_grants_are_rejected() {
        for p in ["WD", "BU", "AU", "S-1-1-0", "S-1-5-32-545"] {
            let sddl = format!("O:BAG:SYD:AI(A;;FA;;;SY)(A;ID;0x1200a9;;;{p})");
            assert!(grants_broad_access(&sddl), "{p}");
        }
    }

    #[test]
    fn deny_and_audit_aces_do_not_count() {
        assert!(!grants_broad_access(
            "O:BAG:SYD:P(D;;FA;;;WD)(A;;FA;;;SY)S:(AU;SA;FA;;;WD)"
        ));
    }

    #[test]
    fn null_missing_or_garbled_dacl_fails_closed() {
        assert!(grants_broad_access("O:BAG:SYD:NO_ACCESS_CONTROL"));
        assert!(grants_broad_access("O:BAG:SY"));
        assert!(grants_broad_access("O:BAG:SYD:(A;;FA)"));
    }

    #[test]
    fn group_alias_ending_in_d_is_not_confused_with_dacl() {
        // G:DD (domain domain-controllers alias) directly followed by D:
        assert!(!grants_broad_access("O:BAG:DDD:P(A;;FA;;;SY)"));
        assert!(grants_broad_access("O:BAG:DDD:P(A;;FA;;;WD)"));
    }
}
