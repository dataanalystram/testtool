//! Identifier guards. Vendor names are kept verbatim (`Account`, `Renewal__c`, `2-3465404`,
//! `public.orders`, `Company`, `Arr__gc`) but only within a conservative character set, so a
//! discovered name can never smuggle quotes, separators, whitespace, control characters or path
//! traversal into a later query, URL or log line. Anything else is rejected at discovery and at
//! every API boundary.

/// Longest accepted vendor object or field name.
pub const MAX_SOURCE_NAME: usize = 255;

/// A vendor object or field API name: 1..=255 of `A-Z a-z 0-9 _ . - : $`, not starting with `.`
/// or `-`, and without `..`.
pub fn source_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SOURCE_NAME
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':' | b'$'))
        && !s.starts_with(['.', '-'])
        && !s.contains("..")
}

/// An M2 connector id (`^[a-z][a-z0-9_]{0,63}$`, the manifest rule).
pub fn connector_id_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// A connection name (`^[a-z0-9][a-z0-9_-]{0,63}$`).
pub fn connection_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// An ontology type / property api name (`^[a-z][a-z0-9_]{0,62}$`, the M1 rule).
pub fn ontology_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// A mapping key (`^[a-z][a-z0-9_]{2,63}$`).
pub fn mapping_key_ok(s: &str) -> bool {
    ontology_name_ok(s) && s.len() >= 3 && s.len() <= 64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_vendor_names_are_accepted() {
        for n in [
            "Account",
            "Synthetic_Renewal__c",
            "2-3465404",
            "hs_object_id",
            "public.orders",
            "Company",
            "Arr__gc",
            "csm__gr.email",
            "SystemModstamp",
        ] {
            assert!(source_name_ok(n), "{n}");
        }
    }

    #[test]
    fn hostile_names_are_rejected() {
        let long = "a".repeat(256);
        for n in [
            "",
            "Name\"; DROP TABLE x; --",
            "a b",
            "x'y",
            "../etc/passwd",
            "a..b",
            ".hidden",
            "-flag",
            "tab\tname",
            "nl\nname",
            "nul\0",
            "emoji\u{1f600}",
            "semi;colon",
            "slash/name",
            "back\\slash",
            "paren()",
            long.as_str(),
        ] {
            assert!(!source_name_ok(n), "{n:?} must be rejected");
        }
    }

    #[test]
    fn internal_names() {
        assert!(connector_id_ok("salesforce") && !connector_id_ok("Sales") && !connector_id_ok("1x") && !connector_id_ok(""));
        assert!(connection_ok("prod-eu_1") && !connection_ok("-x") && !connection_ok("A"));
        assert!(ontology_name_ok("customer_account") && !ontology_name_ok("Customer") && !ontology_name_ok("a-b"));
        assert!(mapping_key_ok("sf_account") && !mapping_key_ok("ab"));
    }
}
