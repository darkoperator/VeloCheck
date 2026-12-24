//! Wildcards that choose which of the files found in folders are checked.

use std::str::FromStr;

use regex::{Regex, RegexBuilder};

/// A pattern for whole file names, ignoring case: `*` is any text, and `?` is
/// any one character.
#[derive(Debug, Clone)]
pub struct Wildcard(Regex);

impl Wildcard {
    pub fn matches(&self, name: &str) -> bool {
        self.0.is_match(name)
    }
}

impl FromStr for Wildcard {
    type Err = String;

    fn from_str(pattern: &str) -> Result<Self, String> {
        if pattern.is_empty() {
            return Err("the pattern is empty".to_string());
        }
        if pattern.contains(['/', '\\']) {
            return Err("a pattern is compared with file names, so it cannot have a folder".into());
        }
        let regex = regex::escape(pattern)
            .replace(r"\*", ".*")
            .replace(r"\?", ".");
        RegexBuilder::new(&format!(r"\A{regex}\z"))
            .case_insensitive(true)
            .dot_matches_new_line(true)
            .build()
            .map(Self)
            .map_err(|_| "the pattern is too long".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn matches(pattern: &str, name: &str) -> bool {
        pattern.parse::<Wildcard>().unwrap().matches(name)
    }

    #[test]
    fn wildcards_match_whole_names_in_any_case() {
        assert!(matches("*host01*", "Collection-HOST01.zip"));
        assert!(matches("C-?.zip", "C-é.zip"));
        assert!(matches("*", "any\nthing"));
        assert!(!matches("HOST01", "HOST01.zip"));
        assert!(!matches("C?.zip", "C.zip"));
    }

    #[test]
    fn other_characters_are_literal() {
        assert!(matches("C (1)[a]+.zip", "C (1)[a]+.zip"));
        assert!(!matches("C.zip", "C_zip"));
        assert!(!matches("[ab].zip", "a.zip"));
    }

    #[test]
    fn patterns_that_can_never_match_are_refused() {
        for pattern in ["", "captures/*.zip", r"captures\*.zip"] {
            assert!(pattern.parse::<Wildcard>().is_err(), "{pattern}");
        }
    }
}
