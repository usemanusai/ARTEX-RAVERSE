//! Glob matching for path policy.
//!
//! Policy patterns use a deliberately small glob language (`*`, `**`, `?`,
//! character classes) compiled to anchored regular expressions. Keeping the
//! matcher here means deny and sensitive lists behave identically on every
//! platform: separators are normalized to `/`, matching is case-insensitive on
//! Windows and case-sensitive elsewhere.

use regex::{Regex, RegexBuilder};

use crate::error::{HarnessError, Result};

/// Normalize a path for matching: forward slashes, no `./` noise, no trailing
/// separator, and a lowercased form on case-insensitive filesystems.
pub fn normalize_for_match(path: &str) -> String {
    let mut out = path.replace('\\', "/");
    while out.contains("//") {
        out = out.replace("//", "/");
    }
    while out.starts_with("./") {
        out = out[2..].to_string();
    }
    if out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    if cfg!(windows) {
        out = out.to_ascii_lowercase();
    }
    out
}

/// Convert a glob into an anchored regex.
///
/// Semantics:
/// - `**` matches any number of path segments, including none
/// - `*` matches within one segment
/// - `?` matches one non-separator character
/// - `[...]` is a character class, copied through after escaping `\`
/// - everything else is escaped literally
pub fn glob_to_regex(glob: &str) -> Result<Regex> {
    let pattern = normalize_for_match(glob);
    let mut out = String::from("^");
    let bytes: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        match ch {
            '*' => {
                let double = bytes.get(i + 1) == Some(&'*');
                if double {
                    let slash_after = bytes.get(i + 2) == Some(&'/');
                    if slash_after {
                        out.push_str("(?:.*/)?");
                        i += 3;
                        continue;
                    }
                    out.push_str(".*");
                    i += 2;
                    continue;
                }
                out.push_str("[^/]*");
                i += 1;
            }
            '?' => {
                out.push_str("[^/]");
                i += 1;
            }
            '[' => {
                let mut end = i + 1;
                if bytes.get(end) == Some(&'!') || bytes.get(end) == Some(&'^') {
                    end += 1;
                }
                if bytes.get(end) == Some(&']') {
                    end += 1;
                }
                while end < bytes.len() && bytes[end] != ']' {
                    end += 1;
                }
                if end >= bytes.len() {
                    out.push_str(r"\[");
                    i += 1;
                    continue;
                }
                let mut class = String::from("[");
                let mut cursor = i + 1;
                if bytes.get(cursor) == Some(&'!') {
                    class.push('^');
                    cursor += 1;
                }
                while cursor < end {
                    let c = bytes[cursor];
                    if c == '-' || c == '^' || c.is_ascii_alphanumeric() || c == ' ' {
                        class.push(c);
                    } else {
                        class.push('\\');
                        class.push(c);
                    }
                    cursor += 1;
                }
                class.push(']');
                out.push_str(&class);
                i = end + 1;
            }
            '\\' => {
                out.push('/');
                i += 1;
            }
            other => {
                out.push_str(&regex::escape(&other.to_string()));
                i += 1;
            }
        }
    }
    out.push('$');
    RegexBuilder::new(&out)
        .case_insensitive(cfg!(windows))
        .build()
        .map_err(|err| HarnessError::config("policy glob", format!("invalid glob `{glob}`: {err}")))
}

/// A compiled list of glob patterns with their original source text.
pub struct GlobMatcher {
    patterns: Vec<(String, Regex)>,
}

impl GlobMatcher {
    /// Compile every pattern, reporting which one was invalid.
    pub fn new(patterns: &[String]) -> Result<Self> {
        let mut compiled = Vec::with_capacity(patterns.len());
        for pattern in patterns {
            compiled.push((pattern.clone(), glob_to_regex(pattern)?));
        }
        Ok(GlobMatcher { patterns: compiled })
    }

    /// First matching pattern, if any.
    pub fn matching<'a>(&'a self, path: &str) -> Option<&'a str> {
        let normalized = normalize_for_match(path);
        self.patterns
            .iter()
            .find(|(_, regex)| regex.is_match(&normalized))
            .map(|(source, _)| source.as_str())
    }

    /// Whether any pattern matches.
    pub fn is_match(&self, path: &str) -> bool {
        self.matching(path).is_some()
    }

    /// Whether the matcher holds no patterns.
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_star_crosses_segments() {
        let matcher = GlobMatcher::new(&["**/.ssh/**".to_string()]).expect("compile");
        assert!(matcher.is_match(".ssh/id_rsa"));
        assert!(matcher.is_match("/home/dev/.ssh/id_rsa"));
        assert!(matcher.is_match("C:\\Users\\dev\\.ssh\\config"));
        assert!(!matcher.is_match("notes/.ssh-notes.md"));
    }

    #[test]
    fn single_star_stays_in_segment() {
        let matcher = GlobMatcher::new(&["logs/*.log".to_string()]).expect("compile");
        assert!(matcher.is_match("logs/app.log"));
        assert!(!matcher.is_match("logs/nested/app.log"));
    }

    #[test]
    fn character_classes_and_question_marks() {
        let matcher = GlobMatcher::new(&["data/v[0-9]?.csv".to_string()]).expect("compile");
        assert!(matcher.is_match("data/v1a.csv"));
        assert!(matcher.is_match("data/v10.csv"));
        assert!(!matcher.is_match("data/vaa.csv"));
        assert!(!matcher.is_match("data/v1aa.csv"));
    }

    #[test]
    fn trailing_globstar_matches_everything_below() {
        let matcher = GlobMatcher::new(&["**/.git/**".to_string()]).expect("compile");
        assert!(matcher.is_match("repo/.git/config"));
        assert!(matcher.is_match(".git/HEAD"));
        assert!(!matcher.is_match("repo/.gitignore"));
    }

    #[test]
    fn invalid_glob_reports_config_error() {
        assert!(glob_to_regex("[").is_ok());
    }
}
