//! Rule tables from model names to capabilities (RFC-0001 §4.4 Slot 1).

/// Capabilities of the models that match `pattern`.
///
/// `*` in a pattern stands for any text, also none. Everything else must be equal, except for
/// ASCII case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelRule<T> {
    pub pattern: &'static str,
    pub capabilities: T,
}

/// Capabilities of the first rule that matches `model`.
pub fn find_model_rule<'a, T>(rules: &'a [ModelRule<T>], model: &str) -> Option<&'a T> {
    let model = model.trim().to_ascii_lowercase();
    rules
        .iter()
        .find(|rule| pattern_matches(&rule.pattern.to_ascii_lowercase(), &model))
        .map(|rule| &rule.capabilities)
}

fn pattern_matches(pattern: &str, model: &str) -> bool {
    let Some((prefix, rest)) = pattern.split_once('*') else {
        return pattern == model;
    };
    let (middle, suffix) = rest.rsplit_once('*').unwrap_or(("", rest));
    let Some(mut remaining) = model
        .strip_prefix(prefix)
        .and_then(|text| text.strip_suffix(suffix))
    else {
        return false;
    };
    for part in middle.split('*') {
        let Some((_, after)) = remaining.split_once(part) else {
            return false;
        };
        remaining = after;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_star_stands_for_any_text() {
        for (pattern, model, expected) in [
            ("grok-4", "grok-4", true),
            ("grok-4", "grok-4-fast", false),
            ("grok-4*", "grok-4", true),
            ("*", "", true),
            ("a*a", "a", false),
            ("*claude*4-5*", "us.claude-opus-4-5-v1", true),
            ("*4-5*claude*", "us.claude-opus-4-5-v1", false),
            ("*aa*aa*", "aaa", false),
        ] {
            assert_eq!(
                pattern_matches(pattern, model),
                expected,
                "{pattern} {model}"
            );
        }
    }

    #[test]
    fn the_first_matching_rule_wins() {
        let rules = [
            ModelRule {
                pattern: "Vendor/special*",
                capabilities: 1,
            },
            ModelRule {
                pattern: "vendor/*",
                capabilities: 2,
            },
        ];
        assert_eq!(find_model_rule(&rules, " vendor/SPECIAL-1 "), Some(&1));
        assert_eq!(find_model_rule(&rules, "vendor/other"), Some(&2));
        assert_eq!(find_model_rule(&rules, "other"), None);
    }
}
