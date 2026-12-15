//! Device IDs: 9 decimal digits, shown as `123 456 789`.

use rand::Rng;

pub fn random_id() -> String {
    let n: u32 = rand::thread_rng().gen_range(100_000_000..1_000_000_000);
    n.to_string()
}

/// Strip spaces/dashes; returns `None` when the result is not a valid ID.
/// Custom IDs (the "change ID" feature) may be 6-16 chars of `[a-z0-9_-]`.
pub fn normalize(input: &str) -> Option<String> {
    let s: String = input
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let s = if s.chars().all(|c| c.is_ascii_digit() || c == '-') {
        s.replace('-', "")
    } else {
        s
    };
    valid(&s).then_some(s)
}

pub fn valid(s: &str) -> bool {
    (6..=16).contains(&s.len())
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

/// `123456789` -> `123 456 789`; other IDs unchanged.
pub fn pretty(id: &str) -> String {
    if id.len() == 9 && id.chars().all(|c| c.is_ascii_digit()) {
        format!("{} {} {}", &id[0..3], &id[3..6], &id[6..9])
    } else {
        id.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids() {
        assert_eq!(normalize("123 456 789").as_deref(), Some("123456789"));
        assert_eq!(normalize("Office-PC").as_deref(), Some("office-pc"));
        assert!(normalize("ab").is_none());
        assert_eq!(pretty("123456789"), "123 456 789");
        assert!(valid(&random_id()));
    }
}
