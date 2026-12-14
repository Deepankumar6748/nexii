/// Strips the configured wake phrase (e.g. `"Hey Nexii"`) from the beginning of a transcript.
/// Returns `(matched, remaining_command)`.
pub fn strip_wake_phrase(transcript: &str, wake_phrase: &str) -> (bool, String) {
    let trimmed = transcript.trim();
    let lower = trimmed.to_ascii_lowercase();
    let wake_lower = wake_phrase.trim().to_ascii_lowercase();

    let mut prefixes = Vec::new();
    if !wake_lower.is_empty() {
        prefixes.push(wake_lower.clone());
    }
    for alias in ["hey nexii", "hey nexi", "ok nexii", "nexii"] {
        if !prefixes.iter().any(|p| p == alias) {
            prefixes.push(alias.to_string());
        }
    }

    for p in prefixes {
        if lower == p {
            return (true, String::new());
        }
        if let Some(rest_raw) = lower.strip_prefix(&p) {
            let offset = trimmed.len() - rest_raw.len();
            let rest = trimmed[offset..].trim_start_matches(|c: char| {
                c.is_whitespace() || matches!(c, ',' | ':' | ';' | '.' | '!')
            });
            return (true, rest.trim().to_string());
        }
    }

    (false, trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wake_phrase_matches_and_preserves_trailing_command() {
        assert_eq!(
            strip_wake_phrase("Hey Nexii, what's next?", "Hey Nexii"),
            (true, "what's next?".to_string())
        );
        assert_eq!(
            strip_wake_phrase("hey nexii", "Hey Nexii"),
            (true, String::new())
        );
        assert_eq!(
            strip_wake_phrase("add task Review OCR", "Hey Nexii"),
            (false, "add task Review OCR".to_string())
        );
    }
}
