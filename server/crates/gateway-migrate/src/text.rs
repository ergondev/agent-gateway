//! Cleans text of a legacy source, a database or a remote gateway before a report or an error shows it.
//!
//! Such text can hold a credential, or control characters that change what a terminal displays.

use gateway_core::redact_secrets;

/// Longest value that a report shows. Names, projects and versions are far shorter.
const MAX_LABEL_CHARS: usize = 200;

/// One value, such as a name or a version: one line, without credentials, and cut when it is long.
pub fn label(value: &str) -> String {
    let clean = line(value);
    match clean.char_indices().nth(MAX_LABEL_CHARS) {
        Some((end, _)) => format!("{}...", &clean[..end]),
        None => clean,
    }
}

/// A whole message on one line, without credentials or control characters.
pub fn line(text: &str) -> String {
    // In this order, because control characters can split a credential and hide a part of it.
    redact_secrets(&strip_controls(text), &[])
}

/// Removes terminal sequences, control characters and invisible formatting characters. A line break or
/// a tab becomes a space, so the words around it stay apart.
fn strip_controls(text: &str) -> String {
    let mut clean = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(char) = chars.next() {
        let starts_sequence =
            char == '\u{9b}' || (char == '\u{1b}' && chars.next_if_eq(&'[').is_some());
        if starts_sequence {
            while chars.next_if(|c| matches!(c, ' '..='?')).is_some() {}
            chars.next_if(|c| matches!(c, '@'..='~'));
        } else if matches!(char, '\n' | '\r' | '\t') {
            clean.push(' ');
        } else if !is_hidden(char) {
            clean.push(char);
        }
    }
    clean
}

/// Control characters, and characters that reorder or hide the text around them.
fn is_hidden(char: char) -> bool {
    char.is_control()
        || matches!(
            char,
            '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_sequences_and_control_characters_are_removed() {
        assert_eq!(label("a\u{1b}[31;1mred\u{1b}[0m\r\nb\u{7}"), "ared  b");
        assert_eq!(label("\u{9b}2Jx\u{202e}y\u{200b}z"), "xyz");
        // An unknown sequence loses its introducer and stays visible.
        assert_eq!(label("\u{1b}]0;title\u{7}"), "]0;title");
        assert_eq!(label("acme/shop caf\u{e9}"), "acme/shop caf\u{e9}");
    }

    #[test]
    fn credentials_are_redacted_even_when_control_characters_split_them() {
        for text in [
            "sk-ant-oat01-hunter2hunter2",
            "sk-ant-oat01-aaaa\u{1b}[0mhunter2",
            "Bearer\nhunter2hunter2",
            "postgres://user:hunter2@db.example.com/x",
        ] {
            assert!(!line(text).contains("hunter2"), "{text:?}: {}", line(text));
        }
    }

    #[test]
    fn a_long_value_is_cut_between_characters() {
        let cut = label(&"\u{e9}".repeat(5_000));
        assert_eq!(cut.chars().count(), MAX_LABEL_CHARS + 3);
        assert_eq!(label(&"a".repeat(MAX_LABEL_CHARS)).len(), MAX_LABEL_CHARS);
    }
}
