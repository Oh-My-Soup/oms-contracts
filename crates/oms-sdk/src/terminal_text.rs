//! Removal of terminal control sequences from untrusted text.

use std::{iter::Peekable, str::Chars};

/// Strip ANSI escape sequences (CSI, OSC, APC, DCS, PM, SOS, 2-byte ESC),
/// Unicode bidirectional override/isolate/control codepoints, and unsafe C0/C1
/// control characters so untrusted tool/model/user text can NEVER inject terminal
/// control, APC breakout, or Trojan Source / approval-spoofing sequences.
///
/// Preserves printable UTF-8 text plus horizontal tab (`\t`) and newline (`\n`).
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            // 7-bit ESC (`0x1b`)
            '\x1b' => {
                match chars.peek().copied() {
                    // CSI: ESC [ ... <final 0x40..=0x7e>
                    Some('[') => {
                        chars.next();
                        for scalar in chars.by_ref() {
                            if ('@'..='~').contains(&scalar) {
                                break;
                            }
                        }
                    }
                    // OSC: ESC ] ... (BEL | ESC \)
                    Some(']') => {
                        chars.next();
                        consume_string_sequence(&mut chars, true);
                    }
                    // APC (`_`), DCS (`P`), PM (`^`), SOS (`X`): terminated by ST (`ESC \`)
                    Some('_' | 'P' | '^' | 'X') => {
                        chars.next();
                        consume_string_sequence(&mut chars, false);
                    }
                    // Other 2-byte escape sequence (e.g. `ESC \`, `ESC c`, `ESC 7`)
                    Some(next) if (' '..='~').contains(&next) => {
                        chars.next();
                    }
                    _ => {}
                }
            }
            // C1 8-bit CSI (`0x9b`)
            '\u{009B}' => {
                for scalar in chars.by_ref() {
                    if ('@'..='~').contains(&scalar) {
                        break;
                    }
                }
            }
            // C1 8-bit OSC/APC/DCS/PM/SOS (`0x9d`, `0x9f`, `0x90`, `0x9e`, `0x98`)
            '\u{009D}' | '\u{009F}' | '\u{0090}' | '\u{009E}' | '\u{0098}' => {
                let allow_bel = ch == '\u{009D}';
                consume_string_sequence(&mut chars, allow_bel);
            }
            // Safe whitespace
            '\n' | '\t' => out.push(ch),
            // Drop Unicode bidirectional override/isolate/mark controls
            control if is_bidi_control(control) => {}
            // Drop remaining C0 controls (`0x00..=0x1f`), DEL (`0x7f`), and C1 controls (`0x80..=0x9f`)
            control if control.is_control() => {}
            // Safe Unicode scalar
            other => out.push(other),
        }
    }

    out
}

/// Unicode direction controls. They can make text read differently from what it says.
pub const fn is_bidi_control(scalar: char) -> bool {
    matches!(
        scalar,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

fn consume_string_sequence(chars: &mut Peekable<Chars<'_>>, allow_bel: bool) {
    while let Some(scalar) = chars.next() {
        if allow_bel && scalar == '\x07' {
            break;
        }
        if scalar == '\u{009C}' {
            // C1 String Terminator
            break;
        }
        if scalar == '\x1b' && chars.peek() == Some(&'\\') {
            chars.next();
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_sequences_and_direction_controls_are_removed() {
        for (input, expected) in [
            ("a\x1b[2Jb\x00c\x1b_tsp;x;{}\x1b\\d\n\te", "abcd\n\te"),
            ("a\x1b]52;c;eA==\x07b\x1b]0;t\x1b\\c", "abc"),
            ("a\x1bPq\x07\u{009C}b\u{009B}31mc", "abc"),
            ("\u{202E}safe\u{2066}\u{200F}\u{061C}text", "safetext"),
        ] {
            assert_eq!(sanitize_terminal_text(input), expected, "{input:?}");
        }
    }
}
