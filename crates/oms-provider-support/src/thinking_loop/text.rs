//! Prose normalization, structured-segment filtering, concrete-anchor extraction, and compact
//! 128-bit shingle hashing helpers used by [`super::semantic::SemanticLoopScanner`].

const BPS_DENOM: u128 = 10_000;
const JSON_MIN_FIELDS: usize = 2;
const TABLE_MIN_LINES: usize = 2;
const TABLE_ROW_MIN_PIPES: usize = 2;

/// Compact 128-bit double hash eliminating heap-allocated `String` shingles in ring buffers.
pub(super) type Hash128 = (u64, u64);

/// Remove ATX headings (`# ...`) and standalone whole-line bold/bold-italic titles (`**Title**`).
pub(super) fn strip_summary_titles(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.split('\n') {
        let trimmed = line.trim();
        if is_atx_heading(trimmed) || is_whole_line_bold_title(trimmed) {
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn is_atx_heading(trimmed: &str) -> bool {
    let hashes = trimmed.bytes().take_while(|byte| *byte == b'#').count();
    if !(1..=6).contains(&hashes) {
        return false;
    }
    matches!(trimmed.as_bytes().get(hashes), Some(b' ' | b'\t'))
}

fn is_whole_line_bold_title(trimmed: &str) -> bool {
    if let Some(inner) = trimmed
        .strip_prefix("***")
        .and_then(|rest| rest.strip_suffix("***"))
    {
        return !inner.is_empty();
    }
    if let Some(inner) = trimmed
        .strip_prefix("**")
        .and_then(|rest| rest.strip_suffix("**"))
    {
        return !inner.is_empty() && !inner.contains("**");
    }
    false
}

/// Drop code-shaped lines (fences, indented non-list lines, block/statement delimiter tails).
pub(super) fn strip_code_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split('\n') {
        if !is_code_line(line) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn is_code_line(line: &str) -> bool {
    let stripped_cr = line.strip_suffix('\r').unwrap_or(line);
    let trimmed_start = stripped_cr.trim_start_matches([' ', '\t']);
    if trimmed_start.starts_with("```") {
        return true;
    }
    let indented = stripped_cr.starts_with("  ") || stripped_cr.starts_with('\t');
    if indented && !is_list_item(trimmed_start) {
        return true;
    }
    let trimmed_end = stripped_cr.trim_end_matches([' ', '\t']);
    matches!(
        trimmed_end.as_bytes().last(),
        Some(b'{' | b'}' | b'[' | b']' | b'(' | b';' | b',' | b'>')
    )
}

fn is_list_item(trimmed_start: &str) -> bool {
    let bytes = trimmed_start.as_bytes();
    if matches!(bytes.first(), Some(b'-' | b'*' | b'+'))
        && matches!(bytes.get(1), Some(b' ' | b'\t'))
    {
        return true;
    }
    let digits = bytes
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    digits > 0
        && matches!(bytes.get(digits), Some(b'.' | b')'))
        && matches!(bytes.get(digits.saturating_add(1)), Some(b' ' | b'\t'))
}

/// Skip structured data rows (JSON key/value records and Markdown pipe tables).
pub(super) fn is_structured_segment(segment: &str) -> bool {
    if is_json_record_segment(segment) {
        return true;
    }
    let mut non_blank_lines: usize = 0;
    let mut table_rows: usize = 0;
    for line in segment.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        non_blank_lines = non_blank_lines.saturating_add(1);
        if trimmed.starts_with('|')
            && trimmed.bytes().filter(|byte| *byte == b'|').count() >= TABLE_ROW_MIN_PIPES
        {
            table_rows = table_rows.saturating_add(1);
        }
    }
    non_blank_lines >= TABLE_MIN_LINES
        && table_rows.saturating_mul(10) >= non_blank_lines.saturating_mul(6)
}

fn is_json_record_segment(segment: &str) -> bool {
    let masked = mask_json_strings(segment);
    let trimmed_len = masked.trim().len();
    if trimmed_len == 0 {
        return false;
    }
    let bytes = masked.as_bytes();
    let mut fields: usize = 0;
    let mut field_bytes: usize = 0;
    let mut pos = 0;
    while pos < bytes.len() {
        let at_field_delim =
            pos == 0 || matches!(bytes.get(pos.saturating_sub(1)), Some(b'\n' | b'{' | b','));
        if at_field_delim {
            let mut scan = pos;
            while matches!(bytes.get(scan), Some(b' ' | b'\t' | b'\r')) {
                scan = scan.saturating_add(1);
            }
            if masked
                .get(scan..)
                .is_some_and(|rest| rest.starts_with("\"\""))
            {
                let mut colon = scan.saturating_add(2);
                while matches!(bytes.get(colon), Some(b' ' | b'\t')) {
                    colon = colon.saturating_add(1);
                }
                if bytes.get(colon) == Some(&b':') {
                    let mut val_start = colon.saturating_add(1);
                    while matches!(bytes.get(val_start), Some(b' ' | b'\t')) {
                        val_start = val_start.saturating_add(1);
                    }
                    if let Some(val_len) =
                        match_json_scalar_or_array(masked.get(val_start..).unwrap_or_default())
                    {
                        let end = val_start.saturating_add(val_len);
                        fields = fields.saturating_add(1);
                        field_bytes = field_bytes.saturating_add(end.saturating_sub(pos));
                        pos = end;
                        continue;
                    }
                }
            }
        }
        pos = pos.saturating_add(1);
    }
    fields >= JSON_MIN_FIELDS && field_bytes.saturating_mul(2) >= trimmed_len
}

fn mask_json_strings(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_string = false;
    let mut escaped = false;
    for ch in text.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
                out.push('"');
            } else if ch == '\n' {
                in_string = false;
                out.push('"');
                out.push('\n');
            }
        } else if ch == '"' {
            in_string = true;
            out.push('"');
        } else {
            out.push(ch);
        }
    }
    if in_string {
        out.push('"');
    }
    out
}

fn match_json_scalar_or_array(rest: &str) -> Option<usize> {
    if let Some(len) = match_json_scalar(rest) {
        return Some(len);
    }
    if !rest.starts_with('[') {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut idx = 1;
    while matches!(bytes.get(idx), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        idx = idx.saturating_add(1);
    }
    if bytes.get(idx) == Some(&b']') {
        return Some(idx.saturating_add(1));
    }
    loop {
        let len = match_json_scalar(rest.get(idx..).unwrap_or_default())?;
        idx = idx.saturating_add(len);
        while matches!(bytes.get(idx), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            idx = idx.saturating_add(1);
        }
        match bytes.get(idx) {
            Some(b',') => {
                idx = idx.saturating_add(1);
                while matches!(bytes.get(idx), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                    idx = idx.saturating_add(1);
                }
            }
            Some(b']') => return Some(idx.saturating_add(1)),
            _ => return None,
        }
    }
}

fn match_json_scalar(rest: &str) -> Option<usize> {
    if rest.starts_with("\"\"") {
        return Some(2);
    }
    if rest.starts_with("true") || rest.starts_with("null") {
        return Some(4);
    }
    if rest.starts_with("false") {
        return Some(5);
    }
    let bytes = rest.as_bytes();
    let mut idx = usize::from(bytes.first() == Some(&b'-'));
    if !bytes.get(idx).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    while bytes.get(idx).is_some_and(|byte| {
        byte.is_ascii_digit() || matches!(*byte, b'.' | b'e' | b'E' | b'+' | b'-')
    }) {
        idx = idx.saturating_add(1);
    }
    Some(idx)
}

/// Tokenize normalized prose into space-delimited words (dropping pure numbers) and overlapping
/// character bigrams for unspaced scripts (CJK, Thai, Lao, Khmer, Myanmar).
pub(super) fn normalize_tokens(prose: &str) -> Vec<String> {
    let lowered = prose.to_lowercase();
    let mut tokens = Vec::new();
    let mut unspaced_run: Vec<char> = Vec::new();
    let mut word_run = String::new();
    let mut word_has_alpha = false;

    let flush_unspaced = |run: &mut Vec<char>, out: &mut Vec<String>| {
        if run.len() == 1 {
            if let Some(&only) = run.first() {
                out.push(only.to_string());
            }
        } else if run.len() > 1 {
            for pair in run.windows(2) {
                if let (Some(&first), Some(&second)) = (pair.first(), pair.get(1)) {
                    let mut bigram =
                        String::with_capacity(first.len_utf8().saturating_add(second.len_utf8()));
                    bigram.push(first);
                    bigram.push(second);
                    out.push(bigram);
                }
            }
        }
        run.clear();
    };

    let flush_word = |run: &mut String, has_alpha: &mut bool, out: &mut Vec<String>| {
        if *has_alpha && !run.is_empty() {
            out.push(std::mem::take(run));
        } else {
            run.clear();
        }
        *has_alpha = false;
    };

    for ch in lowered.chars() {
        if is_unspaced_script(ch) {
            flush_word(&mut word_run, &mut word_has_alpha, &mut tokens);
            unspaced_run.push(ch);
        } else if ch.is_alphanumeric() {
            flush_unspaced(&mut unspaced_run, &mut tokens);
            if ch.is_alphabetic() {
                word_has_alpha = true;
            }
            word_run.push(ch);
        } else {
            flush_unspaced(&mut unspaced_run, &mut tokens);
            flush_word(&mut word_run, &mut word_has_alpha, &mut tokens);
        }
    }
    flush_unspaced(&mut unspaced_run, &mut tokens);
    flush_word(&mut word_run, &mut word_has_alpha, &mut tokens);
    tokens
}

fn is_unspaced_script(ch: char) -> bool {
    matches!(
        ch,
        '\u{3040}'..='\u{309F}'
            | '\u{30A0}'..='\u{30FF}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{0E00}'..='\u{0E7F}'
            | '\u{0E80}'..='\u{0EFF}'
            | '\u{1780}'..='\u{17FF}'
            | '\u{1000}'..='\u{109F}'
    )
}

pub(super) fn tokens_joined_byte_len(tokens: &[String]) -> usize {
    if tokens.is_empty() {
        return 0;
    }
    let chars: usize = tokens.iter().map(String::len).sum();
    chars.saturating_add(tokens.len().saturating_sub(1))
}

pub(super) fn trigram_shingle_hashes(tokens: &[String]) -> Vec<Hash128> {
    if tokens.is_empty() {
        return Vec::new();
    }
    let mut hashes = if tokens.len() < 3 {
        let joined = tokens.join(" ");
        vec![hash_128_slices(&[joined.as_bytes()])]
    } else {
        let mut out = Vec::with_capacity(tokens.len().saturating_sub(2));
        for window in tokens.windows(3) {
            if let (Some(first), Some(second), Some(third)) =
                (window.first(), window.get(1), window.get(2))
            {
                out.push(hash_128_slices(&[
                    first.as_bytes(),
                    b" ",
                    second.as_bytes(),
                    b" ",
                    third.as_bytes(),
                ]));
            }
        }
        out
    };
    hashes.sort_unstable();
    hashes.dedup();
    hashes
}

pub(super) fn unique_token_hashes(tokens: &[String]) -> Vec<Hash128> {
    let mut hashes: Vec<Hash128> = tokens
        .iter()
        .map(|token| hash_128_slices(&[token.as_bytes()]))
        .collect();
    hashes.sort_unstable();
    hashes.dedup();
    hashes
}

pub(super) fn jaccard_at_least(left: &[Hash128], right: &[Hash128], min_bps: u16) -> bool {
    if left.is_empty() || right.is_empty() {
        return false;
    }
    let mut left_idx = 0;
    let mut right_idx = 0;
    let mut intersection: usize = 0;
    while let (Some(left_val), Some(right_val)) = (left.get(left_idx), right.get(right_idx)) {
        match left_val.cmp(right_val) {
            std::cmp::Ordering::Equal => {
                intersection = intersection.saturating_add(1);
                left_idx = left_idx.saturating_add(1);
                right_idx = right_idx.saturating_add(1);
            }
            std::cmp::Ordering::Less => {
                left_idx = left_idx.saturating_add(1);
            }
            std::cmp::Ordering::Greater => {
                right_idx = right_idx.saturating_add(1);
            }
        }
    }
    let union = left
        .len()
        .saturating_add(right.len())
        .saturating_sub(intersection);
    if union == 0 {
        return false;
    }
    u128::try_from(intersection)
        .unwrap_or(u128::MAX)
        .saturating_mul(BPS_DENOM)
        >= u128::try_from(union)
            .unwrap_or(u128::MAX)
            .saturating_mul(u128::from(min_bps))
}

/// Extract canonicalized concrete anchors (backtick code spans, filenames/dotted members,
/// multi-segment paths, `snake_case`, `camelCase`, `PascalCase`, and standalone numeric literals).
pub(super) fn extract_concrete_anchor_hashes(prose: &str) -> Vec<Hash128> {
    let mut anchors = Vec::new();

    let mut in_tick = false;
    let mut span_start = 0;
    for (idx, ch) in prose.char_indices() {
        if ch == '`' {
            if in_tick {
                if let Some(span) = prose.get(span_start..idx) {
                    if !span.is_empty() {
                        let canonical = span.to_lowercase();
                        anchors.push(hash_128_slices(&[canonical.as_bytes()]));
                    }
                }
                in_tick = false;
            } else {
                in_tick = true;
                span_start = idx.saturating_add(1);
            }
        }
    }

    for raw_token in prose.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                ',' | ';' | ':' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`' | '!' | '?'
            )
    }) {
        let trimmed = raw_token.trim_matches('.');
        if trimmed.is_empty() {
            continue;
        }
        if is_multi_segment_path(trimmed)
            || is_dotted_member_or_file(trimmed)
            || is_snake_camel_or_pascal_ident(trimmed)
        {
            let canonical = trimmed.to_lowercase();
            anchors.push(hash_128_slices(&[canonical.as_bytes()]));
        }
    }

    // Extract standalone numeric literals (decimal integers/floats and `0x` hex literals) so
    // step-by-step proofs and traces checking distinct values count as introducing new anchors.
    let bytes = prose.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        let prev_is_word = idx > 0
            && bytes
                .get(idx.saturating_sub(1))
                .is_some_and(|prev| prev.is_ascii_alphanumeric() || *prev == b'_');
        if byte.is_ascii_digit() && !prev_is_word {
            let start = idx;
            if byte == b'0'
                && bytes
                    .get(idx.saturating_add(1))
                    .is_some_and(|next| matches!(next, b'x' | b'X'))
                && bytes
                    .get(idx.saturating_add(2))
                    .is_some_and(u8::is_ascii_hexdigit)
            {
                idx = idx.saturating_add(2);
                while bytes.get(idx).is_some_and(u8::is_ascii_hexdigit) {
                    idx = idx.saturating_add(1);
                }
            } else {
                while bytes.get(idx).is_some_and(u8::is_ascii_digit) {
                    idx = idx.saturating_add(1);
                }
                if bytes.get(idx) == Some(&b'.')
                    && bytes
                        .get(idx.saturating_add(1))
                        .is_some_and(u8::is_ascii_digit)
                {
                    idx = idx.saturating_add(1);
                    while bytes.get(idx).is_some_and(u8::is_ascii_digit) {
                        idx = idx.saturating_add(1);
                    }
                }
            }
            let next_is_word = bytes
                .get(idx)
                .is_some_and(|next| next.is_ascii_alphanumeric() || *next == b'_');
            if !next_is_word {
                if let Some(num) = prose.get(start..idx) {
                    let canonical = num.to_ascii_lowercase();
                    anchors.push(hash_128_slices(&[b"num:", canonical.as_bytes()]));
                }
            }
            continue;
        }
        idx = idx.saturating_add(1);
    }

    anchors.sort_unstable();
    anchors.dedup();
    anchors
}

fn is_multi_segment_path(token: &str) -> bool {
    let mut segments = 0usize;
    for part in token.split('/') {
        if part.is_empty()
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return false;
        }
        segments = segments.saturating_add(1);
    }
    segments >= 3
}

fn is_dotted_member_or_file(token: &str) -> bool {
    let Some((stem, ext)) = token.rsplit_once('.') else {
        return false;
    };
    let stem_tail = stem.rsplit('/').next().unwrap_or(stem);
    stem_tail.len() >= 2
        && stem_tail
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        && (1..=5).contains(&ext.len())
        && ext
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        && ext
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_snake_camel_or_pascal_ident(token: &str) -> bool {
    if !token
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return false;
    }
    if let Some(pos) = token.find('_') {
        if pos > 0 && pos.saturating_add(1) < token.len() {
            return true;
        }
    }
    let bytes = token.as_bytes();
    if bytes.first().is_some_and(u8::is_ascii_lowercase) && bytes.iter().any(u8::is_ascii_uppercase)
    {
        return true;
    }
    if bytes.first().is_some_and(u8::is_ascii_uppercase)
        && bytes.get(1).is_some_and(u8::is_ascii_lowercase)
        && bytes
            .get(2..)
            .is_some_and(|rest| rest.iter().any(u8::is_ascii_uppercase))
    {
        return true;
    }
    false
}

/// Deterministic 128-bit double FNV-1a hash with distinct domain seeds.
fn hash_128_slices(slices: &[&[u8]]) -> Hash128 {
    const FNV_OFFSET_A: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME_A: u64 = 0x0000_0100_0000_01b3;
    const FNV_OFFSET_B: u64 = 0x8422_2325_cbf2_9ce4;
    const FNV_PRIME_B: u64 = 0x0000_0100_0000_01f5;

    let mut hash_a = FNV_OFFSET_A;
    let mut hash_b = FNV_OFFSET_B;
    for slice in slices {
        for &byte in *slice {
            hash_a ^= u64::from(byte);
            hash_a = hash_a.wrapping_mul(FNV_PRIME_A);
            hash_b ^= u64::from(byte);
            hash_b = hash_b.wrapping_mul(FNV_PRIME_B);
        }
        hash_a ^= 0xFF;
        hash_a = hash_a.wrapping_mul(FNV_PRIME_A);
        hash_b ^= 0xAA;
        hash_b = hash_b.wrapping_mul(FNV_PRIME_B);
    }
    (hash_a, hash_b)
}
