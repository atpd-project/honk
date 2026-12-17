//! Line-preserving JSONC stripper (`//` line comments, `/* ... */` block
//! comments and trailing commas), matching `sing-box`'s JSONC configuration input.

/// Strips comments and trailing commas outside JSON string literals while
/// preserving every `\n` so line numbers in downstream parse errors stay exact.
pub fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    let mut in_string = false;

    while i < len {
        let b = bytes[i];
        if in_string {
            if b == b'\\' {
                out.push('\\');
                i += 1;
                // Copy the escaped char whole so multi-byte UTF-8 never splits.
                if let Some(ch) = input[i..].chars().next() {
                    out.push(ch);
                    i += ch.len_utf8();
                }
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            let ch = input[i..].chars().next().unwrap_or('\u{fffd}');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        match b {
            b'"' => {
                in_string = true;
                out.push('"');
                i += 1;
                continue;
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                i = skip_line_comment(bytes, i);
                continue;
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                let end = skip_block_comment(bytes, i);
                out.extend(bytes[i..end].iter().filter(|&&c| c == b'\n').map(|_| '\n'));
                i = end;
                continue;
            }
            b',' if matches!(next_significant(bytes, i + 1), Some(b'}' | b']')) => {
                // Trailing comma: replaced by a space to keep columns stable.
                out.push(' ');
                i += 1;
                continue;
            }
            _ => {}
        }

        let ch = input[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 2;
    while i + 1 < bytes.len() {
        if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            return i + 2;
        }
        i += 1;
    }
    bytes.len()
}

/// First byte after `i` that is not whitespace or inside a comment.
fn next_significant(bytes: &[u8], mut i: usize) -> Option<u8> {
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'/' if bytes.get(i + 1) == Some(&b'/') => i = skip_line_comment(bytes, i),
            b'/' if bytes.get(i + 1) == Some(&b'*') => i = skip_block_comment(bytes, i),
            other => return Some(other),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::strip_jsonc;

    #[test]
    fn strips_line_and_block_comments_preserving_strings_and_newlines() {
        let src = r#"{
  // top comment
  "url": "https://example.com/*not-a-comment*/",
  "escaped": "quote\"//still-string",
  /* multi
     line
     comment */
  "level": "info" // trailing
}"#;
        let stripped = strip_jsonc(src);
        assert_eq!(stripped.lines().count(), src.lines().count());
        let val: serde_json::Value = serde_json::from_str(&stripped).expect("valid JSON");
        assert_eq!(val["url"], "https://example.com/*not-a-comment*/");
        assert_eq!(val["escaped"], "quote\"//still-string");
        assert_eq!(val["level"], "info");
    }

    #[test]
    fn strips_trailing_commas_but_not_inside_strings() {
        let src = "{\n  \"a\": [1, 2, /* c */ ],\n  \"b\": \"x,}\",\n  \"c\": {\"d\": 1,}, // t\n}";
        let stripped = strip_jsonc(src);
        assert_eq!(stripped.lines().count(), src.lines().count());
        let val: serde_json::Value = serde_json::from_str(&stripped).expect("valid JSON");
        assert_eq!(val["a"], serde_json::json!([1, 2]));
        assert_eq!(val["b"], "x,}");
        assert_eq!(val["c"]["d"], 1);
    }

    #[test]
    fn escape_before_multibyte_char_does_not_panic() {
        // Invalid JSON escape, but the stripper must not split UTF-8.
        let stripped = strip_jsonc("{\"k\": \"\\中\"}");
        assert_eq!(stripped, "{\"k\": \"\\中\"}");
    }
}
