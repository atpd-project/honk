//! Line-preserving JSONC comment stripper (`//` line comments and `/* ... */`
//! block comments), matching `sing-box`'s JSONC configuration input.

/// Strips `//` and `/* ... */` comments outside JSON string literals while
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
            if b == b'\\' && i + 1 < len {
                let start = i;
                i += 2;
                out.push_str(&input[start..i]);
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < len {
            let next = bytes[i + 1];
            if next == b'/' {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if next == b'*' {
                i += 2;
                while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                if i + 1 < len {
                    i += 2;
                } else {
                    i = len;
                }
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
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
}
