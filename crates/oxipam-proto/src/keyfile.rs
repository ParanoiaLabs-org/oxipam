//! `KEY value` files such as `/etc/login.defs`.

/// `pam_modutil_search_key`: the value of the first line with this key.
///
/// Byte for byte what Linux-PAM does: the key in any case, followed by
/// blanks or `=` or nothing; `#` starts a comment anywhere, quotes mean
/// nothing, and blanks at the end belong to the value.
pub fn search_key<'t>(text: &'t [u8], key: &[u8]) -> Option<&'t [u8]> {
    let blank = |b: &u8| b.is_ascii_whitespace() || *b == 0x0b;
    text.split(|b| *b == b'\n').find_map(|line| {
        let line = line.split(|b| *b == b'#').next().unwrap_or(b"");
        let line = &line[line.iter().position(|b| !blank(b))?..];
        let end = line.iter().position(|b| matches!(b, b' ' | b'\t' | b'=')).unwrap_or(line.len());
        let (name, rest) = line.split_at(end);
        if !name.eq_ignore_ascii_case(key) {
            return None;
        }
        let start = rest.iter().position(|b| !blank(b) && *b != b'=').unwrap_or(rest.len());
        Some(&rest[start..])
    })
}

#[cfg(test)]
mod tests {
    use super::search_key;

    #[test]
    fn finds_keys() {
        let t = b"# A 1\n\n  B\t2 # two\nBB 3\nc = 4\nD\nE==5\nb 6\nF \"7\"\n";
        let get = |k: &str| search_key(t, k.as_bytes()).map(|v| std::str::from_utf8(v).unwrap());
        assert_eq!(get("A"), None);
        assert_eq!(get("b"), Some("2 "));
        assert_eq!(get("BB"), Some("3"));
        assert_eq!(get("C"), Some("4"));
        assert_eq!(get("D"), Some(""));
        assert_eq!(get("E"), Some("5"));
        assert_eq!(get("F"), Some("\"7\""));
        assert_eq!(get("G"), None);
        assert_eq!(search_key(b"", b""), None);
    }
}
