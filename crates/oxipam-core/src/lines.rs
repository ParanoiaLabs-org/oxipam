//! How Linux-PAM reads its configuration files: lines continued with a
//! backslash, comments, blank lines. On bytes, because nothing says that
//! these files are UTF-8.

/// `_pam_line_assemble` (1.7.3): the logical lines, and whether the file
/// ended outside a continued one. `joint` takes the place of the backslash
/// and the line's end; without one the parts are joined as they are.
pub fn assemble(content: &[u8], joint: Option<u8>) -> (Vec<Vec<u8>>, bool) {
    let mut out = Vec::new();
    let mut buf: Option<Vec<u8>> = None;
    let mut complete = true;

    for raw in content.split_inclusive(|b| *b == b'\n') {
        // getline() returns more, but the string functions stop at a NUL.
        let raw = raw.split(|b| *b == 0).next().unwrap_or(b"");

        // _pam_str_unescnl: a backslash before trailing blanks continues.
        let text = trim_end(raw);
        let mut line = raw.to_vec();
        let continued = text.last() == Some(&b'\\');
        if continued {
            line.truncate(text.len() - 1);
            line.extend(joint);
        }

        // _pam_str_trim: skip leading blanks, cut at `#`. A comment ends
        // the line even if a backslash is in it.
        let start = line.iter().position(|b| !matches!(b, b' ' | b'\t')).unwrap_or(line.len());
        let end = line.iter().position(|b| *b == b'#').unwrap_or(line.len());
        let part = line.get(start..end).unwrap_or(b"");
        complete = !continued || end < line.len();

        if !part.is_empty() && (!complete || buf.is_some() || part.first() != Some(&b'\n')) {
            buf.get_or_insert_default().extend_from_slice(part);
        }
        if complete {
            out.extend(buf.take().filter(|b| !b.is_empty()));
        }
    }
    (out, complete)
}

fn trim_end(line: &[u8]) -> &[u8] {
    let end = line.iter().rposition(|b| !matches!(b, b' ' | b'\t' | b'\n')).map_or(0, |i| i + 1);
    line.get(..end).unwrap_or(b"")
}

/// `_assemble_line` as `pam_env.c` had it up to 1.5.3: blanks at the start
/// of a line stay, and reading stops for good at a line that is too long
/// or has a NUL in front.
pub fn assemble_153(content: &[u8]) -> Vec<Vec<u8>> {
    const BUF_SIZE: usize = 8192;
    let mut out = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    for raw in content.split_inclusive(|b| *b == b'\n') {
        if raw.first() == Some(&0) || buf.len() + raw.len() >= BUF_SIZE {
            return out;
        }
        let raw = raw.split(|b| *b == 0).next().unwrap_or(b"");
        let Some(start) = raw.iter().position(|b| !matches!(b, b' ' | b'\t' | b'\n')) else { continue };
        if raw[start] == b'#' {
            continue;
        }
        let comment = raw.iter().position(|b| *b == b'#');
        let text = trim_end(raw);
        match comment {
            None if text.last() == Some(&b'\\') => {
                buf.extend_from_slice(&text[..text.len() - 1]);
                continue;
            }
            Some(end) => buf.extend_from_slice(&raw[..end]),
            None => buf.extend_from_slice(raw),
        }
        out.push(std::mem::take(&mut buf));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(l: Vec<Vec<u8>>) -> Vec<String> {
        l.into_iter().map(|l| String::from_utf8(l).unwrap()).collect()
    }

    #[test]
    fn joins() {
        let f = b"# c\n\n  A=1 # x\nB=\\\n  2\nC=\\ # no\nD=3";
        assert_eq!(text(assemble(f, None).0), ["A=1 ", "B=2\n", "C=\\ ", "D=3"]);
        assert_eq!(text(assemble(f, Some(b' ')).0)[1], "B= 2\n");
        assert!(assemble(f, None).1);
        assert_eq!(text(assemble_153(f)), ["  A=1 ", "B=  2\n", "C=\\ ", "D=3"]);
        assert_eq!(assemble(b"A\nB\\\n", None), (vec![b"A\n".to_vec()], false));
        assert_eq!(text(assemble_153(b"A\nB\\\n")), ["A\n"]);
        // A continued line with nothing in it makes none.
        assert!(assemble(b"\\\n\n", None).0.is_empty());
    }
}
