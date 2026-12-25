//! A small, strict JSON reader and writer.
//!
//! The engine talks to systemd-logind over Varlink, which is JSON. The
//! other end is a system service, but it still is input, so the reader is
//! written to refuse rather than to guess: one value per document, no
//! trailing bytes, bounded depth, valid UTF-8 and valid escapes only.
//! Numbers are kept as their text; callers ask for the integer type they
//! expect.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Nesting deeper than this is refused.
const MAX_DEPTH: usize = 32;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Value {
    Null,
    Bool(bool),
    /// A number, as written (validated against the JSON grammar).
    Number(String),
    String(String),
    Array(Vec<Value>),
    /// Keys are unique; a document that repeats a key is refused.
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn object(pairs: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
        Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    pub fn str(s: &str) -> Value {
        Value::String(s.to_owned())
    }

    pub fn uint(n: u64) -> Value {
        Value::Number(n.to_string())
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(m) => m.get(key),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// A non-negative integer written without fraction or exponent.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Number(n) => n.parse().ok(),
            _ => None,
        }
    }

    /// Serialize. Object keys come out in sorted order.
    pub fn write(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Number(n) => out.push_str(n),
            Value::String(s) => write_string(s, out),
            Value::Array(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Value::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }

    pub fn to_json(&self) -> String {
        let mut s = String::new();
        self.write(&mut s);
        s
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// The text ended inside a value.
    Truncated,
    /// A byte that cannot start or continue a value here.
    Unexpected(usize),
    /// Bytes after the one value.
    Trailing(usize),
    TooDeep,
    BadEscape(usize),
    BadNumber(usize),
    DuplicateKey(usize),
    NotUtf8,
}

/// Parse exactly one JSON value.
pub fn parse(text: &[u8]) -> Result<Value, Error> {
    let text = std::str::from_utf8(text).map_err(|_| Error::NotUtf8)?;
    let mut p = Parser { s: text.as_bytes(), at: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.at != p.s.len() {
        return Err(Error::Trailing(p.at));
    }
    Ok(v)
}

struct Parser<'a> {
    /// Known to be valid UTF-8.
    s: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.at).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn literal(&mut self, word: &str, v: Value) -> Result<Value, Error> {
        let end = self.at + word.len();
        match self.s.get(self.at..end) {
            Some(got) if got == word.as_bytes() => {
                self.at = end;
                Ok(v)
            }
            Some(_) => Err(Error::Unexpected(self.at)),
            None => Err(Error::Truncated),
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        match self.peek() {
            None => Err(Error::Truncated),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.at += 1;
                    return Ok(Value::Array(items));
                }
                loop {
                    self.ws();
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.at += 1,
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Value::Array(items));
                        }
                        Some(_) => return Err(Error::Unexpected(self.at)),
                        None => return Err(Error::Truncated),
                    }
                }
            }
            Some(b'{') => {
                self.at += 1;
                let mut map = BTreeMap::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.at += 1;
                    return Ok(Value::Object(map));
                }
                loop {
                    self.ws();
                    let key_at = self.at;
                    match self.peek() {
                        Some(b'"') => {}
                        Some(_) => return Err(Error::Unexpected(self.at)),
                        None => return Err(Error::Truncated),
                    }
                    let key = self.string()?;
                    self.ws();
                    match self.peek() {
                        Some(b':') => self.at += 1,
                        Some(_) => return Err(Error::Unexpected(self.at)),
                        None => return Err(Error::Truncated),
                    }
                    self.ws();
                    let v = self.value(depth + 1)?;
                    if map.insert(key, v).is_some() {
                        return Err(Error::DuplicateKey(key_at));
                    }
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.at += 1,
                        Some(b'}') => {
                            self.at += 1;
                            return Ok(Value::Object(map));
                        }
                        Some(_) => return Err(Error::Unexpected(self.at)),
                        None => return Err(Error::Truncated),
                    }
                }
            }
            Some(_) => Err(Error::Unexpected(self.at)),
        }
    }

    fn number(&mut self) -> Result<Value, Error> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => self.digits(),
            _ => return Err(Error::BadNumber(start)),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Error::BadNumber(start));
            }
            self.digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Error::BadNumber(start));
            }
            self.digits();
        }
        // The slice holds ASCII only.
        let text = self.s.get(start..self.at).unwrap_or_default();
        Ok(Value::Number(String::from_utf8_lossy(text).into_owned()))
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let at = self.at;
        let hex = self.s.get(at..at + 4).ok_or(Error::Truncated)?;
        let mut n = 0u32;
        for b in hex {
            let d = (*b as char).to_digit(16).ok_or(Error::BadEscape(at))?;
            n = n * 16 + d;
        }
        self.at += 4;
        Ok(n)
    }

    /// At an opening quote.
    fn string(&mut self) -> Result<String, Error> {
        self.at += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let at = self.at;
            let b = self.peek().ok_or(Error::Truncated)?;
            self.at += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let e = self.peek().ok_or(Error::Truncated)?;
                    self.at += 1;
                    let c = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&hi) {
                                // A surrogate pair, or nothing.
                                if self.s.get(self.at..self.at + 2) != Some(b"\\u") {
                                    return Err(Error::BadEscape(at));
                                }
                                self.at += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(Error::BadEscape(at));
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            char::from_u32(code).ok_or(Error::BadEscape(at))?
                        }
                        _ => return Err(Error::BadEscape(at)),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                0..=0x1f => return Err(Error::Unexpected(at)),
                _ => out.push(b),
            }
        }
        // Whole input was UTF-8 and escapes produce UTF-8; a split inside a
        // multi-byte character cannot happen because quote and backslash
        // never occur inside one.
        String::from_utf8(out).map_err(|_| Error::NotUtf8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_it_writes() {
        let v = Value::object([
            ("a", Value::uint(18_446_744_073_709_551_615)),
            ("b", Value::Array(vec![Value::Null, Value::Bool(true), Value::str("x\"\\\n\u{1}é😀")])),
            ("c", Value::object([])),
        ]);
        let text = v.to_json();
        assert_eq!(parse(text.as_bytes()), Ok(v));
    }

    #[test]
    fn accepts_the_grammar() {
        let v = parse(br#" { "k" : [ 1 , -2.5e+3 , "\u00e9\ud83d\ude00\/" , false ] } "#).unwrap();
        let arr = v.get("k").unwrap();
        assert_eq!(
            *arr,
            Value::Array(vec![
                Value::Number("1".into()),
                Value::Number("-2.5e+3".into()),
                Value::str("é😀/"),
                Value::Bool(false),
            ])
        );
        assert_eq!(Value::Number("-1".into()).as_u64(), None);
        assert_eq!(Value::Number("1.0".into()).as_u64(), None);
        assert_eq!(Value::Number("7".into()).as_u64(), Some(7));
    }

    #[test]
    fn refuses_what_is_not_json() {
        for bad in [
            &b""[..],
            b"{",
            b"[1,]",
            b"{\"a\":1,}",
            b"{\"a\":1,\"a\":2}",
            b"01",
            b"1.",
            b"-",
            b"\"\\x\"",
            b"\"\\ud800\"",
            b"\"\\udc00\"",
            b"\"a\nb\"",
            b"nul",
            b"1 2",
            b"\xff",
            b"{a:1}",
        ] {
            assert!(parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        let deep = "[".repeat(100) + &"]".repeat(100);
        assert_eq!(parse(deep.as_bytes()), Err(Error::TooDeep));
    }
}
