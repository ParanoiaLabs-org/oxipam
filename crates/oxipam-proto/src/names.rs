//! Validated names. A value of these types has passed the checks, so code
//! that takes one does not need to re-check.

use std::fmt;

/// Why a name was rejected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NameError {
    Empty,
    TooLong,
    BadByte,
    Reserved,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NameError::Empty => "empty name",
            NameError::TooLong => "name too long",
            NameError::BadByte => "name contains a forbidden character",
            NameError::Reserved => "name is reserved",
        })
    }
}

impl std::error::Error for NameError {}

/// A PAM service name: one path component, lower case, as `pam_start`
/// normalises it.
///
/// Linux-PAM keeps whatever follows the last `/` and lower-cases it. We do
/// the same and then refuse anything that could still leave the
/// configuration directory.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ServiceName(String);

impl ServiceName {
    pub const MAX_LEN: usize = 255;

    /// Normalise like `pam_start`, then validate.
    pub fn normalise(raw: &[u8]) -> Result<ServiceName, NameError> {
        let tail = match raw.iter().rposition(|b| *b == b'/') {
            Some(i) => &raw[i + 1..],
            None => raw,
        };
        if tail.is_empty() {
            return Err(NameError::Empty);
        }
        if tail.len() > Self::MAX_LEN {
            return Err(NameError::TooLong);
        }
        if tail == b"." || tail == b".." {
            return Err(NameError::Reserved);
        }
        let mut s = String::with_capacity(tail.len());
        for &b in tail {
            // Printable ASCII only, no separators, no shell or path specials
            // that have no business in a file name under /etc/pam.d.
            if !(0x21..=0x7e).contains(&b) || b == b'/' || b == b'\\' {
                return Err(NameError::BadByte);
            }
            s.push(b.to_ascii_lowercase() as char);
        }
        Ok(ServiceName(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A user name as PAM carries it. PAM itself puts no restriction on
/// PAM_USER; modules look it up. We refuse only what can never be a real
/// account name and is dangerous in files and logs: empty, NUL, control
/// bytes, `:` (passwd field separator), `/`, and over-long names.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct UserName(String);

impl UserName {
    pub const MAX_LEN: usize = 256;

    pub fn new(raw: &[u8]) -> Result<UserName, NameError> {
        if raw.is_empty() {
            return Err(NameError::Empty);
        }
        if raw.len() > Self::MAX_LEN {
            return Err(NameError::TooLong);
        }
        let s = std::str::from_utf8(raw).map_err(|_| NameError::BadByte)?;
        if s.chars().any(|c| c.is_control() || c == ':' || c == '/' || c == '\n') {
            return Err(NameError::BadByte);
        }
        if s == "." || s == ".." {
            return Err(NameError::Reserved);
        }
        Ok(UserName(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UserName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_is_last_component_lowercased() {
        assert_eq!(ServiceName::normalise(b"/usr/bin/SSHD").unwrap().as_str(), "sshd");
        assert_eq!(ServiceName::normalise(b"sudo-i").unwrap().as_str(), "sudo-i");
        assert_eq!(ServiceName::normalise(b"../../etc/passwd").unwrap().as_str(), "passwd");
    }

    #[test]
    fn service_rejects_traversal_and_junk() {
        assert_eq!(ServiceName::normalise(b""), Err(NameError::Empty));
        assert_eq!(ServiceName::normalise(b"foo/"), Err(NameError::Empty));
        assert_eq!(ServiceName::normalise(b".."), Err(NameError::Reserved));
        assert_eq!(ServiceName::normalise(b"a b"), Err(NameError::BadByte));
        assert_eq!(ServiceName::normalise(b"a\0b"), Err(NameError::BadByte));
    }

    #[test]
    fn user_rejects_separators() {
        assert!(UserName::new(b"alice").is_ok());
        assert!(UserName::new(b"alice@example.org").is_ok());
        assert_eq!(UserName::new(b"a:b"), Err(NameError::BadByte));
        assert_eq!(UserName::new(b"a\nb"), Err(NameError::BadByte));
        assert_eq!(UserName::new(b""), Err(NameError::Empty));
    }
}
