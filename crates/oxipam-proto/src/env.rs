//! The PAM environment list, with the semantics of `pam_putenv`,
//! `pam_getenv` and `pam_getenvlist` (`libpam/pam_env.c`). Shared by the
//! daemon and the shim so both sides agree.

use crate::code::PamCode;

/// An ordered list of `NAME=VALUE` byte strings.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct PamEnv {
    list: Vec<Vec<u8>>,
}

fn name_len(name_value: &[u8]) -> usize {
    name_value.iter().position(|b| *b == b'=').unwrap_or(name_value.len())
}

impl PamEnv {
    pub fn new() -> PamEnv {
        PamEnv::default()
    }

    /// Build from a received list, keeping only well-formed entries: a
    /// non-empty name, an `=`, no NUL.
    pub fn from_list(list: Vec<Vec<u8>>) -> PamEnv {
        let list = list
            .into_iter()
            .filter(|e| {
                let n = name_len(e);
                n > 0 && n < e.len() && !e.contains(&0)
            })
            .collect();
        PamEnv { list }
    }

    pub fn list(&self) -> &[Vec<u8>] {
        &self.list
    }

    pub fn into_list(self) -> Vec<Vec<u8>> {
        self.list
    }

    // Like the C code, the search runs from the end.
    fn search(&self, name: &[u8]) -> Option<usize> {
        self.list
            .iter()
            .rposition(|e| e.len() > name.len() && e.starts_with(name) && e[name.len()] == b'=')
    }

    /// `pam_putenv`: `NAME=VALUE` sets, `NAME=` sets empty, `NAME` deletes.
    pub fn put(&mut self, name_value: &[u8]) -> PamCode {
        if name_value.contains(&0) {
            return PamCode::BadItem;
        }
        let l2eq = name_len(name_value);
        if l2eq == 0 {
            return PamCode::BadItem;
        }
        let item = self.search(&name_value[..l2eq]);
        if l2eq < name_value.len() {
            match item {
                Some(i) => self.list[i] = name_value.to_vec(),
                None => self.list.push(name_value.to_vec()),
            }
            PamCode::Success
        } else {
            match item {
                Some(i) => {
                    self.list.remove(i);
                    PamCode::Success
                }
                None => PamCode::BadItem,
            }
        }
    }

    /// `pam_getenv`: the value of `name`.
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.search(name).map(|i| &self.list[i][name.len() + 1..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_get_delete() {
        let mut e = PamEnv::new();
        assert_eq!(e.put(b"A=1"), PamCode::Success);
        assert_eq!(e.put(b"B="), PamCode::Success);
        assert_eq!(e.put(b"C=3"), PamCode::Success);
        assert_eq!(e.get(b"A"), Some(&b"1"[..]));
        assert_eq!(e.get(b"B"), Some(&b""[..]));
        assert_eq!(e.get(b"AA"), None);
        // Replace keeps position.
        assert_eq!(e.put(b"A=x=y"), PamCode::Success);
        assert_eq!(e.list(), [b"A=x=y".to_vec(), b"B=".to_vec(), b"C=3".to_vec()]);
        // Delete.
        assert_eq!(e.put(b"B"), PamCode::Success);
        assert_eq!(e.put(b"B"), PamCode::BadItem);
        assert_eq!(e.put(b"=x"), PamCode::BadItem);
        assert_eq!(e.put(b""), PamCode::BadItem);
        assert_eq!(e.list().len(), 2);
    }
}
