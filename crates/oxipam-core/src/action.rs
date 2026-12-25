//! Control flags: what the stack does with a module's return value.
//!
//! Mirrors the keyword table in `_pam_parse_conf_file` and the bracket
//! parser `_pam_parse_control` (`pam_handlers.c`, `pam_misc.c`).

use oxipam_proto::code::{PamCode, RETURN_VALUES};
use std::num::NonZeroU32;

/// What to do with one return value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Ignore,
    Ok,
    Done,
    Bad,
    Die,
    Reset,
    /// Skip this many following entries of the same level.
    Jump(NonZeroU32),
}

impl Action {
    /// Linux-PAM's integer encoding (`_PAM_ACTION_*`): jumps are positive,
    /// the named actions are 0, -1, ... -5. Used by the differential tests
    /// and the Lean model, which share this encoding.
    pub fn as_i64(self) -> i64 {
        match self {
            Action::Ignore => 0,
            Action::Ok => -1,
            Action::Done => -2,
            Action::Bad => -3,
            Action::Die => -4,
            Action::Reset => -5,
            Action::Jump(n) => i64::from(n.get()),
        }
    }
}

/// One action per return code.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Actions(pub [Action; RETURN_VALUES]);

impl Actions {
    pub const fn all(a: Action) -> Actions {
        Actions([a; RETURN_VALUES])
    }

    pub fn get(&self, code: PamCode) -> Action {
        self.0[code.index()]
    }

    fn keyword(success: Action, ignore: Option<Action>, default: Action) -> Actions {
        let mut t = [default; RETURN_VALUES];
        t[PamCode::Success.index()] = success;
        t[PamCode::NewAuthtokReqd.index()] = success;
        if let Some(a) = ignore {
            t[PamCode::Ignore.index()] = a;
        }
        Actions(t)
    }

    pub fn required() -> Actions {
        Self::keyword(Action::Ok, Some(Action::Ignore), Action::Bad)
    }

    pub fn requisite() -> Actions {
        Self::keyword(Action::Ok, Some(Action::Ignore), Action::Die)
    }

    pub fn optional() -> Actions {
        Self::keyword(Action::Ok, None, Action::Ignore)
    }

    pub fn sufficient() -> Actions {
        Self::keyword(Action::Done, None, Action::Ignore)
    }
}

/// How the control field of a line reads.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Control {
    Actions(Actions),
    Include,
    Substack,
}

/// Parse the control field. `tok` is the token after bracket stripping, so
/// `[success=ok default=bad]` arrives as `success=ok default=bad`.
///
/// Like the C code, anything that is not one of the six keywords is handed
/// to the bracket parser; a parse error there makes every value `bad`.
pub fn parse_control(tok: &str) -> Control {
    parse_control_diag(tok).0
}

/// [`parse_control`], with what `_pam_parse_control` logs when it gives
/// up on a control field ("pam_parse: expecting return value; [...x]").
pub fn parse_control_diag(tok: &str) -> (Control, Option<String>) {
    let plain = |c| (c, None);
    if tok.eq_ignore_ascii_case("required") {
        plain(Control::Actions(Actions::required()))
    } else if tok.eq_ignore_ascii_case("requisite") {
        plain(Control::Actions(Actions::requisite()))
    } else if tok.eq_ignore_ascii_case("optional") {
        plain(Control::Actions(Actions::optional()))
    } else if tok.eq_ignore_ascii_case("sufficient") {
        plain(Control::Actions(Actions::sufficient()))
    } else if tok.eq_ignore_ascii_case("include") {
        plain(Control::Include)
    } else if tok.eq_ignore_ascii_case("substack") {
        plain(Control::Substack)
    } else {
        let (actions, complaint) = parse_bracket_diag(tok);
        (Control::Actions(actions), complaint)
    }
}

const ACTION_TOKENS: [(&str, Action); 6] = [
    ("ignore", Action::Ignore),
    ("ok", Action::Ok),
    ("done", Action::Done),
    ("bad", Action::Bad),
    ("die", Action::Die),
    ("reset", Action::Reset),
];

fn is_c_space(b: u8) -> bool {
    // isspace() in the C locale.
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `_pam_parse_control` followed by `_pam_set_default_control(.., BAD)`.
///
/// Faithful to the C, including its looseness: value and action names are
/// matched as prefixes in table order, and no separator is required between
/// one `value=action` pair and the next.
pub fn parse_bracket(tok: &str) -> Actions {
    parse_bracket_diag(tok).0
}

/// [`parse_bracket`], with the line the C code logs when it treats the
/// whole field as bad: the reason, and the text it had not yet read.
pub fn parse_bracket_diag(tok: &str) -> (Actions, Option<String>) {
    match parse_pairs(tok.as_bytes()) {
        Ok(actions) => (actions, None),
        Err((why, at)) => {
            let rest = String::from_utf8_lossy(&tok.as_bytes()[at.min(tok.len())..]).into_owned();
            (Actions::all(Action::Bad), Some(format!("pam_parse: {why}; [...{rest}]")))
        }
    }
}

/// The pairs of a control field. `Err`: why the C parser stops, and where
/// its cursor is then.
fn parse_pairs(s: &[u8]) -> Result<Actions, (&'static str, usize)> {
    let mut table: [Option<Action>; RETURN_VALUES] = [None; RETURN_VALUES];
    let mut i = 0usize;

    let skip_space = |i: &mut usize| {
        while *i < s.len() && is_c_space(s[*i]) {
            *i += 1;
        }
    };

    loop {
        skip_space(&mut i);
        if i >= s.len() {
            break;
        }

        // Identify the return value; index 32 is "default".
        let mut ret = None;
        for idx in 0..=RETURN_VALUES {
            let name = if idx < RETURN_VALUES { PamCode::ALL[idx].token() } else { "default" };
            if s[i..].starts_with(name.as_bytes()) {
                ret = Some((idx, name.len()));
                break;
            }
        }
        let Some((ret, len)) = ret else { return Err(("expecting return value", i)) };
        i += len;
        if i >= s.len() {
            return Err(("expecting return value", i));
        }

        skip_space(&mut i);
        if i >= s.len() {
            return Err(("expecting '='", i));
        }
        i += 1;
        if s[i - 1] != b'=' {
            // The C cursor has already moved past the character.
            return Err(("expecting '='", i));
        }

        skip_space(&mut i);
        if i >= s.len() {
            return Err(("expecting action", i));
        }

        let mut act = None;
        for (name, a) in ACTION_TOKENS {
            if s[i..].starts_with(name.as_bytes()) {
                act = Some(a);
                i += name.len();
                break;
            }
        }
        let act = match act {
            Some(a) => a,
            None => {
                if !s[i].is_ascii_digit() {
                    return Err(("expecting jump number", i));
                }
                let mut n: u32 = 0;
                while i < s.len() && s[i].is_ascii_digit() {
                    n = match n.checked_mul(10).and_then(|n| n.checked_add(u32::from(s[i] - b'0'))) {
                        Some(n) if n <= i32::MAX as u32 => n,
                        _ => return Err(("expecting smaller jump number", i)),
                    };
                    i += 1;
                }
                match NonZeroU32::new(n) {
                    Some(n) => Action::Jump(n),
                    None => return Err(("expecting non-zero", i)),
                }
            }
        };

        if ret < RETURN_VALUES {
            table[ret] = Some(act);
        } else {
            for slot in &mut table {
                if slot.is_none() {
                    *slot = Some(act);
                }
            }
        }
    }

    Ok(Actions(table.map(|a| a.unwrap_or(Action::Bad))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jump(n: u32) -> Action {
        Action::Jump(NonZeroU32::new(n).unwrap())
    }

    #[test]
    fn keywords() {
        let r = Actions::required();
        assert_eq!(r.get(PamCode::Success), Action::Ok);
        assert_eq!(r.get(PamCode::NewAuthtokReqd), Action::Ok);
        assert_eq!(r.get(PamCode::Ignore), Action::Ignore);
        assert_eq!(r.get(PamCode::AuthErr), Action::Bad);
        assert_eq!(Actions::requisite().get(PamCode::AuthErr), Action::Die);
        assert_eq!(Actions::sufficient().get(PamCode::Success), Action::Done);
        assert_eq!(Actions::sufficient().get(PamCode::AuthErr), Action::Ignore);
        assert_eq!(Actions::optional().get(PamCode::Ignore), Action::Ignore);
        assert_eq!(parse_control("ReQuIrEd"), Control::Actions(Actions::required()));
        assert_eq!(parse_control("include"), Control::Include);
        assert_eq!(parse_control("substack"), Control::Substack);
    }

    #[test]
    fn bracket_basic() {
        let a = parse_bracket("success=1 default=ignore");
        assert_eq!(a.get(PamCode::Success), jump(1));
        assert_eq!(a.get(PamCode::AuthErr), Action::Ignore);

        let a = parse_bracket("success=ok new_authtok_reqd=ok ignore=ignore default=bad");
        assert_eq!(a, Actions::required());

        // Unlisted values default to bad.
        let a = parse_bracket("success=done");
        assert_eq!(a.get(PamCode::Success), Action::Done);
        assert_eq!(a.get(PamCode::UserUnknown), Action::Bad);
    }

    #[test]
    fn bracket_default_only_fills_gaps_seen_so_far() {
        // `default` fills only what is unset when it is read; later explicit
        // values still override it.
        let a = parse_bracket("default=die success=ok");
        assert_eq!(a.get(PamCode::Success), Action::Ok);
        assert_eq!(a.get(PamCode::AuthErr), Action::Die);
    }

    #[test]
    fn bracket_errors_make_everything_bad() {
        for bad in ["nonsense=ok", "success", "success=", "success=0", "success=maybe", "success ok", "success=99999999999"] {
            assert_eq!(parse_bracket(bad), Actions::all(Action::Bad), "{bad}");
        }
        // An unknown keyword such as "sufficent" also lands here.
        assert_eq!(parse_control("sufficent"), Control::Actions(Actions::all(Action::Bad)));
    }

    #[test]
    fn bracket_c_quirks() {
        // Spaces around '=' are accepted.
        let a = parse_bracket("success = ok  default = bad");
        assert_eq!(a.get(PamCode::Success), Action::Ok);
        // No separator needed between pairs; "ok" is matched as a prefix.
        let a = parse_bracket("success=okauth_err=die");
        assert_eq!(a.get(PamCode::Success), Action::Ok);
        assert_eq!(a.get(PamCode::AuthErr), Action::Die);
        // Empty control: everything defaults to bad.
        assert_eq!(parse_bracket(""), Actions::all(Action::Bad));
    }

    #[test]
    fn complaints_are_the_c_parser_s() {
        let why = |tok| parse_bracket_diag(tok).1;
        assert_eq!(why("success=ok default=bad"), None);
        assert_eq!(why("sufficent").as_deref(), Some("pam_parse: expecting return value; [...sufficent]"));
        assert_eq!(why("nonsense=die").as_deref(), Some("pam_parse: expecting return value; [...nonsense=die]"));
        assert_eq!(why("success").as_deref(), Some("pam_parse: expecting return value; [...]"));
        assert_eq!(why("success ok").as_deref(), Some("pam_parse: expecting '='; [...k]"));
        assert_eq!(why("success=").as_deref(), Some("pam_parse: expecting action; [...]"));
        assert_eq!(why("success=x1").as_deref(), Some("pam_parse: expecting jump number; [...x1]"));
        assert_eq!(why("success=0 x").as_deref(), Some("pam_parse: expecting non-zero; [... x]"));
        assert_eq!(why("success=99999999999").as_deref(), Some("pam_parse: expecting smaller jump number; [...99]"));
        assert_eq!(parse_control_diag("REQUIRED").1, None);
    }
}
