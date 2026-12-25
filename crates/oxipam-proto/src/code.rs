//! PAM return codes as a closed enum.
//!
//! Values and names are those of Linux-PAM's `_pam_types.h` and
//! `pam_tokens.h`. Inside the engine a return code is always a `PamCode`, so
//! an out-of-range value cannot be represented.

/// Number of return values (`_PAM_RETURN_VALUES`).
pub const RETURN_VALUES: usize = 32;

macro_rules! codes {
    ($( $variant:ident = $val:literal, $token:literal, $msg:literal; )*) => {
        /// A PAM return code, 0..=31.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        #[repr(u8)]
        pub enum PamCode {
            $( $variant = $val, )*
        }

        impl PamCode {
            /// All codes in numeric order.
            pub const ALL: [PamCode; RETURN_VALUES] = [ $( PamCode::$variant, )* ];

            /// The name used in `[value=action]` controls (`pam_tokens.h`).
            pub const fn token(self) -> &'static str {
                match self { $( PamCode::$variant => $token, )* }
            }

            /// The English text `pam_strerror` returns.
            pub const fn strerror(self) -> &'static str {
                match self { $( PamCode::$variant => $msg, )* }
            }
        }
    };
}

codes! {
    Success = 0, "success", "Success";
    OpenErr = 1, "open_err", "Failed to load module";
    SymbolErr = 2, "symbol_err", "Symbol not found";
    ServiceErr = 3, "service_err", "Error in service module";
    SystemErr = 4, "system_err", "System error";
    BufErr = 5, "buf_err", "Memory buffer error";
    PermDenied = 6, "perm_denied", "Permission denied";
    AuthErr = 7, "auth_err", "Authentication failure";
    CredInsufficient = 8, "cred_insufficient", "Insufficient credentials to access authentication data";
    AuthinfoUnavail = 9, "authinfo_unavail", "Authentication service cannot retrieve authentication info";
    UserUnknown = 10, "user_unknown", "User not known to the underlying authentication module";
    Maxtries = 11, "maxtries", "Have exhausted maximum number of retries for service";
    NewAuthtokReqd = 12, "new_authtok_reqd", "Authentication token is no longer valid; new one required";
    AcctExpired = 13, "acct_expired", "User account has expired";
    SessionErr = 14, "session_err", "Cannot make/remove an entry for the specified session";
    CredUnavail = 15, "cred_unavail", "Authentication service cannot retrieve user credentials";
    CredExpired = 16, "cred_expired", "User credentials expired";
    CredErr = 17, "cred_err", "Failure setting user credentials";
    NoModuleData = 18, "no_module_data", "No module specific data is present";
    ConvErr = 19, "conv_err", "Conversation error";
    AuthtokErr = 20, "authtok_err", "Authentication token manipulation error";
    AuthtokRecoveryErr = 21, "authtok_recover_err", "Authentication information cannot be recovered";
    AuthtokLockBusy = 22, "authtok_lock_busy", "Authentication token lock busy";
    AuthtokDisableAging = 23, "authtok_disable_aging", "Authentication token aging disabled";
    TryAgain = 24, "try_again", "Failed preliminary check by password service";
    Ignore = 25, "ignore", "The return value should be ignored by PAM dispatch";
    Abort = 26, "abort", "Critical error - immediate abort";
    AuthtokExpired = 27, "authtok_expired", "Authentication token expired";
    ModuleUnknown = 28, "module_unknown", "Module is unknown";
    BadItem = 29, "bad_item", "Bad item passed to pam_*_item()";
    ConvAgain = 30, "conv_again", "Conversation is waiting for event";
    Incomplete = 31, "incomplete", "Application needs to call libpam again";
}

impl PamCode {
    /// The code a broken configuration line or a missing function yields
    /// (`PAM_MUST_FAIL_CODE`).
    pub const MUST_FAIL: PamCode = PamCode::PermDenied;

    pub const fn as_i32(self) -> i32 {
        self as u8 as i32
    }

    pub const fn index(self) -> usize {
        self as u8 as usize
    }

    pub fn from_i32(v: i32) -> Option<PamCode> {
        if (0..RETURN_VALUES as i32).contains(&v) {
            Some(Self::ALL[v as usize])
        } else {
            None
        }
    }

    pub fn from_u32(v: u32) -> Option<PamCode> {
        if (v as usize) < RETURN_VALUES {
            Some(Self::ALL[v as usize])
        } else {
            None
        }
    }

    pub const fn is_success(self) -> bool {
        matches!(self, PamCode::Success)
    }
}

/// Text for any integer, as `pam_strerror` gives it.
pub fn strerror(errnum: i32) -> &'static str {
    match PamCode::from_i32(errnum) {
        Some(c) => c.strerror(),
        None => "Unknown PAM error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbering_is_dense() {
        for (i, c) in PamCode::ALL.iter().enumerate() {
            assert_eq!(c.index(), i);
            assert_eq!(PamCode::from_i32(i as i32), Some(*c));
        }
        assert_eq!(PamCode::from_i32(-1), None);
        assert_eq!(PamCode::from_i32(32), None);
    }
}
