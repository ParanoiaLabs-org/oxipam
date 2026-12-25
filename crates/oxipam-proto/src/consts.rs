//! Flag bits, item numbers and message styles from `_pam_types.h` and
//! `pam_modules.h`.

pub const PAM_SILENT: u32 = 0x8000;
pub const PAM_DISALLOW_NULL_AUTHTOK: u32 = 0x0001;
pub const PAM_ESTABLISH_CRED: u32 = 0x0002;
pub const PAM_DELETE_CRED: u32 = 0x0004;
pub const PAM_REINITIALIZE_CRED: u32 = 0x0008;
pub const PAM_REFRESH_CRED: u32 = 0x0010;
pub const PAM_CHANGE_EXPIRED_AUTHTOK: u32 = 0x0020;
/// Module-only: first pass of `pam_chauthtok`.
pub const PAM_PRELIM_CHECK: u32 = 0x4000;
/// Module-only: second pass of `pam_chauthtok`.
pub const PAM_UPDATE_AUTHTOK: u32 = 0x2000;
pub const PAM_DATA_REPLACE: u32 = 0x2000_0000;
pub const PAM_DATA_SILENT: u32 = 0x4000_0000;

pub const PAM_SERVICE: i32 = 1;
pub const PAM_USER: i32 = 2;
pub const PAM_TTY: i32 = 3;
pub const PAM_RHOST: i32 = 4;
pub const PAM_CONV: i32 = 5;
pub const PAM_AUTHTOK: i32 = 6;
pub const PAM_OLDAUTHTOK: i32 = 7;
pub const PAM_RUSER: i32 = 8;
pub const PAM_USER_PROMPT: i32 = 9;
pub const PAM_FAIL_DELAY: i32 = 10;
pub const PAM_XDISPLAY: i32 = 11;
pub const PAM_XAUTHDATA: i32 = 12;
pub const PAM_AUTHTOK_TYPE: i32 = 13;

pub const PAM_PROMPT_ECHO_OFF: u32 = 1;
pub const PAM_PROMPT_ECHO_ON: u32 = 2;
pub const PAM_ERROR_MSG: u32 = 3;
pub const PAM_TEXT_INFO: u32 = 4;
pub const PAM_RADIO_TYPE: u32 = 5;
pub const PAM_BINARY_PROMPT: u32 = 7;

pub const PAM_MAX_NUM_MSG: usize = 32;
pub const PAM_MAX_MSG_SIZE: usize = 512;
pub const PAM_MAX_RESP_SIZE: usize = 512;

/// Where the daemon listens unless told otherwise.
pub const DEFAULT_SOCKET: &str = "/run/oxipam/pamd.sock";
/// Environment variable the shim and client read to find the socket. It is
/// honoured only when the process is not running setuid/setgid.
pub const SOCKET_ENV: &str = "OXIPAM_SOCKET";

/// The six stack functions.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum Op {
    Authenticate = 1,
    Setcred = 2,
    AcctMgmt = 3,
    OpenSession = 4,
    CloseSession = 5,
    Chauthtok = 6,
}

impl Op {
    pub const ALL: [Op; 6] = [
        Op::Authenticate,
        Op::Setcred,
        Op::AcctMgmt,
        Op::OpenSession,
        Op::CloseSession,
        Op::Chauthtok,
    ];

    pub fn from_u8(v: u8) -> Option<Op> {
        Self::ALL.into_iter().find(|o| *o as u8 == v)
    }

    /// What Linux-PAM calls the function in a module's log line
    /// (`_pam_choice2str`): `pam_unix(sshd:auth): ...`.
    pub const fn log_name(self) -> &'static str {
        match self {
            Op::Authenticate => "auth",
            Op::Setcred => "setcred",
            Op::AcctMgmt => "account",
            Op::OpenSession | Op::CloseSession => "session",
            Op::Chauthtok => "chauthtok",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Op::Authenticate => "authenticate",
            Op::Setcred => "setcred",
            Op::AcctMgmt => "acct_mgmt",
            Op::OpenSession => "open_session",
            Op::CloseSession => "close_session",
            Op::Chauthtok => "chauthtok",
        }
    }
}

/// Options for the daemon, one argument per line. Read by `oxipamd
/// --config`, and by a private engine so that it runs the way the system
/// daemon would have.
pub const DEFAULT_CONFIG: &str = "/etc/oxipam/oxipamd.conf";
