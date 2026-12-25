//! What a module is and what it may touch.
//!
//! A native module is a value implementing [`Module`]. It gets a [`Ctx`],
//! which is the module-side PAM API (`pam_get_user`, `pam_get_authtok`,
//! `pam_prompt`, items, environment, module data, `pam_fail_delay`) with
//! Rust types. A module has no other way to reach the transaction.

use crate::host::Host;
use crate::log::Prio;
use crate::tx::{Peer, TxCore};
use oxipam_proto::consts::*;
use oxipam_proto::wire::{ConvMsg, Effect};
use oxipam_proto::{Op, PamCode, Secret};
use std::any::Any;

/// The application's conversation function, as the engine sees it.
pub trait Conversation {
    /// Show `msgs` and collect one reply per message. `Err` is the
    /// conversation function's failure code (`PAM_CONV_ERR`,
    /// `PAM_CONV_AGAIN`, `PAM_BUF_ERR`).
    fn converse(&mut self, msgs: &[ConvMsg]) -> Result<Vec<Option<Secret>>, PamCode>;

    /// Have the calling process apply `effects` to itself now, before the
    /// stack goes on. One result per effect: 0, an `errno`, or
    /// [`EFFECT_DEFERRED`](oxipam_proto::wire::EFFECT_DEFERRED) if the
    /// caller will apply it after the call.
    ///
    /// `None` means there is no channel to the caller during the call; the
    /// effects are then handed back with the call's result
    /// ([`crate::tx::CallExtras`]).
    fn apply(&mut self, _effects: &[Effect]) -> Option<Vec<u32>> {
        None
    }

    /// Hand a module's log line to the calling process, to be logged
    /// there. `false`: not delivered; the engine logs it itself.
    fn log(&mut self, _prio: Prio, _line: &str) -> bool {
        false
    }
}

/// A conversation that always fails; for callers with nobody to ask.
pub struct NoConversation;

impl Conversation for NoConversation {
    fn converse(&mut self, _: &[ConvMsg]) -> Result<Vec<Option<Secret>>, PamCode> {
        Err(PamCode::ConvErr)
    }
}

/// A PAM module. Every function defaults to "this module does not provide
/// it", which Linux-PAM reports as `PAM_MODULE_UNKNOWN` when a `pam_sm_*`
/// symbol is missing.
pub trait Module: Send + Sync {
    fn authenticate(&self, _cx: &mut Ctx<'_>, _flags: u32, _args: &[String]) -> PamCode {
        PamCode::ModuleUnknown
    }
    fn setcred(&self, _cx: &mut Ctx<'_>, _flags: u32, _args: &[String]) -> PamCode {
        PamCode::ModuleUnknown
    }
    fn acct_mgmt(&self, _cx: &mut Ctx<'_>, _flags: u32, _args: &[String]) -> PamCode {
        PamCode::ModuleUnknown
    }
    fn open_session(&self, _cx: &mut Ctx<'_>, _flags: u32, _args: &[String]) -> PamCode {
        PamCode::ModuleUnknown
    }
    fn close_session(&self, _cx: &mut Ctx<'_>, _flags: u32, _args: &[String]) -> PamCode {
        PamCode::ModuleUnknown
    }
    fn chauthtok(&self, _cx: &mut Ctx<'_>, _flags: u32, _args: &[String]) -> PamCode {
        PamCode::ModuleUnknown
    }

    /// Functions the C module has but this port does not (with these
    /// arguments): the engine runs
    /// those from the `.so` when it can (`hosted::Fallback`). Not the same
    /// as a function the C module does not have either, which is
    /// `PAM_MODULE_UNKNOWN` in both.
    fn not_ported(&self, _op: Op, _args: &[String]) -> bool {
        false
    }

    /// Whether this operation is run by the module host, from C code.
    fn is_hosted(&self, _op: Op, _args: &[String]) -> bool {
        false
    }

    /// For modules whose result is not ours to type: a hosted C module may
    /// return any `int`, and the evaluator has defined behaviour for all of
    /// them. `Some` replaces the six functions above.
    fn raw_call(&self, _cx: &mut Ctx<'_>, _op: Op, _flags: u32, _args: &[String]) -> Option<i32> {
        None
    }
}

/// Which token `get_authtok` is after.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthtokItem {
    Authtok,
    OldAuthtok,
}

/// String items a module can read and write.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Item {
    Service,
    User,
    Tty,
    Rhost,
    Ruser,
    UserPrompt,
    Xdisplay,
    AuthtokType,
}

/// The module-side API for one module call.
pub struct Ctx<'a> {
    pub(crate) tx: &'a mut TxCore,
    /// The way back to the application. In a cell so that logging, which
    /// may go that way, needs only `&self`; nothing called through it
    /// calls back into the context.
    pub(crate) conv: std::cell::RefCell<&'a mut dyn Conversation>,
    pub(crate) mod_name: &'a str,
    pub(crate) op: Op,
    pub(crate) args: &'a [String],
}

impl<'a> Ctx<'a> {
    /// Which stack function is running.
    pub fn op(&self) -> Op {
        self.op
    }

    /// Who is on the other end of the socket.
    pub fn peer(&self) -> &Peer {
        &self.tx.peer
    }

    pub fn host(&self) -> &Host {
        &self.tx.host
    }

    /// `pam_syslog`: the line Linux-PAM would write,
    /// `module(service:function): message`.
    ///
    /// With Linux-PAM the line comes from the application's process and
    /// lands in its unit's journal (`sshd[77]: pam_unix(sshd:auth): ...`),
    /// which is where people and tools such as fail2ban look for it. So
    /// for a privileged caller the line goes back to the caller, which
    /// logs it; otherwise, and when there is no way back, the engine logs
    /// it itself.
    pub fn log(&self, prio: Prio, msg: &str) {
        let line = format!("{}({}:{}): {}", self.mod_name, self.tx.service.as_str(), self.op.log_name(), msg);
        self.log_line(prio, &line);
    }

    /// Log a line that is already in Linux-PAM's form.
    pub(crate) fn log_line(&self, prio: Prio, line: &str) {
        // An unprivileged caller gets nothing: what modules log is for the
        // administrator, not for whoever is being authenticated.
        if self.tx.caller_trusted() && self.conv.borrow_mut().log(prio, line) {
            return;
        }
        self.tx.host.log.log(prio, line);
    }

    /// `pam_modutil_getlogin`: the login name of the calling process, as
    /// `getlogin()` would give it there. The first answer is kept for the
    /// rest of the transaction.
    pub fn login_name(&mut self) -> Option<String> {
        if self.tx.login_name.is_none() {
            self.tx.login_name = self.tx.peek_login_name();
        }
        self.tx.login_name.clone()
    }

    // ----- items -----

    pub fn item(&self, item: Item) -> Option<&str> {
        let i = &self.tx.items;
        match item {
            Item::Service => Some(self.tx.service.as_str()),
            Item::User => i.user.as_deref(),
            Item::Tty => i.tty.as_deref(),
            Item::Rhost => i.rhost.as_deref(),
            Item::Ruser => i.ruser.as_deref(),
            Item::UserPrompt => i.user_prompt.as_deref(),
            Item::Xdisplay => i.xdisplay.as_deref(),
            Item::AuthtokType => i.authtok_type.as_deref(),
        }
    }

    pub fn user(&self) -> Option<&str> {
        self.tx.items.user.as_deref()
    }

    /// `pam_set_item` for the string items. Setting the service from a
    /// module is refused; nothing in Linux-PAM's own modules does it.
    pub fn set_item(&mut self, item: Item, value: Option<&str>) -> PamCode {
        let v = value.map(str::to_owned);
        let i = &mut self.tx.items;
        match item {
            Item::Service => return PamCode::BadItem,
            Item::User => {
                i.user = v;
                self.tx.former.fail_user = None;
            }
            Item::Tty => i.tty = v,
            Item::Rhost => i.rhost = v,
            Item::Ruser => i.ruser = v,
            Item::UserPrompt => {
                i.user_prompt = v;
                self.tx.former.fail_user = None;
            }
            Item::Xdisplay => i.xdisplay = v,
            Item::AuthtokType => i.authtok_type = v,
        }
        PamCode::Success
    }

    pub fn authtok(&self, which: AuthtokItem) -> Option<&Secret> {
        match which {
            AuthtokItem::Authtok => self.tx.authtok.as_ref(),
            AuthtokItem::OldAuthtok => self.tx.oldauthtok.as_ref(),
        }
    }

    pub fn set_authtok(&mut self, which: AuthtokItem, value: Option<Secret>) {
        match which {
            AuthtokItem::Authtok => self.tx.authtok = value,
            AuthtokItem::OldAuthtok => self.tx.oldauthtok = value,
        }
    }

    // ----- conversation -----

    /// `pam_prompt` with one message. For the two prompt styles the reply is
    /// returned; for info and error messages any reply is discarded.
    pub fn prompt(&mut self, style: u32, text: &str) -> Result<Option<Secret>, PamCode> {
        let msgs = [ConvMsg { style, text: text.as_bytes().to_vec() }];
        match self.conv.get_mut().converse(&msgs) {
            Ok(mut replies) => {
                if replies.len() != 1 {
                    return Err(PamCode::ConvErr);
                }
                Ok(replies.pop().flatten())
            }
            Err(code) => {
                self.log(Prio::Err, "conversation failed");
                Err(code)
            }
        }
    }

    /// `pam_info`.
    pub fn info(&mut self, text: &str) -> PamCode {
        match self.prompt(PAM_TEXT_INFO, text) {
            Ok(_) => PamCode::Success,
            Err(c) => c,
        }
    }

    /// `pam_error`.
    pub fn error(&mut self, text: &str) -> PamCode {
        match self.prompt(PAM_ERROR_MSG, text) {
            Ok(_) => PamCode::Success,
            Err(c) => c,
        }
    }

    /// `pam_get_user`: the user name, asking for it if it is not set.
    pub fn get_user(&mut self, prompt: Option<&str>) -> Result<String, PamCode> {
        if let Some(u) = &self.tx.items.user {
            return Ok(u.clone());
        }
        if let Some(code) = self.tx.former.fail_user {
            return Err(code);
        }
        let use_prompt = prompt
            .map(str::to_owned)
            .or_else(|| self.tx.items.user_prompt.clone())
            .unwrap_or_else(|| "login:".to_owned());

        // Resuming after PAM_CONV_AGAIN must use the same prompt.
        if self.tx.former.want_user {
            match &self.tx.former.prompt {
                None => return Err(PamCode::Abort),
                Some(p) if *p != use_prompt => return Err(PamCode::Abort),
                Some(_) => {}
            }
            self.tx.former.want_user = false;
            self.tx.former.prompt = None;
        }

        let msgs = [ConvMsg { style: PAM_PROMPT_ECHO_ON, text: use_prompt.as_bytes().to_vec() }];
        let result = match self.conv.get_mut().converse(&msgs) {
            Ok(mut replies) if replies.len() == 1 => match replies.pop().flatten() {
                Some(resp) => match String::from_utf8(resp.expose().to_vec()) {
                    Ok(name) => Ok(name),
                    Err(_) => Err(PamCode::ConvErr),
                },
                None => Err(PamCode::ConvErr),
            },
            Ok(_) => Err(PamCode::ConvErr),
            Err(PamCode::ConvAgain) => {
                self.tx.former.want_user = true;
                self.tx.former.prompt = Some(use_prompt);
                return Err(PamCode::ConvAgain);
            }
            Err(PamCode::BufErr) => Err(PamCode::BufErr),
            Err(_) => Err(PamCode::ConvErr),
        };
        match result {
            Ok(name) => {
                self.tx.items.user = Some(name.clone());
                self.tx.former.fail_user = None;
                Ok(name)
            }
            Err(code) => {
                self.tx.former.fail_user = Some(code);
                Err(code)
            }
        }
    }

    fn option(&self, name: &str) -> Option<&str> {
        self.args.iter().find_map(|a| {
            let rest = a.strip_prefix(name)?;
            if rest.is_empty() { Some("") } else { rest.strip_prefix('=') }
        })
    }

    /// `pam_get_authtok` (`verify` = true) and `pam_get_authtok_noverify`.
    ///
    /// Honours the module arguments `use_first_pass`, `use_authtok` and
    /// `authtok_type=`, like the C function, which reads them from the
    /// arguments of the module that is running.
    pub fn get_authtok(&mut self, which: AuthtokItem, prompt: Option<&str>, verify: bool) -> Result<(), PamCode> {
        let mut chpass = 0;
        let mut authtok_type = String::new();
        if self.op == Op::Chauthtok {
            if which == AuthtokItem::Authtok {
                chpass = if verify { 2 } else { 1 };
            }
            match self.option("authtok_type").map(str::to_owned) {
                Some(t) => {
                    self.tx.items.authtok_type = Some(t.clone());
                    authtok_type = t;
                }
                None => authtok_type = self.tx.items.authtok_type.clone().unwrap_or_default(),
            }
        }

        if self.authtok(which).is_some() {
            return Ok(());
        }
        if self.option("use_first_pass").is_some() || (chpass > 0 && self.option("use_authtok").is_some()) {
            return Err(if chpass > 0 { PamCode::AuthtokErr } else { PamCode::AuthErr });
        }

        let (first, second): (String, Option<String>) = if let Some(p) = prompt {
            (p.to_owned(), (chpass > 1).then(|| format!("Retype {p}")))
        } else if chpass > 0 {
            self.tx.authtok_verified = false;
            if authtok_type.is_empty() {
                ("New password: ".to_owned(), (chpass > 1).then(|| "Retype new password: ".to_owned()))
            } else {
                (
                    format!("New {authtok_type} password: "),
                    (chpass > 1).then(|| format!("Retype new {authtok_type} password: ")),
                )
            }
        } else if which == AuthtokItem::OldAuthtok {
            if authtok_type.is_empty() {
                ("Current password: ".to_owned(), None)
            } else {
                (format!("Current {authtok_type} password: "), None)
            }
        } else {
            ("Password: ".to_owned(), None)
        };

        let r1 = self.prompt(PAM_PROMPT_ECHO_OFF, &first);
        let r2 = match (&r1, &second) {
            (Ok(Some(_)), Some(p2)) => Some(self.prompt(PAM_PROMPT_ECHO_OFF, p2)),
            _ => None,
        };
        let resp1 = match r1 {
            Ok(Some(s)) => s,
            _ => {
                if chpass > 0 {
                    self.error("Password change has been aborted.");
                }
                return Err(PamCode::AuthtokErr);
            }
        };
        if chpass > 1 {
            match r2 {
                Some(Ok(Some(resp2))) => {
                    if resp1.expose() != resp2.expose() {
                        self.error("Sorry, passwords do not match.");
                        return Err(PamCode::TryAgain);
                    }
                }
                _ => {
                    self.error("Password change has been aborted.");
                    return Err(PamCode::AuthtokErr);
                }
            }
        }
        self.set_authtok(which, Some(resp1));
        if chpass > 1 {
            self.tx.authtok_verified = true;
        }
        Ok(())
    }

    // ----- environment -----

    pub fn getenv(&self, name: &str) -> Option<&[u8]> {
        self.tx.env.get(name.as_bytes())
    }

    pub fn putenv(&mut self, name_value: &str) -> PamCode {
        self.tx.env.put(name_value.as_bytes())
    }

    /// `pam_putenv` as a module calls it: what is refused is logged.
    pub fn putenv_bytes(&mut self, name_value: &[u8]) -> PamCode {
        let code = self.tx.env.put(name_value);
        if code != PamCode::Success {
            if matches!(name_value.first(), None | Some(b'=')) {
                self.log(Prio::Err, "pam_putenv: bad variable");
            } else {
                let name = String::from_utf8_lossy(name_value);
                self.log(Prio::Err, &format!("pam_putenv: delete non-existent entry; {name}"));
            }
        }
        code
    }

    pub fn getenv_bytes(&self, name: &[u8]) -> Option<&[u8]> {
        self.tx.env.get(name)
    }

    // ----- misc -----

    /// `pam_fail_delay`: keep the largest requested delay.
    pub fn fail_delay(&mut self, usec: u32) {
        self.tx.fail_delay(usec);
    }

    /// Change the calling process, now, the way a C module would have
    /// changed the process it was loaded into. `Err` is the `errno` of the
    /// failed attempt.
    ///
    /// The engine cannot touch another process, so this is a request to the
    /// client library, and it is answered before the next module runs:
    /// modules later in the stack see the process as this one left it.
    /// Requests on behalf of an unprivileged peer are dropped (`EPERM`);
    /// such a peer cannot open a session in the first place.
    ///
    /// An effect that only asks the caller something
    /// ([`Effect::is_question`]) fails with `ENOSYS` when the caller would
    /// answer after the call or not at all.
    pub fn apply(&mut self, e: Effect) -> Result<(), u32> {
        const EPERM: u32 = 1;
        const EIO: u32 = 5;
        if !self.tx.caller_trusted() {
            return Err(EPERM);
        }
        // A question has to be answered now; "later" is no answer.
        const ENOSYS: u32 = 38;
        let question = e.is_question();
        match self.conv.get_mut().apply(std::slice::from_ref(&e)) {
            None if question => Err(ENOSYS),
            // No channel during the call: return it with the result.
            None => {
                self.tx.effects.push(e);
                Ok(())
            }
            Some(results) => match results.as_slice() {
                [oxipam_proto::wire::EFFECT_DEFERRED] if question => Err(ENOSYS),
                [0] | [oxipam_proto::wire::EFFECT_DEFERRED] => Ok(()),
                [errno] => Err(*errno),
                _ => Err(EIO),
            },
        }
    }

    /// Whether [`Ctx::apply`] passes anything on to this caller. Not so for
    /// an unprivileged one: a module that does nothing but change the
    /// caller has nothing to do then.
    pub fn reaches_caller(&self) -> bool {
        self.tx.caller_trusted()
    }

    /// [`Ctx::apply`] for modules that carry on regardless, as most of the
    /// C originals do; a failure is logged.
    pub fn effect(&mut self, e: Effect) {
        let what = format!("{e:?}");
        if let Err(errno) = self.apply(e) {
            self.log(Prio::Warning, &format!("could not apply {what} to the caller: errno {errno}"));
        }
    }

    /// `pam_set_data`. The value is dropped when replaced or when the
    /// transaction ends.
    pub fn set_data(&mut self, name: &str, value: Box<dyn Any + Send>) {
        self.tx.cleanups.remove(name);
        self.tx.data.insert(name.to_owned(), value);
    }

    /// `pam_set_data` with a cleanup: `cleanup` sees the value when the
    /// application ends the transaction.
    pub fn set_data_with_cleanup(&mut self, name: &str, value: Box<dyn Any + Send>, cleanup: crate::tx::Cleanup) {
        self.tx.data.insert(name.to_owned(), value);
        self.tx.cleanups.insert(name.to_owned(), cleanup);
    }

    /// `pam_get_data`.
    pub fn data<T: Any>(&self, name: &str) -> Option<&T> {
        self.tx.data.get(name).and_then(|b| b.downcast_ref::<T>())
    }

    pub fn remove_data(&mut self, name: &str) {
        self.tx.cleanups.remove(name);
        self.tx.data.remove(name);
    }
}
