//! Reading `/etc/pam.d`: a port of `_pam_init_handlers`,
//! `_pam_parse_conf_file`, `_pam_load_conf_file`, `_pam_add_handler`
//! (`libpam/pam_handlers.c`), `_pam_tokenize` (`pam_misc.c`) and
//! `_pam_line_assemble` (`libpam_internal/pam_line.c`) as of Linux-PAM 1.7.3.
//!
//! The result is four chains per service (auth, session, account, password)
//! for the service's own file and four for `other`.

use crate::action::{Action, Actions, Control, parse_control_diag};
use crate::eval::{EntryKind, EvalEntry, SUBSTACK_MAX_LEVEL};
use crate::log::{Logger, Prio};
use crate::module::Module;
use oxipam_proto::PamCode;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Name Linux-PAM gives an entry whose line has no module path.
pub const UNKNOWN_MODULE: &str = "<*unknown module*>";
/// The fallback service (`PAM_DEFAULT_SERVICE`).
pub const DEFAULT_SERVICE: &str = "other";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ModType {
    Auth = 0,
    Session = 1,
    Account = 2,
    Password = 3,
}

impl ModType {
    fn parse(tok: &str) -> Option<ModType> {
        if tok.eq_ignore_ascii_case("auth") {
            Some(ModType::Auth)
        } else if tok.eq_ignore_ascii_case("session") {
            Some(ModType::Session)
        } else if tok.eq_ignore_ascii_case("account") {
            Some(ModType::Account)
        } else if tok.eq_ignore_ascii_case("password") {
            Some(ModType::Password)
        } else {
            None
        }
    }
}

/// One line of a stack after parsing.
#[derive(Clone)]
pub struct Entry {
    pub kind: EntryKind,
    pub level: usize,
    pub actions: Actions,
    /// The module, if one by that path exists. `None` for a missing module
    /// (returns `PAM_MODULE_UNKNOWN`), a must-fail line or a substack marker.
    pub module: Option<Arc<dyn Module>>,
    /// File name without directory and extension (`extract_modulename`).
    pub mod_name: String,
    pub mod_path: String,
    pub args: Vec<String>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("kind", &self.kind)
            .field("level", &self.level)
            .field("mod_path", &self.mod_path)
            .field("found", &self.module.is_some())
            .field("args", &self.args)
            .finish()
    }
}

/// The entries of one type. An `auth` chain serves both authenticate and
/// setcred, a `session` chain both open and close; Linux-PAM keeps two
/// parallel lists with identical shape for those.
#[derive(Clone, Default, Debug)]
pub struct Chain {
    pub entries: Vec<Entry>,
}

impl Chain {
    pub fn eval_entries(&self) -> Vec<EvalEntry> {
        self.entries
            .iter()
            .map(|e| EvalEntry { kind: e.kind, level: e.level, actions: e.actions.clone() })
            .collect()
    }
}

/// Everything loaded for one service.
#[derive(Clone, Default, Debug)]
pub struct ServiceConfig {
    pub conf: [Chain; 4],
    pub other: [Chain; 4],
}

impl ServiceConfig {
    /// The chain Linux-PAM would dispatch: the service's own, or `other`'s
    /// when the service has no entry of that type. The flag says which.
    pub fn chain(&self, ty: ModType) -> (&Chain, bool) {
        let c = &self.conf[ty as usize];
        if c.entries.is_empty() { (&self.other[ty as usize], true) } else { (c, false) }
    }
}

/// Finds a module by the path written in the configuration.
pub trait ModuleLookup {
    fn lookup(&self, mod_path: &str) -> Option<Arc<dyn Module>>;
}

/// Where configuration lives.
#[derive(Clone, Debug)]
pub struct ConfDirs {
    /// Set by `pam_start_confdir`: the only directory searched.
    pub confdir: Option<PathBuf>,
    /// Searched in order otherwise (`/etc/pam.d`, `/usr/lib/pam.d`, vendor).
    pub dirs: Vec<PathBuf>,
    /// Used only when none of `dirs` exists (`/etc/pam.conf`).
    pub pam_conf: PathBuf,
    /// Prefix for relative module paths (`DEFAULT_MODULE_PATH`), with
    /// trailing slash.
    pub module_dir: String,
    /// Which Linux-PAM we imitate where distributions differ.
    pub flavor: Flavor,
}

/// Distribution differences in libpam itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flavor {
    /// Linux-PAM as released: NixOS, Fedora, Arch, ...
    Upstream,
    /// Debian and Ubuntu: `@include file` lines, and jumps that do not
    /// count as `ok` in setcred and close_session.
    Debian,
}

impl Flavor {
    pub fn at_include(self) -> bool {
        self == Flavor::Debian
    }

    pub fn quirks(self) -> crate::eval::Quirks {
        match self {
            Flavor::Upstream => crate::eval::Quirks::UPSTREAM,
            Flavor::Debian => crate::eval::Quirks::DEBIAN,
        }
    }
}

impl ConfDirs {
    pub fn system() -> ConfDirs {
        ConfDirs {
            confdir: None,
            dirs: vec![PathBuf::from("/etc/pam.d"), PathBuf::from("/usr/lib/pam.d")],
            pam_conf: PathBuf::from("/etc/pam.conf"),
            module_dir: String::from("/lib/security/"),
            flavor: Flavor::Upstream,
        }
    }
}

/// `_pam_tokenize`: split on space, tab, newline; `[...]` is one token with
/// the brackets removed and `\]` unescaped.
pub struct Tokens<'a> {
    rest: Option<&'a str>,
}

const DELIMS: [char; 3] = [' ', '\n', '\t'];

impl<'a> Tokens<'a> {
    pub fn new(line: &'a str) -> Tokens<'a> {
        Tokens { rest: Some(line) }
    }

    pub fn next_tok(&mut self) -> Option<String> {
        let s = self.rest?.trim_start_matches(DELIMS);
        if let Some(body) = s.strip_prefix('[') {
            let mut tok = String::new();
            let mut it = body.char_indices().peekable();
            let mut after = body.len();
            let mut closed = false;
            while let Some((i, c)) = it.next() {
                if c == ']' {
                    after = i + 1;
                    closed = true;
                    break;
                }
                if c == '\\' && matches!(it.peek(), Some((_, ']'))) {
                    it.next();
                    tok.push(']');
                } else {
                    tok.push(c);
                }
            }
            let rest = if closed { &body[after..] } else { "" };
            self.rest = if rest.is_empty() { None } else { Some(rest) };
            Some(tok)
        } else if !s.is_empty() {
            let end = s.find(DELIMS).unwrap_or(s.len());
            let tok = &s[..end];
            // Skip exactly one delimiter, like `*end++ = '\0'`.
            let rest = s.get(end + 1..).unwrap_or("");
            self.rest = if rest.is_empty() { None } else { Some(rest) };
            Some(tok.to_owned())
        } else {
            self.rest = None;
            None
        }
    }

    /// True if the C code's `nexttok` would be non-NULL.
    pub fn has_rest(&self) -> bool {
        self.rest.is_some()
    }

    pub fn clear(&mut self) {
        self.rest = None;
    }
}

/// `_pam_line_assemble` with a space as the continuation replacement:
/// returns the logical lines of a file. `Err(())` is "incomplete read" (the
/// file ends inside a continued line).
pub fn assemble_lines(content: &str) -> Result<Vec<String>, ()> {
    let (lines, complete) = crate::lines::assemble(content.as_bytes(), Some(b' '));
    if !complete {
        return Err(());
    }
    // Cut only at ASCII characters, so each line is still UTF-8.
    Ok(lines.into_iter().map(|l| String::from_utf8_lossy(&l).into_owned()).collect())
}

/// `extract_modulename`: basename without the last extension; `None` for an
/// empty name or `?`.
pub fn extract_modulename(mod_path: &str) -> Option<String> {
    let base = mod_path.rsplit('/').next().unwrap_or(mod_path);
    let name = match base.rfind('.') {
        Some(dot) => &base[..dot],
        None => base,
    };
    if name.is_empty() || name == "?" { None } else { Some(name.to_owned()) }
}

struct Loader<'a> {
    service: &'a str,
    dirs: &'a ConfDirs,
    lookup: &'a dyn ModuleLookup,
    log: &'a dyn Logger,
    out: ServiceConfig,
    /// Module paths that could not be loaded. libpam keeps a module table
    /// per handle and complains about a missing module once.
    faulty: std::collections::BTreeSet<String>,
}

/// `pam_strerror(PAM_ABORT)`: the only way parsing fails.
const ABORT_TEXT: &str = "Critical error - immediate abort";

/// Result of parsing or loading; `Err` is `PAM_ABORT`.
type Loaded = Result<(), ()>;

impl Loader<'_> {
    /// The file's path and content.
    fn open_config_file(&self, name: &str) -> Option<(PathBuf, String)> {
        let read =
            |p: &Path| std::fs::read(p).ok().map(|b| (p.to_owned(), String::from_utf8_lossy(&b).into_owned()));
        if name.starts_with('/') {
            return read(Path::new(name));
        }
        if let Some(dir) = &self.dirs.confdir {
            return read(&dir.join(name));
        }
        self.dirs.dirs.iter().find_map(|d| read(&d.join(name)))
    }

    fn load_conf_file(
        &mut self,
        name: Option<&str>,
        this_service: &str,
        module_type: Option<ModType>,
        include_level: usize,
        stack_level: usize,
    ) -> Loaded {
        if include_level >= SUBSTACK_MAX_LEVEL {
            self.log.log(Prio::Err, "maximum level of inclusions reached");
            return Err(());
        }
        let Some(name) = name else {
            self.log.log(Prio::Err, &format!("({this_service}) no config name supplied"));
            return Err(());
        };
        match self.open_config_file(name) {
            Some((path, content)) => {
                let r = self.parse_conf_file(&content, Some(this_service), module_type, include_level, stack_level);
                if r.is_err() {
                    self.log.log(
                        Prio::Err,
                        &format!("_pam_load_conf_file: error reading {}: {ABORT_TEXT}", path.display()),
                    );
                }
                r
            }
            None => {
                self.log.log(Prio::Err, &format!("_pam_load_conf_file: unable to open config for {name}"));
                Err(())
            }
        }
    }

    fn parse_conf_file(
        &mut self,
        content: &str,
        known_service: Option<&str>,
        requested_type: Option<ModType>,
        include_level: usize,
        stack_level: usize,
    ) -> Loaded {
        let lines = assemble_lines(content)?;
        for line in &lines {
            let mut toks = Tokens::new(line);
            let this_service = match known_service {
                Some(s) => s.to_owned(),
                None => toks.next_tok().unwrap_or_default(),
            };
            let other = this_service.eq_ignore_ascii_case(DEFAULT_SERVICE);
            if !(this_service.eq_ignore_ascii_case(self.service) || other) {
                continue;
            }

            let mut kind = EntryKind::Module;
            let mut silent = false;
            let mut at_include = false;

            // Module type.
            let module_type: Option<ModType> = match toks.next_tok() {
                None => {
                    self.log.log(Prio::Err, &format!("({this_service}) empty module type"));
                    kind = EntryKind::MustFail;
                    Some(requested_type.unwrap_or(ModType::Auth))
                }
                Some(tok) if self.dirs.flavor.at_include() && tok.eq_ignore_ascii_case("@include") => {
                    at_include = true;
                    requested_type
                }
                Some(tok) => {
                    let name = match tok.strip_prefix('-') {
                        Some(rest) => {
                            silent = true;
                            rest
                        }
                        None => tok.as_str(),
                    };
                    match ModType::parse(name) {
                        Some(t) => Some(t),
                        None => {
                            self.log.log(Prio::Err, &format!("({this_service}) illegal module type: {name}"));
                            kind = EntryKind::MustFail;
                            Some(requested_type.unwrap_or(ModType::Auth))
                        }
                    }
                }
            };
            if !at_include {
                if let (Some(req), Some(found)) = (requested_type, module_type) {
                    if req != found {
                        continue;
                    }
                }
            }

            // Control.
            let mut actions = Actions::all(Action::Bad);
            let mut include = at_include;
            let mut substack = false;
            if !at_include {
                match toks.next_tok() {
                    None => {
                        self.log.log(Prio::Err, &format!("({this_service}) no control flag supplied"));
                        kind = EntryKind::MustFail;
                    }
                    Some(tok) => match parse_control_diag(&tok) {
                        (Control::Actions(a), complaint) => {
                            if let Some(line) = complaint {
                                self.log.log(Prio::Err, &line);
                            }
                            actions = a;
                        }
                        (Control::Include, _) => include = true,
                        (Control::Substack, _) => {
                            include = true;
                            substack = true;
                        }
                    },
                }
            }

            // Module path, or the file to include.
            let tok = toks.next_tok();
            let mod_path: Option<String>;
            if include {
                if substack {
                    self.add_handler(
                        EntryKind::Substack,
                        false,
                        other,
                        stack_level,
                        module_type,
                        Actions::all(Action::Bad),
                        tok.as_deref(),
                        Vec::new(),
                    )?;
                }
                if self
                    .load_conf_file(
                        tok.as_deref(),
                        &this_service,
                        module_type,
                        include_level + 1,
                        stack_level + usize::from(substack),
                    )
                    .is_ok()
                {
                    continue;
                }
                actions = Actions::all(Action::Bad);
                mod_path = None;
                kind = EntryKind::MustFail;
                toks.clear();
            } else if let Some(t) = tok {
                mod_path = Some(t);
            } else {
                self.log.log(Prio::Err, &format!("({this_service}) no module name supplied"));
                mod_path = None;
                kind = EntryKind::MustFail;
            }

            let mut args = Vec::new();
            while let Some(a) = toks.next_tok() {
                args.push(a);
            }

            self.add_handler(kind, silent, other, stack_level, module_type, actions, mod_path.as_deref(), args)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn add_handler(
        &mut self,
        kind: EntryKind,
        silent: bool,
        other: bool,
        stack_level: usize,
        module_type: Option<ModType>,
        actions: Actions,
        mod_path: Option<&str>,
        args: Vec<String>,
    ) -> Loaded {
        let mut module = None;
        if kind == EntryKind::Module {
            if let Some(p) = mod_path {
                let full = if p.starts_with('/') { p.to_owned() } else { format!("{}{}", self.dirs.module_dir, p) };
                module = self.lookup.lookup(&full);
                // `_pam_load_module`: once per path; a line starting with
                // "-" is quiet about it.
                if module.is_none() && self.faulty.insert(full.clone()) && !silent {
                    // Linux-PAM 1.7 names the full path. 1.5.3 as Debian
                    // builds it names the module as written and, for a
                    // bare name, last looked in /usr/lib/security.
                    let (shown, tried) = match self.dirs.flavor {
                        Flavor::Upstream => (full.clone(), full.clone()),
                        Flavor::Debian if p.starts_with('/') => (p.to_owned(), p.to_owned()),
                        Flavor::Debian => (p.to_owned(), format!("/usr/lib/security/{p}")),
                    };
                    let why = if Path::new(&full).exists() {
                        "cannot be loaded: no module host is configured".to_owned()
                    } else {
                        // dlerror()'s words for a file that is not there.
                        format!("{tried}: cannot open shared object file: No such file or directory")
                    };
                    self.log.log(Prio::Err, &format!("unable to dlopen({shown}): {why}"));
                    self.log.log(Prio::Err, &format!("adding faulty module: {shown}"));
                }
            }
        }
        let mod_path = mod_path.unwrap_or(UNKNOWN_MODULE);
        // An `@include` at top level that fails has no type to file the
        // must-fail entry under; Linux-PAM aborts there ("illegal module
        // type").
        let Some(ty) = module_type else { return Err(()) };
        let Some(mod_name) = extract_modulename(mod_path) else { return Err(()) };
        let chains = if other { &mut self.out.other } else { &mut self.out.conf };
        chains[ty as usize].entries.push(Entry {
            kind,
            level: stack_level,
            actions,
            module,
            mod_name,
            mod_path: mod_path.to_owned(),
            args,
        });
        Ok(())
    }
}

/// `_pam_init_handlers`: load the configuration for `service`.
///
/// `service` must already be normalised (`ServiceName`); this function takes
/// a `&str` so that tests can feed it directly. `Err` carries the code
/// `pam_start` or the dispatcher returns, always `PAM_ABORT`.
pub fn load(
    service: &str,
    dirs: &ConfDirs,
    lookup: &dyn ModuleLookup,
    log: &dyn Logger,
) -> Result<ServiceConfig, PamCode> {
    let mut l = Loader { service, dirs, lookup, log, out: ServiceConfig::default(), faulty: Default::default() };

    let have_dir = dirs.confdir.is_some() || dirs.dirs.iter().any(|d| d.is_dir());
    let result: Loaded = if have_dir {
        let mut read_something = false;
        let mut r: Loaded = Ok(());
        let complain = |path: &Path| {
            log.log(Prio::Err, &format!("_pam_init_handlers: error reading {}", path.display()));
            log.log(Prio::Err, &format!("_pam_init_handlers: [{ABORT_TEXT}]"));
        };
        if let Some((path, content)) = l.open_config_file(service) {
            r = l.parse_conf_file(&content, Some(service), None, 0, 0);
            match r {
                Ok(()) => read_something = true,
                Err(()) => complain(&path),
            }
        }
        if r.is_ok() {
            match l.open_config_file(DEFAULT_SERVICE) {
                Some((path, content)) => {
                    r = l.parse_conf_file(&content, Some(DEFAULT_SERVICE), None, 0, 0);
                    match r {
                        Ok(()) => read_something = true,
                        Err(()) => complain(&path),
                    }
                }
                None => log.log(Prio::Err, "_pam_init_handlers: no default config other"),
            }
            if !read_something {
                r = Err(());
            }
        }
        r
    } else {
        match std::fs::read(&dirs.pam_conf) {
            Ok(bytes) => l.parse_conf_file(&String::from_utf8_lossy(&bytes), None, None, 0, 0),
            Err(_) => {
                log.log(Prio::Err, "_pam_init_handlers: could not open /etc/pam.conf");
                Err(())
            }
        }
    };

    match result {
        Ok(()) => Ok(l.out),
        Err(()) => {
            log.log(Prio::Err, "error reading PAM configuration file");
            Err(PamCode::Abort)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::NullLogger;

    struct NoModules;
    impl ModuleLookup for NoModules {
        fn lookup(&self, _: &str) -> Option<Arc<dyn Module>> {
            None
        }
    }

    fn toks(line: &str) -> Vec<String> {
        let mut t = Tokens::new(line);
        let mut v = Vec::new();
        while let Some(x) = t.next_tok() {
            v.push(x);
        }
        v
    }

    #[test]
    fn tokenizer() {
        assert_eq!(toks("auth  required\tpam_unix.so nullok\n"), ["auth", "required", "pam_unix.so", "nullok"]);
        assert_eq!(
            toks("auth [success=1 default=ignore] pam_unix.so"),
            ["auth", "success=1 default=ignore", "pam_unix.so"]
        );
        assert_eq!(toks(r"x [a\]b] y"), ["x", "a]b", "y"]);
        assert_eq!(toks("x [a[b] y"), ["x", "a[b", "y"]);
        // No space needed after the closing bracket.
        assert_eq!(toks("[a b]c d"), ["a b", "c", "d"]);
        // Unterminated bracket swallows the rest.
        assert_eq!(toks("x [a b"), ["x", "a b"]);
        assert_eq!(toks("   \n"), Vec::<String>::new());
    }

    #[test]
    fn line_assembly() {
        let l = assemble_lines("# comment\n\nauth required pam_a.so # trailing\n  auth \\\n   required \\\n pam_b.so\n").unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(toks(&l[0]), ["auth", "required", "pam_a.so"]);
        assert_eq!(toks(&l[1]), ["auth", "required", "pam_b.so"]);
        // File ends inside a continuation.
        assert!(assemble_lines("auth required \\\n").is_err());
        // No trailing newline is fine.
        assert_eq!(assemble_lines("auth required pam_a.so").unwrap().len(), 1);
        // A '#' ends the logical line even after a backslash.
        let l = assemble_lines("auth required pam_a.so # c \\\nauth required pam_b.so\n").unwrap();
        assert_eq!(l.len(), 2);
    }

    #[test]
    fn modulename() {
        assert_eq!(extract_modulename("/lib/security/pam_unix.so").as_deref(), Some("pam_unix"));
        assert_eq!(extract_modulename("pam_unix").as_deref(), Some("pam_unix"));
        assert_eq!(extract_modulename(UNKNOWN_MODULE).as_deref(), Some("<*unknown module*>"));
        assert_eq!(extract_modulename("/x/.so"), None);
        assert_eq!(extract_modulename("?"), None);
    }

    fn write(dir: &Path, name: &str, body: &str) {
        std::fs::write(dir.join(name), body).unwrap();
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("oxipam-cfg-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn dirs(d: &Path) -> ConfDirs {
        ConfDirs { confdir: Some(d.to_owned()), flavor: Flavor::Debian, ..ConfDirs::system() }
    }

    #[test]
    fn service_and_other_are_separate() {
        let d = tmpdir("other");
        write(&d, "svc", "auth required pam_a.so x y\naccount required pam_a.so\n");
        write(&d, "other", "auth required pam_deny.so\nsession required pam_deny.so\n");
        let c = load("svc", &dirs(&d), &NoModules, &NullLogger).unwrap();
        let (auth, from_other) = c.chain(ModType::Auth);
        assert!(!from_other);
        assert_eq!(auth.entries.len(), 1);
        assert_eq!(auth.entries[0].args, ["x", "y"]);
        assert_eq!(auth.entries[0].mod_name, "pam_a");
        let (sess, from_other) = c.chain(ModType::Session);
        assert!(from_other);
        assert_eq!(sess.entries[0].mod_name, "pam_deny");
        let (pw, _) = c.chain(ModType::Password);
        assert!(pw.entries.is_empty());
    }

    #[test]
    fn include_filters_by_type_and_substack_nests() {
        let d = tmpdir("incl");
        write(&d, "svc", "auth include common\nauth substack common\nauth required pam_z.so\n");
        write(&d, "common", "auth required pam_a.so\naccount required pam_b.so\nauth sufficient pam_c.so\n");
        write(&d, "other", "");
        let c = load("svc", &dirs(&d), &NoModules, &NullLogger).unwrap();
        let e = &c.conf[ModType::Auth as usize].entries;
        let shape: Vec<(EntryKind, usize, &str)> = e.iter().map(|e| (e.kind, e.level, e.mod_name.as_str())).collect();
        assert_eq!(
            shape,
            [
                (EntryKind::Module, 0, "pam_a"),
                (EntryKind::Module, 0, "pam_c"),
                (EntryKind::Substack, 0, "common"),
                (EntryKind::Module, 1, "pam_a"),
                (EntryKind::Module, 1, "pam_c"),
                (EntryKind::Module, 0, "pam_z"),
            ]
        );
        assert!(c.conf[ModType::Account as usize].entries.is_empty());
    }

    #[test]
    fn broken_lines_become_must_fail() {
        let d = tmpdir("broken");
        write(&d, "svc", "bogus required pam_a.so\nauth\nauth required\nauth include missing-file\n");
        write(&d, "other", "");
        let c = load("svc", &dirs(&d), &NoModules, &NullLogger).unwrap();
        let e = &c.conf[ModType::Auth as usize].entries;
        assert_eq!(e.len(), 4);
        assert!(e.iter().all(|e| e.kind == EntryKind::MustFail));
    }

    #[test]
    fn missing_everything_aborts() {
        let d = tmpdir("empty");
        assert_eq!(load("svc", &dirs(&d), &NoModules, &NullLogger).unwrap_err(), PamCode::Abort);
        // Only `other` present is fine.
        write(&d, "other", "auth required pam_deny.so\n");
        assert!(load("svc", &dirs(&d), &NoModules, &NullLogger).is_ok());
    }

    #[test]
    fn include_loop_aborts() {
        let d = tmpdir("loop");
        write(&d, "svc", "auth include svc\n");
        write(&d, "other", "");
        // Linux-PAM turns the innermost failure into a must-fail entry and
        // carries on, so the load succeeds with a poisoned chain.
        let c = load("svc", &dirs(&d), &NoModules, &NullLogger).unwrap();
        let e = &c.conf[ModType::Auth as usize].entries;
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, EntryKind::MustFail);
    }

    #[test]
    fn at_include_pulls_all_types() {
        let d = tmpdir("at");
        write(&d, "svc", "@include common\n");
        write(&d, "common", "auth required pam_a.so\naccount required pam_b.so\n");
        write(&d, "other", "");
        let c = load("svc", &dirs(&d), &NoModules, &NullLogger).unwrap();
        assert_eq!(c.conf[ModType::Auth as usize].entries.len(), 1);
        assert_eq!(c.conf[ModType::Account as usize].entries.len(), 1);
    }
}
