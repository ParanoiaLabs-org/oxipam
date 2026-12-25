//! Logging sink. Modules and the engine log through this trait so tests can
//! capture messages and the daemon can send them to the journal.

use std::sync::Mutex;

/// syslog priorities.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Prio {
    Emerg = 0,
    Alert = 1,
    Crit = 2,
    Err = 3,
    Warning = 4,
    Notice = 5,
    Info = 6,
    Debug = 7,
}

pub trait Logger: Send + Sync {
    fn log(&self, prio: Prio, msg: &str);
}

/// `strerror(errno)` for an I/O error: the system's text without the
/// "(os error N)" that Rust appends.
pub fn strerror(e: &std::io::Error) -> String {
    let text = e.to_string();
    match (e.raw_os_error(), text.rfind(" (os error ")) {
        (Some(_), Some(at)) => text[..at].to_owned(),
        _ => text,
    }
}

/// Discards everything.
pub struct NullLogger;

impl Logger for NullLogger {
    fn log(&self, _: Prio, _: &str) {}
}

/// Writes `<N>message` lines to stderr, the format systemd's journal reads
/// priorities from.
pub struct StderrLogger {
    pub max: Prio,
}

impl Logger for StderrLogger {
    fn log(&self, prio: Prio, msg: &str) {
        if prio <= self.max {
            // One line per message; control characters could forge entries.
            let clean: String = msg.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
            eprintln!("<{}>{}", prio as u8, clean);
        }
    }
}

/// Keeps messages in memory, for tests.
#[derive(Default)]
pub struct MemLogger(pub Mutex<Vec<(Prio, String)>>);

impl Logger for MemLogger {
    fn log(&self, prio: Prio, msg: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push((prio, msg.to_owned()));
    }
}

impl MemLogger {
    pub fn take(&self) -> Vec<(Prio, String)> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// Sends messages to the system log socket, as `syslog(3)` would, with the
/// `authpriv` facility. For a process whose standard error is not its own
/// (a private engine started by an application).
pub struct SyslogLogger {
    socket: std::os::unix::net::UnixDatagram,
    path: std::path::PathBuf,
    tag: String,
    pub max: Prio,
}

impl SyslogLogger {
    pub fn new(path: &std::path::Path, tag: &str, max: Prio) -> std::io::Result<SyslogLogger> {
        SyslogLogger::on_behalf(path, tag, std::process::id(), max)
    }

    /// Log under another program's name and process id.
    pub fn on_behalf(path: &std::path::Path, tag: &str, pid: u32, max: Prio) -> std::io::Result<SyslogLogger> {
        Ok(SyslogLogger {
            socket: std::os::unix::net::UnixDatagram::unbound()?,
            path: path.to_owned(),
            tag: format!("{tag}[{pid}]"),
            max,
        })
    }
}

impl Logger for SyslogLogger {
    fn log(&self, prio: Prio, msg: &str) {
        const LOG_AUTHPRIV: u8 = 10 << 3;
        if prio > self.max {
            return;
        }
        // One datagram per message; control characters could forge entries.
        let clean: String = msg.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        let line = format!("<{}>{}: {}", LOG_AUTHPRIV | prio as u8, self.tag, clean);
        // Nothing useful can be done if the log is not there.
        let _ = self.socket.send_to(line.as_bytes(), &self.path);
    }
}
