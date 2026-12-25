//! The one thing only the application itself can tell systemd-logind:
//! that its session is ending.
//!
//! logind accepts `io.systemd.Login.ReleaseSession` only from a process
//! that is in the session being released, so the daemon cannot make this
//! call for the application. It is one fixed Varlink call: a JSON object
//! and a zero byte out, one back.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// logind's Varlink socket.
pub const LOGIND_SOCKET: &str = "/run/systemd/io.systemd.Login";

const ENOENT: u32 = 2;
const EIO: u32 = 5;
const EINVAL: u32 = 22;
const EPROTO: u32 = 71;

/// Release the session `id`. `Err` is an `errno`: `ENOENT` if logind is
/// not there, `EPROTO` if it refused, `EINVAL` if `id` is not a session
/// id, `EIO` otherwise.
pub fn release_session(id: &[u8]) -> Result<(), u32> {
    release_session_at(Path::new(LOGIND_SOCKET), id)
}

pub fn release_session_at(socket: &Path, id: &[u8]) -> Result<(), u32> {
    // logind's own rule for session ids (`session_id_valid`): letters and
    // digits. Nothing else is ever put between the quotes below.
    if id.is_empty() || id.len() > 64 || !id.iter().all(u8::is_ascii_alphanumeric) {
        return Err(EINVAL);
    }
    let mut stream = UnixStream::connect(socket).map_err(|_| ENOENT)?;
    let timeout = Some(Duration::from_secs(120));
    stream.set_read_timeout(timeout).map_err(|_| EIO)?;
    stream.set_write_timeout(timeout).map_err(|_| EIO)?;

    let mut msg = Vec::with_capacity(96 + id.len());
    msg.extend_from_slice(br#"{"method":"io.systemd.Login.ReleaseSession","parameters":{"Id":""#);
    msg.extend_from_slice(id);
    msg.extend_from_slice(b"\"}}\0");
    stream.write_all(&msg).map_err(|_| EIO)?;

    let mut reply = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return Err(EIO),
            Ok(n) => {
                let chunk = buf.get(..n).unwrap_or_default();
                match chunk.iter().position(|b| *b == 0) {
                    Some(end) => {
                        reply.extend_from_slice(chunk.get(..end).unwrap_or_default());
                        break;
                    }
                    None => reply.extend_from_slice(chunk),
                }
                if reply.len() > 1 << 16 {
                    return Err(EIO);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(EIO),
        }
    }
    // A Varlink error reply has an "error" member; a success has none.
    // The key cannot occur inside a string of a success reply to this
    // call, which carries no strings at all.
    if reply.windows(7).any(|w| w == b"\"error\"") { Err(EPROTO) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn serve(name: &str, reply: &'static [u8]) -> (std::path::PathBuf, std::thread::JoinHandle<Vec<u8>>) {
        let dir = std::env::temp_dir().join(format!("oxipam-logind-client-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while s.read(&mut b).unwrap() == 1 && b[0] != 0 {
                req.push(b[0]);
            }
            s.write_all(reply).unwrap();
            req
        });
        (path, t)
    }

    #[test]
    fn release() {
        let (path, t) = serve("ok", b"{}\0");
        assert_eq!(release_session_at(&path, b"42"), Ok(()));
        assert_eq!(t.join().unwrap(), br#"{"method":"io.systemd.Login.ReleaseSession","parameters":{"Id":"42"}}"#);
        let (path, t) = serve("refused", b"{\"error\":\"io.systemd.Login.NoSuchSession\",\"parameters\":{}}\0");
        assert_eq!(release_session_at(&path, b"c7"), Err(EPROTO));
        t.join().unwrap();
    }

    #[test]
    fn nothing_but_a_session_id_is_sent() {
        let nowhere = Path::new("/nonexistent/oxipam/socket");
        assert_eq!(release_session_at(nowhere, b"1"), Err(ENOENT));
        for bad in [&b""[..], b"4\"2", b"a b", b"x\\", b"../1", &[b'a'; 65]] {
            assert_eq!(release_session_at(nowhere, bad), Err(EINVAL));
        }
    }
}
