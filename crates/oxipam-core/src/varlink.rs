//! A Varlink client for one call: connect, send a method call, read the
//! reply. Varlink is JSON objects on a stream socket, each terminated by a
//! zero byte.

use crate::json::{self, Value};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// A reply larger than this is refused.
const MAX_REPLY: usize = 1 << 20;

/// What the service answered.
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    /// The error name, if the call failed (`io.systemd.Login.NoSuchSeat`).
    pub error: Option<String>,
    /// The `parameters` object; `Null` if the reply had none.
    pub parameters: Value,
}

#[derive(Debug)]
pub enum Error {
    /// Could not connect. The service is not there.
    Connect(io::Error),
    /// The connection failed after it was made, or timed out.
    Io(io::Error),
    /// The service sent something that is not a Varlink reply.
    Protocol(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Connect(e) => write!(f, "cannot connect: {e}"),
            Error::Io(e) => write!(f, "connection failed: {e}"),
            Error::Protocol(what) => write!(f, "bad reply: {what}"),
        }
    }
}

/// Call `method` with `parameters` on the service at `socket` and wait up
/// to `timeout` for its reply.
pub fn call(socket: &Path, method: &str, parameters: Value, timeout: Duration) -> Result<Reply, Error> {
    let mut stream = UnixStream::connect(socket).map_err(Error::Connect)?;
    stream.set_read_timeout(Some(timeout)).map_err(Error::Io)?;
    stream.set_write_timeout(Some(timeout)).map_err(Error::Io)?;

    let mut msg = Value::object([("method", Value::str(method)), ("parameters", parameters)]).to_json().into_bytes();
    msg.push(0);
    stream.write_all(&msg).map_err(Error::Io)?;

    let mut reply = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match stream.read(&mut buf) {
            Ok(0) => return Err(Error::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        };
        let chunk = buf.get(..n).unwrap_or_default();
        if let Some(end) = chunk.iter().position(|b| *b == 0) {
            // One call, one reply: anything after the terminator would be
            // a message nobody asked for.
            if end + 1 != chunk.len() {
                return Err(Error::Protocol("data after the reply"));
            }
            reply.extend_from_slice(chunk.get(..end).unwrap_or_default());
            break;
        }
        reply.extend_from_slice(chunk);
        if reply.len() > MAX_REPLY {
            return Err(Error::Protocol("reply too large"));
        }
    }

    let v = json::parse(&reply).map_err(|_| Error::Protocol("not JSON"))?;
    let Value::Object(map) = &v else { return Err(Error::Protocol("not an object")) };
    let error = match map.get("error") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(Error::Protocol("error is not a string")),
    };
    let parameters = match map.get("parameters") {
        None => Value::Null,
        Some(p @ (Value::Object(_) | Value::Null)) => p.clone(),
        Some(_) => return Err(Error::Protocol("parameters is not an object")),
    };
    Ok(Reply { error, parameters })
}

#[cfg(test)]
pub(crate) mod testing {
    //! A one-shot Varlink service for tests.
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::thread::JoinHandle;

    /// Serve `replies.len()` calls on `path`, answering each with the next
    /// reply (raw bytes, terminator included by the caller if wanted).
    /// Returns the requests as received.
    pub fn serve(path: PathBuf, replies: Vec<Vec<u8>>) -> JoinHandle<Vec<Value>> {
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind");
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            for reply in replies {
                let (mut s, _) = listener.accept().expect("accept");
                let mut req = Vec::new();
                let mut b = [0u8; 1];
                while s.read(&mut b).expect("read") == 1 && b[0] != 0 {
                    req.push(b[0]);
                }
                seen.push(json::parse(&req).expect("request is JSON"));
                s.write_all(&reply).expect("write");
            }
            seen
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("oxipam-varlink-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    #[test]
    fn one_call() {
        let sock = dir("one").join("s");
        let server = testing::serve(sock.clone(), vec![b"{\"parameters\":{\"Id\":\"7\"}}\0".to_vec()]);
        let r = call(&sock, "org.example.Ping", Value::object([("n", Value::uint(1))]), Duration::from_secs(5)).unwrap();
        assert_eq!(r.error, None);
        assert_eq!(r.parameters.get("Id").and_then(Value::as_str), Some("7"));
        let seen = server.join().unwrap();
        assert_eq!(seen[0].get("method").and_then(Value::as_str), Some("org.example.Ping"));
        assert_eq!(seen[0].get("parameters").and_then(|p| p.get("n")).and_then(Value::as_u64), Some(1));
    }

    #[test]
    fn error_reply_and_garbage() {
        let sock = dir("err").join("s");
        let server = testing::serve(
            sock.clone(),
            vec![
                b"{\"error\":\"org.example.No\",\"parameters\":{}}\0".to_vec(),
                b"nonsense\0".to_vec(),
                b"{}\0{}\0".to_vec(),
                b"{\"parameters\":3}\0".to_vec(),
                b"{\"parameters\":{}".to_vec(),
            ],
        );
        let t = Duration::from_secs(5);
        let r = call(&sock, "m", Value::object([]), t).unwrap();
        assert_eq!(r.error.as_deref(), Some("org.example.No"));
        assert!(matches!(call(&sock, "m", Value::object([]), t), Err(Error::Protocol(_))));
        assert!(matches!(call(&sock, "m", Value::object([]), t), Err(Error::Protocol(_))));
        assert!(matches!(call(&sock, "m", Value::object([]), t), Err(Error::Protocol(_))));
        // Closed before the terminator.
        assert!(matches!(call(&sock, "m", Value::object([]), t), Err(Error::Io(_))));
        server.join().unwrap();
        assert!(matches!(call(&dir("none").join("s"), "m", Value::object([]), t), Err(Error::Connect(_))));
    }
}
