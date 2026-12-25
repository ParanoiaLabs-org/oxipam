//! Checking a password against a `crypt(3)` hash and making new ones,
//! without libcrypt.
//!
//! Supported: yescrypt (`$y$`), gost-yescrypt (`$gy$`), SHA-512 (`$6$`), SHA-256 (`$5$`), bcrypt
//! (`$2a$`, `$2b$`, `$2y$`), MD5 (`$1$`). Traditional DES and bigcrypt are
//! not supported; such hashes never verify.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Does `password` match `hash`?
///
/// Unknown or malformed hashes return `false`.
pub fn verify(password: &[u8], hash: &str) -> bool {
    if hash.starts_with("$y$") {
        use yescrypt::{PasswordVerifier, Yescrypt};
        Yescrypt::default().verify_password(password, hash).is_ok()
    } else if let Some(rest) = hash.strip_prefix("$gy$") {
        // The parameters and salt, for a yescrypt hash of its own.
        let Some((setting, _)) = rest.rsplit_once('$') else { return false };
        gost_yescrypt(password, setting).is_some_and(|made| made.as_bytes().ct_eq(hash.as_bytes()).into())
    } else if hash.starts_with("$6$") || hash.starts_with("$5$") {
        use sha_crypt::{PasswordVerifier, ShaCrypt};
        ShaCrypt::default().verify_password(password, hash).is_ok()
    } else if hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$") {
        bcrypt::verify(password, hash).unwrap_or(false)
    } else if hash.starts_with("$1$") {
        match md5_crypt(password, hash) {
            Some(computed) => computed.as_bytes().ct_eq(hash.as_bytes()).into(),
            None => false,
        }
    } else {
        false
    }
}

/// Which kinds of hash count, by the ids libxcrypt uses (`y` for `$y$`,
/// `6` for `$6$`). A libcrypt can be built without some of them, as
/// nixpkgs' is without `5`: Linux-PAM then neither makes such hashes nor
/// lets anyone in with one, and a hash made here would lock its owner out
/// of everything that goes through that library.
#[derive(Clone, Debug, Default)]
pub struct Schemes(Option<Vec<String>>);

impl Schemes {
    /// Everything this can do.
    pub fn all() -> Schemes {
        Schemes(None)
    }

    pub fn only(ids: impl IntoIterator<Item = String>) -> Schemes {
        Schemes(Some(ids.into_iter().collect()))
    }

    /// `$1$` is always in: pam_unix has that one built in.
    fn has(&self, id: &str) -> bool {
        id == "1" || self.0.as_ref().is_none_or(|ids| ids.iter().any(|i| i == id))
    }

    /// [`verify`], if this kind of hash counts.
    pub fn verify(&self, password: &[u8], hash: &str) -> bool {
        hash.split('$').nth(1).is_some_and(|id| self.has(id)) && verify(password, hash)
    }

    /// [`hash`], if this kind of hash counts.
    pub fn hash(&self, password: &[u8], scheme: Scheme) -> Option<Zeroizing<String>> {
        if self.has(scheme.id()) { hash(password, scheme) } else { None }
    }
}

/// The kinds of hash this makes, with their cost: what
/// `crypt_gensalt(3)` is given for each.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scheme {
    /// `$y$`, cost 1 to 11.
    Yescrypt(u8),
    /// `$gy$`, the same costs.
    GostYescrypt(u8),
    /// `$2b$`, cost 4 to 31.
    Bcrypt(u8),
    /// `$5$` and `$6$`; `None` is 5000 rounds.
    Sha256(Option<u32>),
    Sha512(Option<u32>),
    /// `$1$`.
    Md5,
}

impl Scheme {
    fn id(self) -> &'static str {
        match self {
            Scheme::Yescrypt(_) => "y",
            Scheme::GostYescrypt(_) => "gy",
            Scheme::Bcrypt(_) => "2b",
            Scheme::Sha256(_) => "5",
            Scheme::Sha512(_) => "6",
            Scheme::Md5 => "1",
        }
    }
}

fn random<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0u8; N];
    let mut have = 0;
    while have < N {
        match rustix::rand::getrandom(&mut bytes[have..], rustix::rand::GetRandomFlags::empty()) {
            Ok(n) => have += n,
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => return None,
        }
    }
    Some(bytes)
}

/// Characters for a salt, six random bits each.
fn random_salt<const N: usize>() -> Option<String> {
    Some(random::<N>()?.iter().map(|b| ITOA64[usize::from(b & 0x3f)] as char).collect())
}

/// A hash of `password` with a new random salt, in the form libxcrypt
/// gives it. `None` if there is no randomness or the cost is out of range.
pub fn hash(password: &[u8], scheme: Scheme) -> Option<Zeroizing<String>> {
    let text = match scheme {
        Scheme::Yescrypt(cost) => {
            use yescrypt::{CustomizedPasswordHasher, Mode, Params, Yescrypt};
            // `gensalt_yescrypt_rn`.
            let (n, r) = match cost {
                1..=2 => (1u64 << (cost + 9), 8),
                3..=11 => (1u64 << (cost + 7), 32),
                _ => return None,
            };
            let params = Params::new(Mode::default(), n, r, 1).ok()?;
            Yescrypt::default().hash_password_customized(password, &random::<16>()?, None, None, params).ok()?.to_string()
        }
        // The setting of a yescrypt hash is made in one place, above.
        Scheme::GostYescrypt(cost) => {
            let made = hash(b"", Scheme::Yescrypt(cost))?;
            let (setting, _) = made.strip_prefix("$y$")?.rsplit_once('$')?;
            return gost_yescrypt(password, setting);
        }
        Scheme::Bcrypt(cost) => bcrypt::hash_with_salt(password, u32::from(cost), random::<16>()?).ok()?.to_string(),
        Scheme::Sha256(rounds) | Scheme::Sha512(rounds) => {
            use sha_crypt::{CustomizedPasswordHasher, Params, ShaCrypt};
            let params = Params::new(rounds.unwrap_or(Params::RECOMMENDED_ROUNDS)).ok()?;
            let base = if matches!(scheme, Scheme::Sha256(_)) { ShaCrypt::SHA256 } else { ShaCrypt::SHA512 };
            // Twelve bytes make the 16 characters a salt can have.
            let made = base.hash_password_customized(password, &random::<12>()?, None, None, params).ok()?.to_string();
            // libxcrypt leaves the usual number of rounds out.
            made.replacen("$rounds=5000$", "$", 1)
        }
        Scheme::Md5 => md5_crypt(password, &format!("$1${}$", random_salt::<8>()?))?,
    };
    Some(Zeroizing::new(text))
}

/// `crypt_gost_yescrypt_rn`: yescrypt, with its output put through HMACs
/// of GOST R 34.11-2012 (Streebog, 256 bits). `setting` is `params$salt`.
fn gost_yescrypt(password: &[u8], setting: &str) -> Option<Zeroizing<String>> {
    use hmac::{Hmac, KeyInit, Mac};
    use streebog::{Digest, Streebog256};
    use yescrypt::{Params, yescrypt};
    let (params, salt) = setting.split_once('$')?;
    let params: Params = params.parse().ok()?;
    let mut inner = Zeroizing::new([0u8; 32]);
    yescrypt(password, &decode64(salt)?, &params, &mut *inner).ok()?;
    let mac = |key: &[u8], message: &[u8]| {
        let mut m = <Hmac<Streebog256> as KeyInit>::new_from_slice(key).ok()?;
        m.update(message);
        Some(Zeroizing::new(<[u8; 32]>::from(m.finalize().into_bytes())))
    };
    let key = Zeroizing::new(<[u8; 32]>::from(Streebog256::digest(password)));
    let key = mac(&*key, format!("$gy${setting}").as_bytes())?;
    Some(Zeroizing::new(format!("$gy${setting}${}", encode64(&*mac(&*key, &*inner)?))))
}

/// yescrypt's base 64: groups of three bytes, lowest bits first.
fn encode64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for group in bytes.chunks(3) {
        let v = group.iter().rev().fold(0u32, |v, b| (v << 8) | u32::from(*b));
        to64(&mut out, v, group.len() + 1);
    }
    out
}

fn decode64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for group in text.as_bytes().chunks(4) {
        let mut v = 0u32;
        for c in group.iter().rev() {
            v = (v << 6) | u32::try_from(ITOA64.iter().position(|x| x == c)?).ok()?;
        }
        // A last group of n characters holds n - 1 bytes.
        let bytes = v.to_le_bytes();
        out.extend_from_slice(bytes.get(..group.len() - 1).filter(|b| !b.is_empty())?);
    }
    Some(out)
}

const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn to64(out: &mut String, mut v: u32, n: usize) {
    for _ in 0..n {
        out.push(ITOA64[(v & 0x3f) as usize] as char);
        v >>= 6;
    }
}

/// FreeBSD MD5 crypt (`$1$salt$hash`), as in glibc and Linux-PAM's
/// `md5_crypt.c`. Returns the full hash string for the salt in `setting`.
fn md5_crypt(pw: &[u8], setting: &str) -> Option<String> {
    use md5::{Digest, Md5};
    let rest = setting.strip_prefix("$1$")?;
    let salt = rest.split('$').next()?;
    let salt = &salt.as_bytes()[..salt.len().min(8)];

    let mut alt = Md5::new();
    alt.update(pw);
    alt.update(salt);
    alt.update(pw);
    let alt = alt.finalize();

    let mut ctx = Md5::new();
    ctx.update(pw);
    ctx.update(b"$1$");
    ctx.update(salt);
    let mut pl = pw.len();
    while pl > 0 {
        ctx.update(&alt[..pl.min(16)]);
        pl = pl.saturating_sub(16);
    }
    let mut i = pw.len();
    while i > 0 {
        if i & 1 == 1 {
            ctx.update([0u8]);
        } else {
            ctx.update(&pw[..1]);
        }
        i >>= 1;
    }
    let mut fin = ctx.finalize();

    for i in 0..1000 {
        let mut c = Md5::new();
        if i & 1 == 1 {
            c.update(pw);
        } else {
            c.update(fin);
        }
        if i % 3 != 0 {
            c.update(salt);
        }
        if i % 7 != 0 {
            c.update(pw);
        }
        if i & 1 == 1 {
            c.update(fin);
        } else {
            c.update(pw);
        }
        fin = c.finalize();
    }

    let mut out = String::from("$1$");
    out.push_str(std::str::from_utf8(salt).ok()?);
    out.push('$');
    let f = |a: usize, b: usize, c: usize| (u32::from(fin[a]) << 16) | (u32::from(fin[b]) << 8) | u32::from(fin[c]);
    to64(&mut out, f(0, 6, 12), 4);
    to64(&mut out, f(1, 7, 13), 4);
    to64(&mut out, f(2, 8, 14), 4);
    to64(&mut out, f(3, 9, 15), 4);
    to64(&mut out, f(4, 10, 5), 4);
    to64(&mut out, u32::from(fin[11]), 2);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors made with libxcrypt 4.4.36 (`crypt.crypt` in Python 3.12 on
    // Ubuntu 24.04) for the password "correct horse".
    const PW: &[u8] = b"correct horse";

    #[test]
    fn rejects_unknown_and_locked() {
        assert!(!verify(PW, ""));
        assert!(!verify(PW, "!"));
        assert!(!verify(PW, "*"));
        assert!(!verify(PW, "ab01FAX.bQRSU"));
        assert!(!verify(PW, "$6$"));
        assert!(!verify(PW, "$y$garbage"));
    }

    #[test]
    fn libxcrypt_vectors() {
        let hashes = [
            "$6$abcdefgh$yIZAF3gQPvtKZO/9qOJKffAKKbtS3ef3qmwyugk4uWVjX8YZf/GV3A8SkFxEPY0T56CcilGrHKLffBsp6dLMG.",
            "$5$abcdefgh$ruMep1ijHnJPZbETDNiumskxcX3kN4lzZd5VlsqE7eB",
            "$y$j9T$abcdefghijklmnop$0Hi8KsZH/hAMRN9Bam6ce3nmi5QAIz3R/KeaXG/c7p9",
            "$gy$j9T$abcdefghijklmnop$OoCZc5LoOgQrpI9itgWeephZAERGDeOFMt6RAJyjSP3",
            "$gy$j75$abcdefghijklmnopqrstu.$BaNvRvXRZLdfDJbfmiNxqxUI7tkWT/8ROL845P6FCL/",
            "$2b$05$abcdefghijklmnopqrstuuHNbAKRhpaujgo33bRWs.NLUTJO3lOy2",
            "$1$abcdefgh$y6iHhJNbuC0xpbk0w9pm80",
            "$6$rounds=10000$saltsalt$EMCAJaVdD8QpgIn1w2Sq1C8/BIypyMaemdjCDgDu8NxiKn5cVOzQe8ZMNovWPPitzBG6NZOSXfpu45VIxD1OF0",
        ];
        for h in hashes {
            assert!(verify(PW, h), "should verify: {h}");
            assert!(!verify(b"correct horsf", h), "should not verify: {h}");
            assert!(!verify(b"", h), "empty should not verify: {h}");
        }
    }

    /// What we make, we can check, and it has the form libxcrypt uses.
    /// That the real library accepts it is tested in `tests/diff`.
    #[test]
    fn makes_hashes() {
        let cases = [
            (Scheme::Yescrypt(1), "$y$j", 73),
            (Scheme::Yescrypt(5), "$y$j9T$", 73),
            (Scheme::GostYescrypt(3), "$gy$j7T$", 74),
            (Scheme::Bcrypt(4), "$2b$04$", 60),
            (Scheme::Sha256(None), "$5$", 3 + 17 + 43),
            (Scheme::Sha256(Some(1000)), "$5$rounds=1000$", 15 + 17 + 43),
            (Scheme::Sha512(None), "$6$", 3 + 17 + 86),
            (Scheme::Sha512(Some(5000)), "$6$", 3 + 17 + 86),
            (Scheme::Md5, "$1$", 34),
        ];
        for (scheme, start, len) in cases {
            let (a, b) = (hash(PW, scheme).unwrap(), hash(PW, scheme).unwrap());
            assert!(a.starts_with(start), "{scheme:?}: {}", *a);
            assert_eq!(a.len(), len, "{scheme:?}: {}", *a);
            assert_ne!(*a, *b, "{scheme:?} uses a new salt each time");
            assert!(!a[1..].contains(':') && !a.contains('\n'));
            assert!(verify(PW, &a), "{scheme:?}: {}", *a);
            assert!(!verify(b"correct horsf", &a));
        }
        assert!(hash(PW, Scheme::Yescrypt(12)).is_none());
        assert!(hash(PW, Scheme::Bcrypt(3)).is_none());
        assert!(hash(PW, Scheme::Sha512(Some(999))).is_none());
    }

    #[test]
    fn schemes_left_out_do_not_count() {
        let strong = Schemes::only(["y", "2b", "6"].map(str::to_owned));
        for (scheme, counts) in [(Scheme::Sha512(None), true), (Scheme::Sha256(None), false), (Scheme::Md5, true)] {
            assert_eq!(strong.hash(PW, scheme).is_some(), counts);
            assert!(Schemes::all().hash(PW, scheme).is_some());
            assert_eq!(strong.verify(PW, &hash(PW, scheme).unwrap()), counts);
        }
        assert!(!Schemes::all().verify(PW, "") && !Schemes::all().verify(PW, "ab01FAX.bQRSU"));
    }

    #[test]
    fn md5_known_vector() {
        // From the FreeBSD/glibc test suite.
        assert_eq!(md5_crypt(b"Hello world!", "$1$saltstring").as_deref(), Some("$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1"));
    }
}
