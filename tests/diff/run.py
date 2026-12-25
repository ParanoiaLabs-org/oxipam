#!/usr/bin/env python3
"""Differential test: the same C program, the same pam.d files, two libraries.

For every scenario `pamtest` runs once against the system's Linux-PAM and
once against oxipam's libpam.so.0 (talking to a private oxipamd). The
transcripts (every return code, every conversation message, items,
environment, delay callbacks) must be byte-identical.

  tests/diff/run.py [--random N] [--seed S] [--keep] [--only NAME]

Needs: a C compiler, the real libpam.so.0 with pam_debug/pam_permit/pam_deny
(any Debian, Ubuntu or Fedora has them), and root for the scenarios that
name a confdir (the daemon honours confdir only for root callers).
"""
import argparse, os, pwd, queue, random, re, shutil, socket, subprocess, sys, tempfile, threading, time, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "target"))

CODES = ["success", "open_err", "symbol_err", "service_err", "system_err", "buf_err",
         "perm_denied", "auth_err", "cred_insufficient", "authinfo_unavail", "user_unknown",
         "maxtries", "new_authtok_reqd", "acct_expired", "session_err", "cred_unavail",
         "cred_expired", "cred_err", "no_module_data", "conv_err", "authtok_err",
         "authtok_recover_err", "authtok_lock_busy", "authtok_disable_aging", "try_again",
         "ignore", "abort", "authtok_expired", "module_unknown", "bad_item", "conv_again",
         "incomplete"]


# `libxcrypt.enabledCryptSchemeIds` in nixpkgs, which nix/module.nix passes.
NIXPKGS_HASHES = "y,gy,sm3y,7,2b,2y,2a,6"


def find_real_libpam():
    env = os.environ.get("REAL_LIBPAM")
    if env:
        return env
    for d in ("/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/lib/aarch64-linux-gnu",
              "/usr/lib64", "/lib64", "/usr/lib"):
        p = os.path.join(d, "libpam.so.0")
        if os.path.exists(p):
            return p
    sys.exit("no system libpam.so.0 found; set REAL_LIBPAM")


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def build(real, prebuilt=None):
    """Build the daemon, the shim and the test driver. With `prebuilt`
    (daemon path, directory holding libpam.so.0 and oxipam-modhost) only the
    driver is compiled, into a temporary directory: that is how the Nix
    check runs, where nothing may be written to the source tree."""
    if prebuilt:
        daemon, shim_dir = prebuilt
        out = tempfile.mkdtemp(prefix="oxipam-pamtest-")
    else:
        tag = "" if not os.environ.get("REAL_LIBPAM") else "-" + format(zlib.crc32(real.encode()), "08x")
        out = os.path.join(TARGET, "difftest" + tag)
        os.makedirs(out, exist_ok=True)
        sh(["cargo", "build", "-q", "--manifest-path", os.path.join(ROOT, "Cargo.toml"), "-p", "oxipam-daemon"])
        shim_dir = os.path.join(TARGET, "shim" + tag)
        sh([os.path.join(ROOT, "scripts", "link-shim.sh"), shim_dir, "debug"], stdout=subprocess.DEVNULL,
           stderr=subprocess.DEVNULL)
        daemon = os.path.join(TARGET, "debug", "oxipamd")
    exe = os.path.join(out, "pamtest")
    sh([os.environ.get("CC", "cc"), "-O1", "-Wall", "-Wextra", "-I", os.path.join(ROOT, "include"),
        "-o", exe, os.path.join(ROOT, "tests", "c", "pamtest.c"), real,
        "-Wl,-rpath," + os.path.dirname(real)])
    sh([os.environ.get("CC", "cc"), "-shared", "-fPIC", "-O1", "-Wall", "-I", os.path.join(ROOT, "include"),
        "-o", os.path.join(out, "pam_getenv.so"), os.path.join(ROOT, "tests", "c", "pam_getenv.c"), real])
    return exe, shim_dir, daemon


# Set by all.sh: this is a mount namespace with an /etc, /run and /var/log
# of its own, so tests may write there.
BOXED = "OXIPAM_BOX" in os.environ


class Scenario:
    def __init__(self, name, files, ops, service="svc", user="alice", answers=None, extra=None, reset=False, env=None,
                 state=None, etc=None):
        self.name, self.files, self.ops = name, files, ops
        self.service, self.user, self.answers, self.extra = service, user, answers, extra or []
        # The scenario changes the test accounts: put them back before
        # each of its two runs and afterwards.
        self.reset = reset
        # Added to the environment of the test program.
        self.env = env or {}
        # Directories that modules write to: emptied before each of the two
        # runs, and what is in them afterwards is compared.
        self.state = state or []
        # Files below /etc to replace while the scenario runs; only used in
        # a box (all.sh).
        self.etc = etc or {}


DENY_OTHER = "auth required pam_deny.so\naccount required pam_deny.so\nsession required pam_deny.so\npassword required pam_deny.so\n"
ALL_OPS = ["auth", "setcred", "acct", "open", "close", "chauthtok"]


def dbg(**kw):
    return "pam_debug.so " + " ".join(f"{k}={v}" for k, v in kw.items())


def fixed_scenarios():
    S = Scenario
    out = []
    # --- the basics of each control keyword ---
    for ctl in ("required", "requisite", "sufficient", "optional"):
        for first in ("success", "auth_err", "ignore", "new_authtok_reqd"):
            for second in ("success", "perm_denied"):
                svc = f"auth {ctl} {dbg(auth=first, cred=first)}\nauth required {dbg(auth=second, cred='cred_err')}\n"
                out.append(S(f"kw-{ctl}-{first}-{second}", {"svc": svc, "other": DENY_OTHER}, ["auth", "setcred"]))
    out.append(S("empty-stack-uses-other", {"svc": "account required pam_permit.so\n", "other": DENY_OTHER}, ALL_OPS))
    out.append(S("only-other", {"other": "auth required pam_permit.so\naccount required pam_permit.so\n"}, ALL_OPS))
    out.append(S("no-config-at-all", {}, ["auth"]))
    out.append(S("all-optional-fail", {"svc": f"auth optional {dbg(auth='auth_err')}\n", "other": DENY_OTHER}, ["auth"]))
    out.append(S("debian-jump-idiom", {
        "svc": f"auth [success=1 default=ignore] {dbg(auth='success')}\nauth requisite pam_deny.so\nauth required pam_permit.so\n",
        "other": DENY_OTHER}, ["auth", "setcred"]))
    out.append(S("debian-jump-idiom-fail", {
        "svc": f"auth [success=1 default=ignore] {dbg(auth='auth_err')}\nauth requisite pam_deny.so\nauth required pam_permit.so\n",
        "other": DENY_OTHER}, ["auth", "setcred"]))
    out.append(S("bad-jump", {"svc": f"auth [success=7 default=ignore] {dbg(auth='success')}\nauth required pam_permit.so\n",
                              "other": DENY_OTHER}, ["auth"]))
    out.append(S("substack-done", {
        "svc": "auth substack sub\nauth required pam_permit.so\n",
        "sub": f"auth sufficient {dbg(auth='success')}\nauth required pam_deny.so\n", "other": DENY_OTHER},
        ["auth", "setcred"]))
    out.append(S("substack-die", {
        "svc": f"auth substack sub\nauth required {dbg(auth='success')}\n",
        "sub": f"auth requisite {dbg(auth='auth_err')}\nauth required pam_permit.so\n", "other": DENY_OTHER},
        ["auth", "setcred"]))
    out.append(S("include-filters-type", {
        "svc": "auth include common\naccount include common\n",
        "common": f"auth required {dbg(auth='success')}\naccount required {dbg(acct='acct_expired')}\nsession required pam_deny.so\n",
        "other": DENY_OTHER}, ALL_OPS))
    out.append(S("reset-in-substack", {
        "svc": f"auth required {dbg(auth='success')}\nauth substack sub\n",
        "sub": f"auth required {dbg(auth='auth_err')}\nauth [success=ok default=reset] {dbg(auth='perm_denied')}\n",
        "other": DENY_OTHER}, ["auth"]))
    out.append(S("jump-over-substack", {
        "svc": f"auth [success=1 default=ignore] {dbg(auth='success')}\nauth substack sub\nauth required pam_permit.so\n",
        "sub": "auth required pam_deny.so\nauth required pam_deny.so\n", "other": DENY_OTHER}, ["auth"]))
    # --- broken configuration ---
    out.append(S("bad-type", {"svc": "bogus required pam_permit.so\nauth required pam_permit.so\n", "other": DENY_OTHER}, ALL_OPS))
    out.append(S("missing-control", {"svc": "auth\nauth required pam_permit.so\n", "other": DENY_OTHER}, ["auth"]))
    out.append(S("missing-module-path", {"svc": "auth required\n", "other": DENY_OTHER}, ["auth"]))
    out.append(S("typo-control", {"svc": "auth sufficent pam_permit.so\n", "other": DENY_OTHER}, ["auth"]))
    out.append(S("missing-module", {"svc": "auth required pam_does_not_exist.so\n", "other": DENY_OTHER}, ["auth", "setcred"]))
    out.append(S("missing-module-optional", {"svc": "auth optional pam_does_not_exist.so\nauth required pam_permit.so\n",
                                             "other": DENY_OTHER}, ["auth", "setcred"]))
    out.append(S("missing-module-dash", {"svc": "-auth optional pam_does_not_exist.so\nauth required pam_permit.so\n-session required pam_does_not_exist.so\n",
                                         "other": DENY_OTHER}, ["auth", "open"]))
    out.append(S("include-missing-file", {"svc": "auth include nope\nauth required pam_permit.so\n", "other": DENY_OTHER}, ["auth"]))
    out.append(S("substack-missing-file", {"svc": "auth substack nope\nauth required pam_permit.so\n", "other": DENY_OTHER}, ["auth"]))
    out.append(S("include-loop", {"svc": "auth include svc\nauth required pam_permit.so\n", "other": DENY_OTHER}, ["auth"]))
    out.append(S("bracket-garbage", {"svc": "auth [success=ok nonsense=die] pam_permit.so\n", "other": DENY_OTHER}, ["auth"]))
    out.append(S("bracket-spaces", {"svc": "auth [ success = ok   default = bad ] pam_permit.so\n", "other": DENY_OTHER}, ["auth"]))
    out.append(S("bracket-escaped", {"svc": "auth [success=ok] pam_debug.so [auth=auth_err]\n", "other": DENY_OTHER}, ["auth"]))
    out.append(S("continuation", {"svc": "auth \\\n   required \\\n  pam_debug.so auth=success # comment\n# c\n\nauth required pam_permit.so", "other": DENY_OTHER}, ["auth"]))
    out.append(S("continuation-at-eof", {"svc": "auth required pam_permit.so\nauth required \\\n", "other": DENY_OTHER}, ["auth"]))
    out.append(S("case-insensitive", {"svc": "AUTH Required pam_permit.so\nAccount REQUIRED pam_permit.so\n", "other": DENY_OTHER}, ALL_OPS))
    out.append(S("service-case", {"svc": "auth required pam_permit.so\n", "other": DENY_OTHER}, ["auth", "get:service"], service="SVC"))
    out.append(S("service-path", {"svc": "auth required pam_permit.so\n", "other": DENY_OTHER}, ["auth", "get:service"], service="/usr/bin/svc"))
    # --- order of calls ---
    full = (f"auth required {dbg(auth='success', cred='success')}\naccount required {dbg(acct='success')}\n"
            f"session required {dbg(open_session='success', close_session='session_err')}\n"
            f"password required {dbg(prechauthtok='success', chauthtok='authtok_err')}\n")
    out.append(S("typical-login", {"svc": full, "other": DENY_OTHER}, ["auth", "acct", "setcred:2", "open", "close", "setcred:4"]))
    out.append(S("no-auth-like-cron", {"svc": full, "other": DENY_OTHER}, ["acct", "setcred", "open", "close"]))
    out.append(S("close-without-open", {"svc": full, "other": DENY_OTHER}, ["close", "setcred:4"]))
    out.append(S("auth-twice", {"svc": full, "other": DENY_OTHER}, ["auth", "auth", "acct", "acct"]))
    out.append(S("chauthtok-two-pass", {"svc": full, "other": DENY_OTHER}, ["chauthtok", "chauthtok:0x20"]))
    out.append(S("chauthtok-prelim-fails", {"svc": f"password required {dbg(prechauthtok='try_again', chauthtok='success')}\n",
                                            "other": DENY_OTHER}, ["chauthtok"]))
    out.append(S("chauthtok-app-flags", {"svc": full, "other": DENY_OTHER}, ["chauthtok:0x4000", "chauthtok:0x2000"]))
    out.append(S("new-authtok-reqd", {"svc": f"account required {dbg(acct='new_authtok_reqd')}\npassword required pam_permit.so\n",
                                      "other": DENY_OTHER}, ["acct", "chauthtok", "acct"]))
    out.append(S("setcred-frozen", {
        "svc": f"auth sufficient {dbg(auth='success', cred='cred_err')}\nauth required {dbg(auth='auth_err', cred='success')}\n",
        "other": DENY_OTHER}, ["auth", "setcred", "setcred:4"]))
    out.append(S("setcred-frozen-ignore", {
        "svc": f"auth required {dbg(auth='success', cred='ignore')}\nauth required {dbg(auth='success', cred='ignore')}\n",
        "other": DENY_OTHER}, ["auth", "setcred"]))
    out.append(S("setcred-unfrozen", {
        "svc": f"auth sufficient {dbg(auth='auth_err', cred='success')}\nauth required {dbg(auth='auth_err', cred='cred_err')}\n",
        "other": DENY_OTHER}, ["setcred"]))
    # --- items, environment, delay ---
    out.append(S("items", {"svc": "auth required pam_permit.so\n", "other": DENY_OTHER},
                 ["get:service", "get:user", "get:tty", "set:tty=/dev/pts/9", "get:tty", "set:rhost=198.51.100.7",
                  "set:ruser=bob", "set:user_prompt=who? ", "set:xdisplay=:0", "set:authtok_type=LDAP",
                  "get:rhost", "get:ruser", "get:user_prompt", "get:xdisplay", "get:authtok_type",
                  "set:authtok=secret", "get:authtok", "get:oldauthtok", "set:bogus=x", "get:bogus",
                  "set:tty", "get:tty", "auth", "get:user", "set:user=carol", "get:user", "auth", "get:user"]))
    out.append(S("user-prompt", {"svc": "auth required pam_permit.so\n", "other": DENY_OTHER},
                 ["auth", "get:user"], user="-", answers="dave"))
    out.append(S("user-prompt-custom", {"svc": "auth required pam_permit.so\n", "other": DENY_OTHER},
                 ["set:user_prompt=Name: ", "auth", "get:user"], user="-", answers="erin"))
    out.append(S("user-prompt-conv-fails", {"svc": "auth required pam_permit.so\n", "other": DENY_OTHER},
                 ["auth", "get:user", "auth"], user="-", extra=["--conv-fail-after", "0"]))
    out.append(S("user-empty-becomes-nobody", {"svc": "auth required pam_permit.so\n", "other": DENY_OTHER},
                 ["auth", "get:user"], user="-", answers=None))
    out.append(S("env", {"svc": "auth required pam_permit.so\n", "other": DENY_OTHER},
                 ["envlist", "putenv:A=1", "putenv:B=", "putenv:C=x=y", "envlist", "getenv:A", "getenv:B", "getenv:C",
                  "getenv:D", "putenv:A=2", "envlist", "putenv:B", "putenv:B", "envlist", "putenv:=bad", "putenv:",
                  "auth", "envlist", "getenv:A"]))
    out.append(S("delay", {"svc": f"auth required {dbg(auth='auth_err')}\n", "other": DENY_OTHER},
                 ["auth", "delay:1000", "auth", "delay:0", "auth"]))
    out.append(S("delay-success", {"svc": "auth required pam_permit.so\n", "other": DENY_OTHER}, ["delay:500", "auth", "auth"]))
    out.append(S("set-service-reloads", {"svc": "auth required pam_permit.so\n", "two": "auth required pam_deny.so\n", "other": DENY_OTHER},
                 ["auth", "set:service=two", "get:service", "auth", "set:service=SVC", "get:service", "auth"]))
    out.append(S("end-status", {"svc": "auth required pam_permit.so\n", "other": DENY_OTHER}, ["auth", "end:0x40000000"]))
    # A handle used across fork, the two ways real programs do it.
    plain = {"svc": "auth required pam_permit.so\naccount required pam_permit.so\n"
                    "session required pam_permit.so\n", "other": DENY_OTHER}
    out.append(S("fork-child-ends", plain,
                 ["auth", "acct", "open", "fork-child-ends", "putenv:A=1", "getenv:A", "close", "end"]))
    out.append(S("fork-child-ends-twice", plain,
                 ["auth", "fork-child-ends", "acct", "open", "fork-child-ends", "close", "end"]))
    out.append(S("fork-parent-exits", plain,
                 ["auth", "acct", "open", "fork-parent-exits", "close", "setcred:0x4", "end"]))
    out.append(S("fork-parent-exits-state", plain,
                 ["set:tty=tty9", "putenv:X=1", "open", "fork-parent-exits", "get:tty", "getenv:X", "close", "end"]))
    out.append(S("fork-parent-exits-early", plain,
                 ["fork-parent-exits", "auth", "acct", "open", "close", "end"]))
    # Two children survive their parent and both go on with the handle.
    out.append(S("fork-two-heirs", plain,
                 ["auth", "acct", "open", "fork-parent-exits", "fork-both-go-on", "close", "end"]))
    # pam_xauth reads the application's own environment. /bin/false stands
    # in for xauth: it is found, runs, and has no cookie to give.
    xauth = {"svc": "session required pam_xauth.so debug xauthpath=/bin/false\n", "other": DENY_OTHER}
    for name, env in [("no-display", {}), ("display", {"DISPLAY": ":0.0"}),
                      ("authority", {"DISPLAY": "host:1", "XAUTHORITY": "/nonexistent/cookies"})]:
        out.append(S("xauth-" + name, xauth, ["open", "getenv:DISPLAY", "getenv:XAUTHORITY", "close"],
                     user="nobody", env=env))
    # The variables that modules from elsewhere look for (HOST_ENV).
    env = {"SSH_AUTH_SOCK": "/tmp/agent.1", "SUDO_COMMAND": "/bin/ls -l", "GNOME_KEYRING_CONTROL": "/run/k",
           "XDG_RUNTIME_DIR": "/run/user/5", "PKCS11_LOGIN_TOKEN_NAME": "card one"}
    asks = {"svc": f"auth required @MODULES@/pam_getenv.so DISPLAY {' '.join(env)}\n", "other": DENY_OTHER}
    out.append(S("module-environment", asks, ["auth"], env=env))
    out.append(S("module-environment-setuid", asks, ["auth"], env=env, extra=["--ruid", "61000"]))
    # systemd's (sd-pam): the parent opens the session and execs the user's
    # service manager; a child drops to the user and closes the session.
    # pam_unix without quiet, so that the close is visible in the log.
    heir = {"svc": "account required pam_permit.so\nsession required pam_permit.so\n"
                   "session required pam_unix.so\n", "other": DENY_OTHER}
    out.append(S("heir-closes", heir,
                 ["acct", "open", "fork-parent-exits", "become:61000", "close", "end:0x40000000"], user="nobody"))
    out.append(S("heir-closes-like-systemd", heir,
                 ["set:tty=tty9", "acct", "setcred:0x2", "open", "fork-parent-exits", "become:61000:200",
                  "setcred:0x4", "close", "end:0x40000000"], user="nobody"))
    # The application closes the library's descriptor behind its back.
    out.append(S("closefds-between-calls", plain,
                 ["auth", "closefds", "acct", "open", "closefds", "putenv:A=1", "close", "getenv:A", "end"]))
    out.append(S("closefds-before-end", plain, ["auth", "acct", "open", "closefds", "end"]))
    out.append(S("reusefds", plain,
                 ["set:tty=tty5", "auth", "reusefds:@DIR@/mine", "acct", "open", "get:tty", "close", "end",
                  "filesize:@DIR@/mine"]))
    out.append(S("reusefds-then-fork", plain,
                 ["auth", "acct", "open", "reusefds:@DIR@/mine", "fork-parent-exits", "close", "end",
                  "filesize:@DIR@/mine"]))
    out.append(S("fork-both", plain,
                 ["auth", "acct", "open", "fork-parent-exits", "fork-child-ends", "close", "end"]))
    return out


H6 = "$6$abcdefgh$yIZAF3gQPvtKZO/9qOJKffAKKbtS3ef3qmwyugk4uWVjX8YZf/GV3A8SkFxEPY0T56CcilGrHKLffBsp6dLMG."
HY = "$y$j9T$abcdefghijklmnop$0Hi8KsZH/hAMRN9Bam6ce3nmi5QAIz3R/KeaXG/c7p9"
H5 = "$5$abcdefgh$ruMep1ijHnJPZbETDNiumskxcX3kN4lzZd5VlsqE7eB"
HB = "$2b$05$abcdefghijklmnopqrstuuHNbAKRhpaujgo33bRWs.NLUTJO3lOy2"
H1 = "$1$abcdefgh$y6iHhJNbuC0xpbk0w9pm80"
PW = "correct horse"
MARK = "oxipam-difftest"
HOMES = {"oxi_home": "/run/oxi-home", "oxi_home2": "/run/oxi-home2"}


def system_users():
    """(name, passwd field, shadow line or None). Password is PW."""
    today = int(time.time() // 86400)
    sh = lambda h, last, mn="0", mx="99999", warn="7", inact="", exp="": f"{h}:{last}:{mn}:{mx}:{warn}:{inact}:{exp}:"
    return [
        ("oxi_ok", "x", sh(H6, today - 10)),
        ("oxi_yes", "x", sh(HY, today - 10)),
        ("oxi_locked", "x", sh("!" + H6, today - 10)),
        ("oxi_star", "x", sh("*", today - 10)),
        ("oxi_expired", "x", sh(H6, today - 10, exp=str(today - 1))),
        ("oxi_exptoday", "x", sh(H6, today - 10, exp=str(today))),
        ("oxi_aged", "x", sh(H6, today - 100, mx="30")),
        ("oxi_forced", "x", sh(H6, 0)),
        ("oxi_warn", "x", sh(H6, today - 25, mx="30", warn="7")),
        ("oxi_warn1", "x", sh(H6, today - 29, mx="30", warn="7")),
        ("oxi_inact", "x", sh(H6, today - 100, mx="30", inact="10")),
        ("oxi_young", "x", sh(H6, today - 1, mn="7", mx="30")),
        ("oxi_future", "x", sh(H6, today + 5, mx="30")),
        ("oxi_null", "x", sh("", today - 10)),
        ("oxi_noshadow", "x", None),
        ("oxi_plain", H6, None),
        ("oxi_nolast", "x", f"{H6}:::::::"),
        ("oxi_home", "x", sh(H6, today - 10)),
        ("oxi_home2", "x", sh(H6, today - 10)),
        ("oxi_sha256", "x", sh(H5, today - 10)),
        ("oxi_md5", "x", sh(H1, today - 10)),
        ("oxi_bcrypt", "x", sh(HB, today - 10)),
        ("oxi_nullforced", "x", sh("", 0)),
    ]


def install_system_users():
    users = system_users()
    with open("/etc/passwd", "a") as f:
        for i, (name, pwfield, _) in enumerate(users):
            f.write(f"{name}:{pwfield}:{61000 + i}:{61000 + i}:{MARK}:{HOMES.get(name, '/nonexistent')}:/bin/sh\n")
    with open("/etc/shadow", "a") as f:
        for name, _, shadow in users:
            if shadow is not None:
                f.write(f"{name}:{shadow}\n")
    with open("/etc/group", "a") as f:
        f.write("oxi_grp:x:61500:oxi_ok,oxi_yes\n")
        f.write("oxi_grp2:x:61501:oxi_yes\n")
        f.write("oxi_ok:x:61000:\n")
    if BOXED:
        os.makedirs(os.path.dirname(OPASSWD), exist_ok=True)
        with open(OPASSWD, "w") as f:
            f.write("somebody:1234:1:$1$abcdefgh$y6iHhJNbuC0xpbk0w9pm80\n")
        os.chmod(OPASSWD, 0o600)


OPASSWD = "/etc/security/opasswd"


def accounts_after():
    """What the account files hold after a password change, with the random
    part of new hashes left out: the two libraries must have written the
    same thing."""
    import re, stat
    out = []
    known = {HY, H5, H1, HB, H6, "!" + H6, "x", "*", ""}
    def field(h):
        return h if h in known else "new:" + re.sub(r"(?<=[$,])[./A-Za-z0-9]{8,}", lambda m: f"<{len(m[0])}>", h)
    names = {u[0] for u in system_users()}
    for path, which in (("/etc/passwd", 1), ("/etc/shadow", 1), (OPASSWD, 3)):
        if path == OPASSWD and not (BOXED and os.path.exists(path)):
            continue
        st = os.stat(path)
        out.append(f"[file] {path} {stat.S_IMODE(st.st_mode):o} {st.st_uid}:{st.st_gid}")
        with open(path) as f:
            for l in f.read().splitlines():
                parts = l.split(":")
                if parts[0] in names and len(parts) > which:
                    parts[which] = field(parts[which])
                    out.append("[file]   " + ":".join(parts))
                else:
                    out.append("[file]   " + l)
    left = sorted(n for d in ("/etc", "/etc/security") if os.path.isdir(d) for n in os.listdir(d)
                  if n.startswith(".") and n != ".pwd.lock")
    out.append(f"[file] left behind: {left}")
    return "\n".join(out) + "\n"


def remove_system_users():
    names = {u[0] for u in system_users()}
    names |= {"oxi_grp", "oxi_grp2"}
    for path in ("/etc/passwd", "/etc/shadow", "/etc/group"):
        with open(path) as f:
            lines = f.readlines()
        with open(path, "w") as f:
            f.writelines(l for l in lines if l.split(":")[0] not in names)


def unix_scenarios():
    S = Scenario
    out = []
    stack = lambda auth="nodelay", acct="", sess="": (
        f"auth required pam_unix.so {auth}\naccount required pam_unix.so {acct}\nsession required pam_unix.so {sess}\n")
    f = lambda **kw: {"svc": stack(**kw), "other": DENY_OTHER}
    flow = ["auth", "acct", "setcred", "open", "close"]
    for name, _, _ in system_users():
        out.append(S(f"unix-{name}", f(), flow, user=name, answers=PW))
        out.append(S(f"unix-{name}-wrongpw", f(), ["auth", "acct"], user=name, answers="nope"))
        out.append(S(f"unix-{name}-nullok", f(auth="nodelay nullok"), ["auth", "acct"], user=name, answers=PW))
        out.append(S(f"unix-{name}-nullok-empty", f(auth="nodelay nullok"), ["auth", "acct"], user=name))
        out.append(S(f"unix-{name}-acct-only", f(), ["acct", "acct:0x8000"], user=name))
    out.append(S("unix-unknown", f(), flow, user="oxi_nobody_here", answers=PW))
    out.append(S("unix-three-strikes", f(), ["auth", "auth", "auth", "auth"], user="oxi_ok", answers="a,b,c,d"))
    out.append(S("unix-two-strikes-then-ok", f(), ["auth", "auth", "auth", "auth"], user="oxi_ok", answers=f"a,b,{PW},c"))
    out.append(S("unix-delay", f(auth=""), ["auth"], user="oxi_ok", answers="wrong"))
    out.append(S("unix-delay-ok", f(auth=""), ["auth"], user="oxi_ok", answers=PW))
    out.append(S("unix-prompt-user", f(), ["auth", "get:user", "acct"], user="-", answers=f"oxi_ok,{PW}"))
    out.append(S("unix-prompt-user-fails", f(), ["auth"], user="-", extra=["--conv-fail-after", "0"]))
    out.append(S("unix-pw-conv-fails", f(), ["auth"], user="oxi_ok", extra=["--conv-fail-after", "0"]))
    out.append(S("unix-use-first-pass", f(auth="nodelay use_first_pass"), ["auth"], user="oxi_ok", answers=PW))
    out.append(S("unix-try-first-pass", f(auth="nodelay try_first_pass"), ["auth"], user="oxi_ok", answers=PW))
    out.append(S("unix-likeauth-ok", f(auth="nodelay likeauth"), ["auth", "setcred", "setcred"], user="oxi_ok", answers=PW))
    out.append(S("unix-likeauth-fail", f(auth="nodelay likeauth"), ["auth", "setcred", "setcred"], user="oxi_ok", answers="x"))
    out.append(S("unix-no-likeauth-fail", f(), ["auth", "setcred"], user="oxi_ok", answers="x"))
    out.append(S("unix-disallow-null", f(auth="nodelay nullok"), ["auth:1"], user="oxi_null"))
    out.append(S("unix-empty-pw-nonnull", f(), ["auth"], user="oxi_ok"))
    out.append(S("unix-bad-username", f(), ["auth"], user="+oxi_ok", answers=PW))
    out.append(S("unix-dash-username", f(), ["auth"], user="-oxi_ok", answers=PW))
    out.append(S("unix-long-password", f(), ["auth"], user="oxi_ok", answers="x" * 600))
    out.append(S("unix-no-pass-expiry", f(acct="no_pass_expiry"), ["acct"], user="oxi_aged"))
    out.append(S("unix-no-pass-expiry-authed", f(acct="no_pass_expiry"), ["auth", "acct"], user="oxi_aged", answers=PW))
    out.append(S("unix-broken-shadow", f(acct="broken_shadow"), ["acct"], user="oxi_noshadow"))
    out.append(S("unix-session-nouser", f(), ["open", "close"], user="-"))
    out.append(S("unix-acct-nouser", f(), ["acct"], user="-"))
    out.append(S("unix-two-modules-share-pw", {
        "svc": "auth sufficient pam_unix.so nodelay\nauth required pam_unix.so nodelay use_first_pass\n", "other": DENY_OTHER},
        ["auth"], user="oxi_ok", answers="wrong"))
    out.append(S("unix-quiet-session", f(sess="quiet"), ["open", "close"], user="oxi_ok"))
    return out


def password_scenarios(flavor):
    """Changing passwords, and everything else that depends on who the
    caller really is. `--ruid N` makes the driver what a setuid-root
    program is: real uid N, effective uid 0. pam_unix asks such a caller
    for the current password and does not ask real-uid 0."""
    S = Scenario
    out = []
    new = "tr0ub4dor and 3"
    uid = {name: 61000 + i for i, (name, _, _) in enumerate(system_users())}

    def files(args=""):
        return {"svc": "auth required pam_unix.so nodelay\naccount required pam_unix.so\n"
                       f"password required pam_unix.so {args}\n", "other": DENY_OTHER}

    def case(name, ops, answers, user="oxi_ok", ruid="oxi_ok", args="", extra=None):
        who = ["--ruid", str(uid[ruid])] if ruid else []
        out.append(S("pw-" + name, files(args), ops, user=user, answers=answers, extra=who + (extra or []), reset=True))

    for scheme in ("sha512", "yescrypt", "sha256", "md5", "blowfish", ""):
        tag = scheme or "default"
        case(f"user-{tag}", ["chauthtok", "auth", "acct"], f"{PW},{new},{new},{new}", args=scheme)
        case(f"root-{tag}", ["chauthtok", "auth", "acct"], f"{new},{new},{new}", ruid=None, args=scheme)
    case("old-password-wrong", ["chauthtok", "auth"], f"nope,{PW}", args="sha512")
    case("old-password-then-old-still-works", ["chauthtok", "auth"], f"nope,{new},{new},{PW}", args="sha512")
    case("retype-differs", ["chauthtok", "auth"], f"{PW},{new},something else,{PW}", args="sha512")
    case("too-short", ["chauthtok", "auth"], f"{PW},abc,abc,{PW}", args="sha512")
    case("unchanged", ["chauthtok", "auth"], f"{PW},{PW},{PW},{PW}", args="sha512")
    case("minlen", ["chauthtok", "auth"], f"{PW},eightch8,eightch8,{PW}", args="sha512 minlen=12")
    case("too-young", ["chauthtok"], f"{PW},{new},{new}", user="oxi_young", ruid="oxi_young", args="sha512")
    case("too-young-root", ["chauthtok", "auth"], f"{new},{new},{new}", user="oxi_young", ruid=None, args="sha512")
    case("forced", ["auth", "acct", "chauthtok:0x20", "acct", "auth"], f"{PW},{PW},{new},{new},{new}",
         user="oxi_forced", ruid="oxi_forced", args="sha512")
    case("not-expired-only", ["chauthtok:0x20", "auth"], f"{PW},{new},{new},{PW}", args="sha512")
    case("someone-elses", ["chauthtok", "auth"], f"{PW},{new},{new},{new}", ruid="oxi_yes", args="sha512")
    case("locked-account", ["chauthtok"], f"{PW},{new},{new}", user="oxi_locked", ruid="oxi_locked", args="sha512")
    case("unknown-user", ["chauthtok"], f"{PW},{new},{new}", user="oxi_nobody_here", args="sha512")
    case("no-user", ["chauthtok"], f"oxi_ok,{PW},{new},{new}", user="-", args="sha512")
    case("use-authtok-without-one", ["chauthtok"], f"{PW}", args="sha512 use_authtok")
    case("try-first-pass", ["chauthtok", "auth"], f"{PW},{new},{new},{new}", args="sha512 try_first_pass")
    case("conversation-fails", ["chauthtok", "auth"], f"{PW}", args="sha512", extra=["--conv-fail-after", "0"])
    case("conversation-fails-later", ["chauthtok"], f"{PW},{new}", args="sha512", extra=["--conv-fail-after", "2"])
    case("remember", ["chauthtok", "auth"], f"{PW},{new},{new},{new}", args="sha512 remember=2")
    case("nullok-from-empty", ["chauthtok", "auth"], f"{new},{new},{new}", user="oxi_null", ruid="oxi_null", args="sha512 nullok")

    # Options: what is taken, what is refused and in which words.
    for n, args in enumerate([
        "sha512 rounds=1234", "sha512 rounds=50", "sha512 rounds=20000000", "sha512 rounds=5000",
        "sha512 rounds=x", "sha512 rounds=-1", "yescrypt rounds=3", "yescrypt rounds=1", "yescrypt rounds=4x",
        "blowfish rounds=4", "blowfish rounds=2", "blowfish", "yescrypt sha512", "sha512 minlen=x", "sha512 minlen=-3",
        "sha512 remember=x", "sha512 remember=-1", "sha512 remember=-2", "sha512 debug", "sha512 audit", "sha512 shadow",
        "sha512 nosuchoption", "sha512abc nullokay", "sha512 use_first_pass", "sha512 obscure", "sha512 nullresetok",
        "gost_yescrypt", "sha512 nis", "sha512 authtok_type=UNIX"]):
        if "rounds=20000000" in args:
            continue  # ten million rounds take a while; the unit tests cover the limit
        case(f"option-{args.replace(' ', '-')}", ["chauthtok", "auth"], f"{PW},{new},{new},{new}", args=args)
    auth_opts = {"svc": "auth required pam_unix.so nodelay remember=2 minlen=3 rounds=5 sha512 yescryptic wrong\n"
                        "account required pam_unix.so remember=2\nsession required pam_unix.so minlen=1\n",
                 "other": DENY_OTHER}
    out.append(S("pw-options-elsewhere", auth_opts, ["auth", "setcred", "acct", "open", "close"], user="oxi_ok", answers=PW))
    for user in ("oxi_null", "oxi_nullforced", "oxi_forced"):
        out.append(S(f"unix-nullresetok-{user}", {"svc": "auth required pam_unix.so nodelay nullresetok\n"
                                                         "account required pam_unix.so\n", "other": DENY_OTHER},
                     ["auth", "acct"], user=user))
    # Which file the hash goes to.
    case("plain", ["chauthtok", "auth", "acct"], f"{PW},{new},{new},{new}", user="oxi_plain", ruid="oxi_plain", args="sha512")
    case("plain-to-shadow", ["chauthtok", "auth", "acct"], f"{PW},{new},{new},{new}", user="oxi_plain", ruid="oxi_plain",
         args="sha512 shadow")
    case("no-shadow-entry", ["chauthtok"], f"{PW},{new},{new}", user="oxi_noshadow", ruid="oxi_noshadow", args="sha512")
    case("no-shadow-entry-root", ["chauthtok", "auth", "acct"], f"{new},{new},{new}", user="oxi_noshadow", ruid=None,
         args="sha512")
    case("empty-fields", ["chauthtok", "auth", "acct"], f"{PW},{new},{new},{new}", user="oxi_nolast", ruid="oxi_nolast",
         args="sha512")
    # Conversations.
    case("silent", ["chauthtok:0x8000", "auth"], f"{PW},{new},{new},{new}", args="sha512")
    case("silent-refused", ["chauthtok:0x8000", "auth"], f"{PW},{PW},{PW},{PW}", args="sha512")
    case("three-bad-ones", ["chauthtok", "auth"], ",".join([PW] * 8), args="sha512 debug")
    case("second-one-good", ["chauthtok", "auth"], f"{PW},{PW},{PW},{new},{new},{new}", args="sha512")
    case("empty-new", ["chauthtok", "auth"], f"{PW},,,{new},{new},{new}", args="sha512")
    case("root-empty-new", ["chauthtok", "auth"], f",,{new},{new},{new}", ruid=None, args="sha512")
    case("twice", ["chauthtok", "chauthtok", "auth"], f"{PW},{new},{new},{new}2,{new}2,{new}2", args="sha512")
    case("root-expired-only", ["chauthtok:0x20", "auth"], f"{PW},{new},{new},{new}", ruid=None, args="sha512")
    case("aged", ["auth", "acct", "chauthtok:0x20", "acct"], f"{PW},{PW},{new},{new}", user="oxi_aged", ruid="oxi_aged",
         args="sha512")
    case("inactive", ["chauthtok"], f"{PW},{new},{new}", user="oxi_inact", ruid="oxi_inact", args="sha512")
    case("expired-account", ["chauthtok"], f"{PW},{new},{new}", user="oxi_expired", ruid="oxi_expired", args="sha512")
    case("future", ["chauthtok", "auth"], f"{PW},{new},{new},{new}", user="oxi_future", ruid="oxi_future", args="sha512")
    case("md5-user", ["chauthtok", "auth"], f"{PW},{new},{new},{new}", user="oxi_md5", ruid="oxi_md5", args="sha512")
    case("long-new", ["chauthtok", "auth"], f"{PW}," + ",".join(["y" * 500] * 3), args="yescrypt")
    case("bad-name", ["chauthtok"], f"{PW}", user="+oxi_ok", args="sha512")
    # Old passwords.
    r = "sha512 remember=2"
    case("remember-again", ["chauthtok", "chauthtok", "auth"], f"{PW},{new},{new},{PW},{PW},{new}", args=r)
    case("remember-many", ["chauthtok"] * 4 + ["auth"],
         f"{PW},{new},{new},{new}2,{new}2,{new}3,{new}3,{new}4,{new}4,{new}4", args=r)
    case("remember-zero", ["chauthtok", "auth"], f"{PW},{new},{new},{new}", args="sha512 remember=0")
    case("remember-root", ["chauthtok", "auth"], f"{new},{new},{new}", ruid=None, args=r)
    # What login.defs says.
    if BOXED:
        for n, defs in enumerate([
            "", "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 4\n", "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MAX_ROUNDS 2000\n",
            "ENCRYPT_METHOD NONSENSE\n", "ENCRYPT_METHOD\tblowfish # really\n", "encrypt_method = SHA512\n",
            "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR x\n", "ENCRYPT_METHOD MD5\n",
            "SHA_CRYPT_MAX_ROUNDS 1500\n#ENCRYPT_METHOD MD5\nENCRYPT_METHOD SHA512\nENCRYPT_METHOD MD5\n"]):
            if n in (0, 3) and flavor == "debian":
                continue  # makes a DES hash; oxipam does not (see unix.rs)
            case(f"login-defs-{n}", ["chauthtok", "auth"], f"{PW},{new},{new},{new}")
            out[-1].etc = {"/etc/login.defs": defs}
        case("login-defs-overruled", ["chauthtok", "auth"], f"{PW},{new},{new},{new}", args="yescrypt")
        out[-1].etc = {"/etc/login.defs": "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MAX_ROUNDS 2000\n"}

    # Who the caller really is, for modules other than pam_unix.
    rootok = {"svc": "auth sufficient pam_rootok.so\nauth required pam_deny.so\n"
                     "account required pam_permit.so\n", "other": DENY_OTHER}
    out.append(S("ruid-rootok-user", rootok, ["auth", "acct"], user="oxi_ok", extra=["--ruid", str(uid["oxi_ok"])]))
    out.append(S("ruid-rootok-root", rootok, ["auth", "acct"], user="oxi_ok"))
    unix = {"svc": "auth required pam_unix.so nodelay\naccount required pam_unix.so\n"
                   "session required pam_unix.so\n", "other": DENY_OTHER}
    out.append(S("ruid-unix-own", unix, ["auth", "acct", "open", "close"], user="oxi_ok", answers=PW,
                 extra=["--ruid", str(uid["oxi_ok"])]))
    out.append(S("ruid-unix-other", unix, ["auth", "acct", "open", "close"], user="oxi_yes", answers=PW,
                 extra=["--ruid", str(uid["oxi_ok"])]))
    return out


def module_scenarios(flavor):
    """Linux-PAM's modules that have no native port, each doing what it is
    there for. They run from their .so in the helper, so this is where it
    shows whether the helper's sandbox leaves them what they need."""
    S = Scenario
    out = []
    PERMIT = "auth required pam_permit.so\naccount required pam_permit.so\n"
    new, newer = "tr0ub4dor and 3", "h0rse battery st"

    def case(name, svc, ops, user="oxi_ok", more=None, **kw):
        out.append(S("mod-" + name, dict({"svc": svc, "other": DENY_OTHER}, **(more or {})), ops, user=user, **kw))

    # pam_env: files only.
    case("env", PERMIT + "session required pam_env.so conffile=@DIR@/env.conf envfile=@DIR@/environment\n",
         ["set:tty=tty3", "open", "getenv:A", "getenv:B", "getenv:C", "getenv:D", "getenv:T"],
         more={"env.conf": "A DEFAULT=one\nB DEFAULT=${A}-two OVERRIDE=@{PAM_USER}\nT DEFAULT=@{PAM_TTY}\n",
               "environment": "C=three\nexport D=\"four\"\n"})
    case("env-delete", PERMIT + "session required pam_env.so conffile=@DIR@/env.conf\n", ["open", "getenv:A"],
         more={"env.conf": "D\nA DEFAULT=one\n"})
    case("env-missing-file", PERMIT + "session required pam_env.so conffile=@DIR@/nope\n", ["open"])

    # Everything the two files can say, and say wrongly. `envlist` prints
    # the whole environment.
    def env(name, conf="", environment=None, args="", ops=("set:tty=tty3", "set:rhost=there", "open", "envlist"), **kw):
        files = {"env.conf": conf}
        a = "conffile=@DIR@/env.conf " + args
        if environment is None:
            a += " readenv=0"
        else:
            files["environment"] = environment
            a += " envfile=@DIR@/environment"
        case("env-" + name, PERMIT + f"auth optional pam_env.so {a}\nsession required pam_env.so {a}\n", list(ops), more=files, **kw)

    env("values", "A DEFAULT=1\nB DEFAULT=\"a b\"\nC DEFAULT=\"\"\nD DEFAULT=\nE\tDEFAULT=x\tOVERRIDE=y\n"
        "F DEFAULT=x OVERRIDE=\nG DEFAULT=\"x\" OVERRIDE=\nH OVERRIDE=z\nI DEFAULT=1 DEFAULT=2\n")
    env("items", "A DEFAULT=@{PAM_USER}\nB DEFAULT=@{PAM_TTY}\nC DEFAULT=@{PAM_RHOST}\nD DEFAULT=@{PAM_RUSER}x\n"
        "E DEFAULT=@{HOME}\nF DEFAULT=@{SHELL}\nG DEFAULT=@{PAM_USER_PROMPT}\nH DEFAULT=@{PAM_SERVICE}\nI DEFAULT=@{}\n")
    env("items-no-such-user", "E DEFAULT=@{HOME}\nA DEFAULT=1\n", user="oxi_nobody_here")
    env("override", "A DEFAULT=1\nB DEFAULT=2 OVERRIDE=${A}\nC DEFAULT=3 OVERRIDE=${NOPE}\nD OVERRIDE=${NOPE}\nE DEFAULT=${NOPE}\n")
    env("escapes", "A DEFAULT=\\\\$x\nB DEFAULT=\\$x\nC DEFAULT=\\@y\nD DEFAULT=a\\bc\nE DEFAULT=$x\nF DEFAULT=a@b\n"
        "G DEFAULT=$\nH DEFAULT=\"x\\\"\nI DEFAULT=\\\\\\\\\n")
    env("unterminated", "A DEFAULT=1\nB DEFAULT=${A\nC DEFAULT=3\n")
    for i, bad in enumerate(["B NOPE=1", "B DEFAULT=\"x", "B DEFAULT=\"x\"y", "B DEFAULT=x ", "=x DEFAULT=1", "B x\ty", "GONE"]):
        env(f"bad-{i}-middle", f"A DEFAULT=1\n{bad}\nC DEFAULT=3\n")
        env(f"bad-{i}-last", f"A DEFAULT=1\n{bad}\n")
    env("lines", "# comment\n\n   \n  A DEFAULT=1 # more\nB \\\n  DEFAULT=2\nC DEFAULT=\"x\\\ny\"\n\tD DEFAULT=4\n#E \\\nF DEFAULT=6")
    env("ends-in-continuation", "A DEFAULT=1\nB DEFAULT=2\\\n")
    env("blank-continuation", "A DEFAULT=1\n\\\n\nB DEFAULT=2\n")
    env("long", "A DEFAULT=" + "x" * 5000 + "\nB DEFAULT=2\n")
    env("latin1", "A DEFAULT=caf\u00e9\n")
    env("debug", "A DEFAULT=1\nB\nA\n", "C=1\nNOPE\nC\n", args="debug")
    env("setcred", "A DEFAULT=1\n", ops=("auth", "setcred", "envlist"))
    env("twice", "A DEFAULT=${A}x\n", ops=("setcred", "open", "envlist"))
    env("file", "", "A=1\nexport B=2\n  C=3\nD=\"4 4\"\nE='5'\nF=\"6\nG=7\"\nH=8 # x\nI=\nJ=a=b\nK=\"\"\nL='a\"b'\nM=\"x\" \n")
    env("file-bad", "", "A=1\n=2\nB-C=3\nD E=4\nF\nA\nG=7\n export =1\nH=\\\n8\n")
    env("file-missing", "", None, args="readenv=1 envfile=@DIR@/nope", ops=("open", "envlist"))
    env("options", "A DEFAULT=1\n", "B=2\n", args="conffile= envfile= user_envfile= nonsense readenv=x")
    env("readenv-numbers", "A DEFAULT=1\n", "B=2\n", args="readenv=0 readenv=2abc")
    case("env-directory", PERMIT + "session required pam_env.so conffile=@DIR@ readenv=0\n", ["open"])
    case("env-elsewhere", "account required pam_env.so\npassword required pam_env.so\nauth required pam_env.so\n"
         "session required pam_permit.so\n", ["acct", "chauthtok", "auth"])
    case("env-close", PERMIT + "session required pam_env.so conffile=@DIR@/nope\n", ["close"])
    if BOXED:
        case("env-usual-places", PERMIT + "session required pam_env.so\n", ["open", "envlist"])
        out[-1].etc = {"/etc/environment": "A=1\nPATH=\"/bin:/usr/bin\"\n"}
        case("env-user-file", PERMIT + "session required pam_env.so conffile=@DIR@/env.conf readenv=0 user_readenv=1\n",
             ["open", "envlist"], more={"env.conf": "A DEFAULT=1\n"}, user="oxi_home")

    # pam_keyinit: a keyring for the process itself.
    def keyinit(name, args, ops, more="", **kw):
        case("keyinit-" + name, f"{PERMIT}auth optional pam_keyinit.so {args}\nsession optional pam_keyinit.so {args}\n{more}",
             ops, **kw)

    k = "keyring"
    for args in ("", "force", "revoke", "force revoke"):
        tag = args.replace(" ", "-") or "plain"
        keyinit(tag, args, [k, "open", k, "close", k])
        keyinit(tag + "-both", args, [k, "setcred:2", k, "open", k, "close", k, "setcred:4", k])
        keyinit(tag + "-two-sessions", args, ["open", k, "open", k, "close", k, "close", k])
        keyinit(tag + "-as-the-user", args, [k, "open", k, "fork-parent-exits", "become:61000", k, "close", k])
    keyinit("own-user", "force revoke", [k, "open", k, "close", k], user="root")
    keyinit("no-such-user", "force", [k, "open", k], user="oxi_nobody_here")
    keyinit("setcred-flags", "force revoke", ["setcred:8", k, "setcred:16", k, "setcred:4", k, "setcred:2", k, "setcred:4", k])
    keyinit("listed-twice", "force revoke", [k, "open", k, "close", k], more="session optional pam_keyinit.so force revoke\n")
    keyinit("prompt", "force", ["open", k], user="-", answers="oxi_ok")
    keyinit("auth", "force revoke", [k, "auth", k, "open", k, "close", k])
    keyinit("unknown-option", "force nonsense revoke=1", [k, "open", k, "close", k])
    keyinit("close-only", "force revoke", [k, "close", k])
    keyinit("another-user", "force revoke", ["open", k, "set:user=oxi_home", "open", k, "close", k, "close", k])
    keyinit("force-again", "force", ["open", k, "close", k, "open", k, "close", k])
    keyinit("revoke-again", "force revoke", ["open", k, "close", k, "open", k, "close", k])
    # The module's own return values, not what `optional` makes of them.
    for name, args, ops, user in (("fine", "force revoke", ["auth", "setcred:2", "setcred:8", "setcred:16", "open", "close", "setcred:4", k], "oxi_ok"),
                                  ("plain", "", ["auth", "setcred:2", "open", "close", "setcred:4", k], "oxi_ok"),
                                  ("no-such-user", "force", ["setcred:2", "open", "close", "setcred:4", k], "oxi_nobody_here"),
                                  ("unknown-option", "nonsense", ["setcred:2", "open", "close", k], "oxi_ok")):
        keyinit("required-" + name, args, ops, user=user)
        out[-1].files["svc"] = out[-1].files["svc"].replace("optional", "required")

    keyinit("revoke-then-open", "revoke", ["open", k, "close", k, "open", k, "close", k])
    # Success or "ignore me"? With this control, 0 is success and anything else is not.
    TELL = "[ignore=die success=ok default=bad]"
    for name, types, args, ops, user in (
            ("keyinit-auth", ["auth"], "force revoke", ["auth"], "oxi_ok"),
            ("keyinit-session", ["session"], "force revoke", ["close", "open", "close", "close"], "oxi_ok"),
            ("keyinit-session-plain", ["session"], "", ["open", "close"], "oxi_ok"),
            ("keyinit-session-revoked", ["session"], "revoke", ["open", "close", "open", k, "close"], "oxi_ok"),
            ("keyinit-session-no-user", ["session"], "", ["close", "open"], "oxi_nobody_here"),
            ("loginuid-account", ["account"], "", ["acct"], "oxi_ok"),
            ("loginuid-session", ["session"], "", ["close", "open", "close"], "oxi_ok")):
        mod = "pam_" + name.split("-")[0] + ".so " + args
        case("tell-" + name, "".join(f"{t} {TELL} {mod}\n" for t in types), ops, user=user)

    # Exactly which code the module returns: each code jumps to a pam_debug
    # line of its own, which says its name and ends the walk.
    def returns(module, types, labels=("success", "ignore", "perm_denied", "cred_err", "session_err", "service_err")):
        text = ""
        for t in types:
            key = {"auth": "auth", "session": "open_session", "account": "acct"}[t]
            jumps = " ".join(f"{c}={i + 1}" for i, c in enumerate(labels))
            text += f"{t} [{jumps} default={len(labels) + 1}] {module}\n{t} required pam_deny.so\n"
            for c in (*labels, "abort"):
                more = f" cred={c}" if t == "auth" else f" close_session={c}" if t == "session" else ""
                text += f"{t} [default=die] pam_debug.so {key}={c}{more}\n"
        return text

    keyinit("required-revoke-then-open", "revoke", ["open", "close", "open", k, "close"])
    out[-1].files["svc"] = out[-1].files["svc"].replace("optional", "required")
    # Whose arguments decide whether the keyring is revoked: those of the
    # call that made it, or of the call that ends it.
    def keyinit2(name, auth, session, ops, control="optional", **kw):
        case("keyinit-" + name, f"{PERMIT}auth {control} pam_keyinit.so {auth}\nsession {control} pam_keyinit.so {session}\n",
             ops, **kw)

    both = ["setcred:2", k, "open", k, "close", k, "setcred:4", k]
    keyinit2("revoke-only-in-auth", "force revoke", "force", both)
    keyinit2("revoke-only-in-session", "force", "force revoke", both)
    keyinit2("revoke-only-in-session-made-there", "force", "force revoke", ["open", k, "setcred:4", k, "close", k])
    keyinit2("revoke-only-in-auth-made-in-session", "force revoke", "force", ["open", k, "close", k, "setcred:4", k])
    # Which calls take note of `revoke` and `force`, and for how long.
    keyinit2("revoke-only-in-session-close-alone", "force", "force revoke", ["setcred:2", k, "close", k])
    keyinit2("revoke-seen-by-auth", "force revoke", "force", ["auth", "open", k, "close", k])
    keyinit2("revoke-seen-by-refresh", "force revoke", "force", ["setcred:16", "setcred:8", "open", k, "close", k])
    keyinit2("revoke-seen-by-delete", "force revoke", "force", ["open", "setcred:4", k, "close", k])
    keyinit2("revoke-outlives-keyring", "force revoke", "force", ["setcred:2", "setcred:4", "open", k, "close", k])
    keyinit2("revoke-seen-before-user", "force revoke", "force", ["setcred:2", "set:user=oxi_ok", "open", k, "close", k],
             user="oxi_nobody_here")
    keyinit2("revoke-seen-before-prompt", "force revoke", "force", ["setcred:2", "set:user=oxi_ok", "open", k, "close", k],
             user="-", extra=["--conv-fail-after", "0"])
    keyinit2("force-only-in-auth", "force revoke", "revoke", [k, "setcred:2", k, "setcred:4", k, "open", k])
    keyinit2("force-only-in-auth-not-used", "force", "", [k, "setcred:8", "setcred:4", "open", k])
    keyinit("prompt-fails-counts", "force revoke", ["open", "set:user=oxi_ok", "open", k, "close", k, "close", k],
            user="-", extra=["--conv-fail-after", "0"])
    # Credentials deleted while a session is open.
    keyinit("delete-cred-in-session", "force revoke", ["open", k, "setcred:4", k, "close", k])
    keyinit("delete-cred-in-session-made-by-setcred", "force revoke", ["setcred:2", k, "open", k, "setcred:4", k, "close", k])
    keyinit("delete-cred-then-open", "force revoke", ["open", k, "setcred:4", k, "open", k, "close", k, "close", k])
    # How sessions are counted: a close with none open, an open that fails.
    keyinit("close-first", "force revoke", ["close", "open", k, "close", k])
    keyinit("close-first-two-opens", "force revoke", ["close", "open", "open", k, "close", k, "close", k])
    keyinit("close-twice-first", "force revoke", ["close", "close", "open", k, "close", k])
    keyinit("failed-open-counts", "force revoke", ["open", "set:user=oxi_ok", "open", k, "close", k, "close", k],
            user="oxi_nobody_here")
    keyinit2("failed-set-up-counts", "force revoke", "revoke",
             ["open", "close", "open", "setcred:2", k, "open", k, "close", k, "close", k])
    # The keyring is revoked by someone else before the module gets to it.
    keyinit("revoked-elsewhere", "force revoke", ["open", k, "revoke-keyring", k, "close", k, "open", k, "close", k])
    keyinit("revoked-elsewhere-setcred", "force revoke", ["setcred:2", "revoke-keyring", "setcred:4", k, "setcred:2", k])
    keyinit("revoked-elsewhere-no-revoke", "force", ["open", k, "revoke-keyring", k, "close", k, "open", k])
    keyinit("revoked-elsewhere-required", "force revoke", ["open", "revoke-keyring", "close", "setcred:2", "revoke-keyring", "setcred:4"])
    out[-1].files["svc"] = out[-1].files["svc"].replace("optional", "required")
    # Nobody answers when the module asks who the user is.
    keyinit("prompt-fails", "force", ["open", k, "setcred:2", "close"], user="-", extra=["--conv-fail-after", "0"])
    out[-1].files["svc"] = out[-1].files["svc"].replace("optional", "required")
    keyinit("prompt-empty", "force", ["open", k], user="-")
    for name, ops in (("reinitialize", ["setcred:8"]), ("refresh", ["setcred:16"]), ("establish", ["setcred:2"]),
                      ("delete", ["setcred:4"]), ("no-flags", ["setcred"]), ("silent-refresh", ["setcred:0x8010"]),
                      ("establish-and-delete", ["setcred:6", k]), ("establish-unknown-user", ["setcred:2"]),
                      ("delete-unknown-user", ["setcred:4"]), ("refresh-unknown-user", ["setcred:16"])):
        case("tell-keyinit-setcred-" + name, f"auth {TELL} pam_keyinit.so force revoke\n", ops,
             user="oxi_nobody_here" if "unknown" in name else "oxi_ok")
    # In a process that is not plain root: a set-uid program, one that has
    # given root up, one without the capability to take another id, one in
    # a user namespace. `ids` and `threadstate` show what the module left
    # behind in the thread. They are not asked after a call that revokes:
    # Linux-PAM's module leaves the saved gid at the user's gid there and
    # the kernel has reset the dumpable flag and the parent-death signal,
    # which oxipam does not copy (docs/specs/pam_keyinit.md).
    rk = returns("pam_keyinit.so force revoke", ["auth", "session"])
    seen = ["ids", "threadstate"]
    case("keyinit-ids", rk, [*seen, "open", *seen, k, "setcred:8", *seen, "close", k])
    case("keyinit-ids-setcred", rk, [*seen, "setcred:2", *seen, k, "setcred:4", k])
    case("keyinit-ids-no-revoke", returns("pam_keyinit.so", ["auth", "session"]), [*seen, "open", *seen, k, "close", *seen])
    case("keyinit-ids-root", rk, [*seen, "open", *seen, k], user="root")
    case("keyinit-setuid-program", rk, [*seen, "open", *seen, k, "close", k], extra=["--ruid", "61000"])
    case("keyinit-setuid-program-other-user", rk, ["ids", "open", "ids", k, "close", k], extra=["--ruid", "61017"])
    case("keyinit-no-setuid", rk, ["drop-cap:7", "open", "ids", k, "setcred:2", "close"])
    case("keyinit-no-setgid", rk, ["drop-cap:6", "open", "ids", k, "setcred:2", "close"])
    case("keyinit-no-setuid-root", rk, ["drop-cap:7", "drop-cap:6", "open", "ids", k], user="root")
    mapped = "0-0-1,61000-61000-1,61017-61017-1"
    case("keyinit-user-namespace", rk, [f"userns:{mapped}", "open", "ids", k, "close", k])
    case("keyinit-user-namespace-unmapped", rk, ["userns:0-0-1", "open", "ids", k, "setcred:2"])
    case("keyinit-no-proc", rk, ["no-proc", "open", "ids", k, "close", k])
    keyinit("dropped-root-delete", "force revoke", ["setcred:2", k, "become:61000", "setcred:4", k])
    keyinit("dropped-root-establish", "force revoke", [k, "become:61000", "setcred:2", k, "setcred:4", k])
    keyinit("dropped-root-establish-first", "force revoke", ["become:61000", "setcred:2", k, "setcred:4", k])
    case("keyinit-dropped-root-returns", rk, ["become:61000", "setcred:2", "setcred:4", "setcred:4", "setcred:8"])
    case("keyinit-returns", returns("pam_keyinit.so force revoke", ["auth", "session"]),
         ["setcred:4", "setcred:8", "setcred:16", "setcred:2", "setcred:8", "setcred:4", "setcred:4", "setcred:2",
          "revoke-keyring", "setcred:4", "open", "close", "close", "open", "revoke-keyring", "close", "auth"])
    case("keyinit-returns-no-revoke", returns("pam_keyinit.so force", ["auth", "session"]),
         ["setcred:2", "setcred:4", "open", "close"])
    case("keyinit-returns-no-such-user", returns("pam_keyinit.so force revoke", ["auth", "session"]),
         ["setcred:4", "setcred:8", "setcred:2", "close", "open"], user="oxi_nobody_here")
    case("keyinit-returns-revoked", returns("pam_keyinit.so revoke", ["auth", "session"]),
         ["open", "close", "open", "setcred:2"])
    case("tell-keyinit-close-revoked-elsewhere", f"session {TELL} pam_keyinit.so force revoke\n",
         ["open", "revoke-keyring", "close"])
    case("tell-keyinit-delete-revoked-elsewhere", f"auth {TELL} pam_keyinit.so force revoke\n",
         ["setcred:2", "revoke-keyring", "setcred:4"])

    # pam_loginuid: the audit login uid of the process itself.
    def loginuid(name, args, ops, **kw):
        case("loginuid-" + name, f"{PERMIT}account optional pam_loginuid.so {args}\nsession optional pam_loginuid.so {args}\n",
             ops, **kw)

    lu = "loginuid"
    loginuid("open", "", [lu, "open", lu, "close", lu])
    loginuid("root", "", [lu, "open", lu], user="root")
    loginuid("twice", "", ["open", lu, "open", lu, "close", "close", lu])
    loginuid("account", "", [lu, "acct", lu])
    loginuid("account-then-open", "", ["acct", lu, "open", lu])
    loginuid("no-such-user", "", [lu, "open", lu, "acct", lu], user="oxi_nobody_here")
    loginuid("prompt", "", ["open", lu], user="-", answers="oxi_ok")
    loginuid("require-auditd", "require_auditd", [lu, "open", lu, "acct", lu])
    loginuid("unknown-option", "nonsense debug", [lu, "open", lu])
    loginuid("another-user", "", ["open", lu, "set:user=oxi_home", "open", lu, "acct", lu, "set:user=root", "acct", lu])
    loginuid("close-only", "", ["close", lu])
    # Writing the login uid starts a new audit session, also when the
    # value stays the same.
    au = "auditsession"
    loginuid("audit-session", "", [au, "open", au, "open", au, "acct", au, "set:user=oxi_home", "open", au, "close", au])
    loginuid("audit-session-auditd", "require_auditd", [au, "open", au, "open", au])
    loginuid("require-auditd-no-such-user", "require_auditd", [lu, "open", lu, "acct"], user="oxi_nobody_here")
    loginuid("prompt-fails", "", ["open", lu, "acct", "close"], user="-", extra=["--conv-fail-after", "0"])
    out[-1].files["svc"] = out[-1].files["svc"].replace("optional", "required")
    loginuid("prompt-empty", "", ["open", lu], user="-")
    # Where the login uid cannot be written, or the kernel cannot be asked
    # about an audit daemon: root without CAP_AUDIT_CONTROL (30), a process
    # that gave root up, user namespaces with these ids mapped, with none
    # of the user's mapped and with every id mapped to itself, no
    # /proc/self/loginuid, and a kernel that has no audit socket to give
    # (the three errors that say so). Each with and without
    # `require_auditd`.
    for tag, args in (("", ""), ("-auditd", " require_auditd")):
        rl = returns("pam_loginuid.so" + args, ["account", "session"])
        change = ["set:user=oxi_home", "acct", lu]
        case("loginuid-fixed-change" + tag, rl, ["drop-cap:30", "open", lu, *change])
        case("loginuid-fixed-same" + tag, rl, ["drop-cap:30", "open", lu, "acct", lu])
        case("loginuid-dropped-root" + tag, rl, ["become:61000", "acct", lu])
        case("loginuid-dropped-root-same" + tag, rl, ["open", "become:61000", "acct", lu])
        case("loginuid-user-namespace" + tag, rl, [f"userns:{mapped}", lu, "acct", lu])
        case("loginuid-user-namespace-change" + tag, rl, ["open", lu, f"userns:{mapped}", *change])
        case("loginuid-user-namespace-same" + tag, rl, ["open", lu, f"userns:{mapped}", "acct", lu])
        case("loginuid-user-namespace-identity" + tag, rl, ["open", lu, "userns:0-0-4294967295", *change])
        case("loginuid-user-namespace-unmapped" + tag, rl, ["userns:0-0-1", lu, "acct", lu])
        case("loginuid-user-namespace-dropped-root" + tag, rl, ["open", f"userns:{mapped}", "become:61017", *change])
        case("loginuid-user-namespace-no-proc" + tag, rl, [f"userns:{mapped}", "no-proc", "acct"])
        case("loginuid-no-proc" + tag, rl, ["no-proc", "acct", lu])
        for e in (93, 22, 97):
            case(f"loginuid-no-audit-{e}" + tag, rl, [f"no-audit:{e}", "acct", lu])
            case(f"loginuid-no-audit-{e}-no-proc" + tag, rl, [f"no-audit:{e}", "no-proc", "acct", lu])
    case("loginuid-returns", returns("pam_loginuid.so", ["account", "session"]), ["acct", "open", "close"])
    case("loginuid-returns-auditd", returns("pam_loginuid.so require_auditd", ["account", "session"]), ["acct", "open", "close"])
    case("loginuid-returns-no-such-user", returns("pam_loginuid.so require_auditd", ["account", "session"]),
         ["acct", "open", "close"], user="oxi_nobody_here")
    for name, types, args, ops, user in (
            ("loginuid-auditd", ["session"], "require_auditd", ["open", "close"], "oxi_ok"),
            ("loginuid-close-no-such-user", ["session"], "", ["close"], "oxi_nobody_here"),
            ("loginuid-account-no-such-user", ["account"], "", ["acct"], "oxi_nobody_here")):
        case("tell-" + name, "".join(f"{t} {TELL} pam_loginuid.so {args}\n" for t in types), ops, user=user)
    # The module's own return values, not what `optional` makes of them.
    for name, args, ops, user in (("no-such-user", "", [lu, "open", lu, "acct", "close"], "oxi_nobody_here"),
                                  ("require-auditd", "require_auditd", ["open", lu, "close", "acct"], "oxi_ok"),
                                  ("fine", "", ["acct", "open", "close", lu], "oxi_ok")):
        loginuid("required-" + name, args, ops, user=user)
        out[-1].files["svc"] = out[-1].files["svc"].replace("optional", "required")

    # pam_faillock: counts failures in a file per user.
    lock = lambda d: (f"auth required pam_faillock.so preauth deny=3 {d}\nauth sufficient pam_unix.so nodelay\n"
                      f"auth [default=die] pam_faillock.so authfail deny=3 {d}\n"
                      f"account required pam_faillock.so {d}\naccount required pam_permit.so\n")
    case("faillock-lock", lock("dir=@DIR@/state"), ["auth"] * 5, answers=f"no,no,no,no,{PW}", state=["@DIR@/state"])
    case("faillock-ok", lock("dir=@DIR@/state"), ["auth", "auth", "acct"], answers=f"no,{PW}", state=["@DIR@/state"])
    case("faillock-conf", lock("conf=@DIR@/faillock.conf"), ["auth"] * 4, answers="no,no,no,no",
         more={"faillock.conf": "# where\ndir = @DIR@/state\naudit\n"}, state=["@DIR@/state"])
    if BOXED:
        # In its usual place, which it has to make itself.
        case("faillock-default-dir", lock(""), ["auth", "auth"], answers="no,no", state=["-/run/faillock"])

    # pam_pwhistory: refuses old passwords; with pam_unix changing them.
    hist = ("password requisite pam_pwhistory.so remember=3 file=@DIR@/state/opasswd enforce_for_root\n"
            "password required pam_unix.so sha512 use_authtok\nauth required pam_unix.so nodelay\n")
    case("pwhistory", hist, ["chauthtok", "auth", "chauthtok", "auth"],
         answers=f"{new},{new},{new},{newer},{newer},{newer}", state=["@DIR@/state"], reset=True)
    if BOXED:
        case("pwhistory-default-file", hist.replace(" file=@DIR@/state/opasswd", ""), ["chauthtok", "auth"],
             answers=f"{new},{new},{new}", reset=True)

    # pam_access: users, groups, terminals, addresses, a name to resolve.
    access = PERMIT + "account required pam_access.so accessfile=@DIR@/access.conf nodefgroup\n"
    rules = "+:oxi_ok:tty1 localhost 10.0.0.0/8\n+:(oxi_grp):LOCAL\n-:ALL:ALL\n"
    for name, user, ops in [("tty", "oxi_ok", ["set:tty=tty1"]), ("other-tty", "oxi_ok", ["set:tty=tty2"]),
                            ("group", "oxi_yes", ["set:tty=tty2"]), ("net", "oxi_ok", ["set:rhost=10.1.2.3"]),
                            ("other-net", "oxi_ok", ["set:rhost=192.0.2.1"]),
                            ("name", "oxi_ok", ["set:rhost=127.0.0.1"])]:
        case("access-" + name, access, ops + ["acct"], user=user, more={"access.conf": rules})

    # Conditions.
    for name, cond in [("uid", "uid >= 1000"), ("uid-not", "uid < 1000"), ("group", "user ingroup oxi_grp"),
                       ("user", "user in oxi_yes:oxi_ok"), ("shell", "shell = /bin/sh"), ("glob", "user =~ oxi_*"),
                       ("netgroup", "user innetgr nobody_has_this")]:
        case("succeed-if-" + name, f"auth required pam_succeed_if.so {cond}\n", ["auth"])
    for sense in ("allow", "deny"):
        case("listfile-" + sense, f"auth required pam_listfile.so item=user sense={sense} file=@DIR@/users onerr=fail\n",
             ["auth"], more={"users": "oxi_yes\noxi_ok\n"})
    case("time", PERMIT + "account required pam_time.so conffile=@DIR@/time.conf\n", ["set:tty=tty1", "acct"],
         more={"time.conf": "svc;tty*;oxi_ok;!Al0000-2400\n"})
    for name, group in [("in", "oxi_grp"), ("out", "oxi_grp2")]:
        case("wheel-" + name, f"auth required pam_wheel.so use_uid debug group={group}\n", ["auth"], extra=["--ruid", "61000"])
    case("usertype", "auth required pam_usertype.so isregular\n", ["auth"])
    case("usertype-sys", "auth required pam_usertype.so issystem\n", ["auth"])
    case("rhosts", "auth required pam_rhosts.so\n", ["set:rhost=127.0.0.1", "set:ruser=oxi_ok", "auth"])
    case("ftp", "auth required pam_ftp.so\n", ["auth"], user="ftp", answers="me@example.org")
    case("stress", "auth required pam_stress.so\n", ["auth"], answers="x")

    # Showing things.
    case("motd", PERMIT + "session optional pam_motd.so motd=@DIR@/motd motd_dir=@DIR@/motd.d\n", ["open"],
         more={"motd": "Welcome.\nTo here.\n"})
    case("issue", "auth required pam_issue.so issue=@DIR@/issue\nauth required pam_permit.so\n", ["auth"], user="-",
         answers="oxi_ok", more={"issue": "This is \\s, release \\r.\n"})
    case("mail", PERMIT + "session optional pam_mail.so standard dir=@DIR@\n", ["open", "getenv:MAIL"],
         more={"oxi_ok": "From x\n"})
    case("mail-none", PERMIT + "session optional pam_mail.so dir=@DIR@/none empty\n", ["open", "getenv:MAIL"])

    # pam_timestamp: remembers a success in a file.
    stamp = ("auth sufficient pam_timestamp.so timestampdir=@DIR@/state\nauth required pam_unix.so nodelay\n"
             "account required pam_permit.so\nsession optional pam_timestamp.so timestampdir=@DIR@/state\n")
    case("timestamp", stamp, ["set:tty=tty7", "set:ruser=oxi_ok", "auth", "open", "auth"], user="oxi_yes",
         answers=f"{PW},wrong", state=["@DIR@/state"])
    if BOXED:
        case("timestamp-default-dir", stamp.replace(" timestampdir=@DIR@/state", ""),
             ["set:tty=tty7", "set:ruser=oxi_ok", "auth", "open", "auth"], user="oxi_yes", answers=f"{PW},wrong",
             state=["-/run/pam_timestamp"])
        case("lastlog", PERMIT + "session required pam_lastlog.so showfailed\n", ["set:tty=tty1", "open", "close"],
             state=["/var/log"])

    # pam_exec: runs what the administrator chose.
    case("exec", PERMIT + "session required pam_exec.so stdout @DIR@/hook.sh hello\n", ["set:tty=tty1", "open", "close"],
         more={"hook.sh": "#!/bin/sh\necho $1 $PAM_USER $PAM_TYPE $PAM_TTY; echo $PAM_TYPE >> @DIR@/state/ran\n"},
         state=["@DIR@/state"])
    case("exec-fails", PERMIT + "session required pam_exec.so /bin/false\n", ["open"])
    case("exec-token", "auth required pam_unix.so nodelay\nauth required pam_exec.so expose_authtok stdout @DIR@/tok.sh\n",
         ["auth"], answers=PW, more={"tok.sh": "#!/bin/sh\ntr -d '\\0' | wc -c\n"})

    # pam_xauth hands an X cookie from the caller to the user; a script
    # plays xauth. The new file goes to the user's home.
    if BOXED:
        case("xauth-cookie", PERMIT + "session required pam_xauth.so xauthpath=@DIR@/xauth\n",
             ["open", "getenv:DISPLAY", "close"], user="oxi_home2", extra=["--ruid", "61017"],
             env={"DISPLAY": ":0.0", "XAUTHORITY": "@DIR@/cookies"}, state=["=oxi_home:/run/oxi-home", "=oxi_home2:/run/oxi-home2"],
             more={"cookies": "0100 cookie\n",
                   "xauth": "#!/bin/sh\n# -f FILE (nlist DISPLAY | nmerge -)\nif [ $3 = nlist ]; then cat $2; else cat > $2; "
                            "cp $2 /run/oxi-home2/copy; fi\n"})

    # What some distributions stack together.
    case("fedora-like",
         "auth required pam_env.so conffile=@DIR@/env.conf\n" + lock("dir=@DIR@/state")
         + "session optional pam_motd.so motd=@DIR@/motd\nsession required pam_unix.so\n",
         ["auth", "acct", "setcred", "open", "close"], answers=PW,
         more={"env.conf": "A DEFAULT=one\n", "motd": "hi\n"}, state=["@DIR@/state"])
    return out


def limits_scenarios():
    """pam_limits acts on the calling process, so the driver prints its own
    limits after the session opens. `@DIR@` is the scenario's directory."""
    S = Scenario
    out = []
    n = [0]

    def case(conf, user="oxi_ok", args="", ops=("open", "limits", "close"), name=None):
        n[0] += 1
        files = {"svc": f"session required pam_limits.so conf=@DIR@/limits.conf {args}\n", "other": DENY_OTHER,
                 "limits.conf": conf}
        out.append(S(name or f"limits-{n[0]:02d}", files, list(ops), user=user))

    case("oxi_ok soft nofile 4242\noxi_ok hard nofile 8192\n")
    case("* soft core 0\n* hard rss 10000\n@oxi_grp hard nproc 20\n@oxi_grp soft nproc 10\n")
    case("* hard nofile 1000\noxi_ok hard nofile 2000\n@oxi_grp hard nofile 3000\n")
    case("@oxi_grp hard nofile 3000\noxi_ok hard nofile 2000\n* hard nofile 1000\n")
    case("* hard nofile 1000\n@oxi_grp hard nofile 3000\n", user="oxi_yes")
    case("@oxi_grp2 hard nofile 3000\n* hard nofile 1000\n@oxi_grp2 soft nofile 30\n", user="oxi_yes")
    case("@oxi_grp2 hard nofile 3000\n")  # not a member
    case("@oxi_ok hard nofile 3100\n")    # primary group
    case("oxi_ok - nofile 5000\n")
    case("oxi_ok - nofile unlimited\n")
    case("oxi_ok - nofile infinity\noxi_ok - core -1\noxi_ok - stack -\n")
    case("oxi_ok - core unlimited\noxi_ok - cpu 10\noxi_ok - as 100000\noxi_ok - fsize 12\n")
    case("oxi_ok - data 7\noxi_ok - memlock 9\noxi_ok - locks 11\noxi_ok - sigpending 13\n"
         "oxi_ok - msgqueue 15\noxi_ok - rtprio 17\noxi_ok - rttime 19\noxi_ok - nproc 21\n")
    case("oxi_ok hard nofile 99999999999\n")
    case("oxi_ok - cpu 99999999999999999999999\noxi_ok - fsize 18014398509481984\n")
    case("oxi_ok - priority 5\n")
    case("oxi_ok - priority -5\n")
    case("oxi_ok - nice -5\n")
    case("oxi_ok soft nice 19\noxi_ok hard nice -40\n")
    case("oxi_ok hard nice 99\noxi_ok - priority x\n")
    case("61000:61001 hard nofile 777\n")
    case("61001:61002 hard nofile 777\n")
    case("61000: soft nofile 600\n")
    case("61001: soft nofile 600\n")
    case(":61000 hard nofile 555\n")
    case(":61001 hard nofile 555\n")
    case("@61000:61005 hard nofile 444\n")
    case("@61001:61005 hard nofile 444\n")
    case("@61000: hard nofile 443\n")
    case("@:61500 hard nofile 442\n")
    case("@:61501 hard nofile 441\n")
    case("x:5 hard nofile 9\n:\n5:x hard nofile 9\n5: hard nofile 9\n")
    case("oxi_ok -\n* hard nofile 100\n")
    case("* hard nofile 100\noxi_ok -\n* soft nofile 10\n")
    case("@oxi_grp -\n* hard nofile 100\n")
    case("@oxi_grp2 -\n* hard nofile 100\n")
    case("61000: -\n* hard nofile 100\n")
    case("* -\n* hard nofile 100\n")
    case("@61000:61001 -\n* hard nofile 100\n")
    case("oxi_ok hard nofile\noxi_ok bogus nofile 5\noxi_ok hard bogus 5\noxi_ok hard nofile abc\n"
         "# a comment\n   \n\t oxi_ok\tSOFT\tNOFILE\t 99 \t\nOXI_OK hard nofile 77\noxi_ok hard nofile 88 # trailing\n")
    case("oxi_ok soft nofile 9000\noxi_ok hard nofile 100\n")
    case("oxi_ok hard nofile 100 200\noxi_ok soft core 5 x\n")
    case("oxi_ok - maxlogins 0\n")
    case("oxi_ok - maxlogins 3\n")
    case("oxi_ok - maxlogins 1\n")
    case("oxi_ok - maxlogins 3\n", args="utmp_early")
    case("oxi_ok - maxlogins x\noxi_ok bogus maxlogins 0\n")
    case("* - maxsyslogins 0\n")
    case("* - maxsyslogins 50\n")
    case("% - maxlogins 0\n")
    case("% - maxlogins 40\n% hard nofile 9\n% - maxsyslogins 0\n")
    case("%oxi_grp - maxlogins 2\n")
    case("%oxi_grp2 - maxlogins 0\n")
    case("%:61500 - maxlogins 0\n%61500: - maxlogins 0\n")
    case("* - maxlogins 0\n", user="root")
    case("* hard nofile 123\n", user="root")
    case("oxi_ok - nonewprivs 1\n", ops=("open", "procstate", "close"))
    case("oxi_ok - nonewprivs 0\noxi_ok - nonewprivs 2\n", ops=("open", "procstate", "close"))
    case("* hard nofile 321\n", args="set_all")
    case("* hard nofile 321\n", args="debug bogus_option noaudit")
    case("* hard nofile 321\n", user="oxi_nobody_here")
    case("* hard nofile 321\n", user="-")
    case("* hard nofile 321\n", ops=("open", "limits", "open", "limits", "close", "limits"))
    out.append(S("limits-missing-conf", {"svc": "session required pam_limits.so conf=/nonexistent/limits.conf\n",
                                         "other": DENY_OTHER}, ["open", "limits"], user="oxi_ok"))
    out.append(S("limits-default-conf", {"svc": "session required pam_limits.so\n", "other": DENY_OTHER},
                 ["open", "limits", "close"], user="oxi_ok"))
    return out


def rand_actions(rng):
    acts = ["ignore", "ok", "done", "bad", "die", "reset", "1", "2", "3"]
    keys = rng.sample(CODES + ["default"], rng.randint(1, 4))
    return "[" + " ".join(f"{k}={rng.choice(acts)}" for k in keys) + "]"


def rand_code(rng):
    r = rng.random()
    if r < 0.45:
        return "success"
    if r < 0.60:
        return "ignore"
    if r < 0.70:
        return rng.choice(["auth_err", "perm_denied", "user_unknown"])
    if r < 0.75:
        return "new_authtok_reqd"
    return rng.choice([c for c in CODES if c not in ("incomplete", "conv_again")])


def rand_line(rng, ty, files, depth, allow_include=True):
    r = rng.random()
    if allow_include and depth < 3 and r < 0.12:
        name = f"inc{len(files)}"
        files[name] = ""  # reserve the name before recursing
        files[name] = rand_file(rng, files, depth + 1)
        return f"{ty} {rng.choice(['include', 'substack'])} {name}\n"
    ctl = rng.choice(["required", "required", "requisite", "sufficient", "optional", rand_actions(rng), rand_actions(rng)])
    m = rng.random()
    if m < 0.75:
        mod = dbg(auth=rand_code(rng), cred=rand_code(rng), acct=rand_code(rng), open_session=rand_code(rng),
                  close_session=rand_code(rng), prechauthtok=rand_code(rng), chauthtok=rand_code(rng))
    elif m < 0.85:
        mod = "pam_permit.so"
    elif m < 0.95:
        mod = "pam_deny.so"
    else:
        mod = "pam_does_not_exist.so"
    dash = "-" if rng.random() < 0.05 else ""
    return f"{dash}{ty} {ctl} {mod}\n"


def rand_file(rng, files, depth):
    lines = []
    for ty in ("auth", "account", "session", "password"):
        for _ in range(rng.choice([0, 1, 1, 2, 2, 3, 4])):
            lines.append(rand_line(rng, ty, files, depth))
    rng.shuffle(lines)
    return "".join(lines)


def random_scenarios(n, seed):
    rng = random.Random(seed)
    out = []
    for i in range(n):
        files = {}
        files["svc"] = rand_file(rng, files, 0)
        files["other"] = DENY_OTHER if rng.random() < 0.7 else rand_file(rng, {}, 3)
        ops = [rng.choice(ALL_OPS) for _ in range(rng.randint(1, 7))]
        out.append(Scenario(f"random-{seed}-{i}", files, ops))
    return out


class Syslog:
    """The system log, for the duration of the run: a socket at /dev/log.

    Linux-PAM's modules log from inside the application with syslog(3).
    oxipam's run in the daemon, which sends their lines back to the
    application to log. Catching what the test program writes in both
    runs compares the two, line for line.
    """

    PATH = "/dev/log"
    # glibc's syslog(3) puts a time before the tag; the engine's own
    # logger does not.
    LINE = re.compile(rb"^<(\d+)>(?:\w{3} [ \d]\d \d\d:\d\d:\d\d )?([^\[: ]+)(?:\[\d+\])?: (.*)$", re.S)

    def __init__(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.sock.bind(self.PATH)
        os.chmod(self.PATH, 0o666)
        # Read as it comes: the kernel queues only ten or so, and then
        # syslog(3) waits.
        self.queue = queue.SimpleQueue()
        threading.Thread(target=self._collect, daemon=True).start()

    def _collect(self):
        try:
            while data := self.sock.recv(65536):
                self.queue.put(data)
        except OSError:
            pass

    def take(self):
        """Lines logged since the last call, as 'priority ident: text'."""
        out = []
        # The writers have exited; a moment for stragglers (the helper).
        time.sleep(0.004)
        # The queue is in order, so what is in front of this line is all
        # that had been logged when it was sent.
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as mark:
            mark.sendto(b"end of run", self.PATH)
        while (data := self.queue.get(timeout=30)) != b"end of run":
            m = self.LINE.match(data.rstrip(b"\0\n"))
            if not m:
                out.append("? " + data.decode(errors="replace"))
                continue
            pri, ident, text = int(m.group(1)), m.group(2).decode(errors="replace"), m.group(3).decode(errors="replace")
            out.append(f"{pri} {ident}: {text}")
        return out

    def close(self):
        self.sock.close()
        os.unlink(self.PATH)


# Scenarios where oxipam deliberately does something else, and why.
# {name: (which reference, reason)}
DELIBERATE = {
    **{f"pw-remember{k}": ("nix",
        "nixpkgs' Linux-PAM keeps the old passwords below its own store path, which nobody can write, "
        "so `remember=` makes every change fail there; oxipam uses /etc/security/opasswd")
       for k in ("", "-again", "-many", "-zero", "-root")},
    "pw-option-sha512-remember=-1": ("nix", "as for pw-remember"),
}


def comparable(lines, private=False):
    """The log lines both libraries should produce alike."""
    keep = []
    for line in lines:
        ident, text = line.split(" ", 1)[1].split(": ", 1)
        # unix_chkpwd is a program of Linux-PAM's own, with its own lines;
        # the native pam_unix checks the password itself.
        if ident == "unix_chkpwd":
            continue
        # A private engine logs under its own name, and the library says
        # that it started one. With a daemon neither may appear.
        if private and (ident == "oxipamd" or text.startswith("PAM (oxipam) oxipam daemon not reachable")):
            continue
        # Control characters from files and names go out as spaces: they
        # could make one line look like two. Linux-PAM passes them on.
        keep.append("".join(c if c.isprintable() else " " for c in line.rstrip("\n")).rstrip())
    return keep


def fresh(sc, confdir):
    """Empty the scenario's state directories. `-DIR`: it must not exist;
    `=USER:DIR`: it belongs to USER."""
    for d in sc.state:
        d = d.replace("@DIR@", confdir)
        absent, owner = d.startswith("-"), None
        if d.startswith("="):
            owner, d = d[1:].split(":", 1)
        d = d.lstrip("-")
        # This empties directories: never one of the machine's own.
        assert BOXED or d.startswith(confdir + "/"), d
        shutil.rmtree(d, ignore_errors=True)
        if not absent:
            os.makedirs(d, exist_ok=True)
        if owner:
            pw = pwd.getpwnam(owner)
            os.chown(d, pw.pw_uid, pw.pw_gid)


def left_behind(sc, confdir):
    """What the modules wrote: names, owners, modes and sizes. The content
    has times in it."""
    out = ""
    for d in sc.state:
        d = d.replace("@DIR@", confdir).lstrip("-")
        d = d.split(":", 1)[-1] if d.startswith("=") else d
        for top, dirs, names in os.walk(d):
            for n in sorted(dirs) + sorted(names):
                st = os.lstat(os.path.join(top, n))
                n = re.sub(r"^(\.xauth)\w{6}$", r"\1XXXXXX", n)
                out += f"[left] {os.path.relpath(top, d)}/{n} {st.st_mode:o} {st.st_uid}:{st.st_gid} {st.st_size}\n"
        out += f"[left] {'exists' if os.path.isdir(d) else 'absent'}\n"
    return out


def run_one(exe, env, sc, confdir, under=()):
    fresh(sc, confdir)
    cmd = [*under, exe, sc.service, sc.user, confdir] + sc.extra
    if sc.answers:
        cmd += ["--answers", sc.answers]
    cmd += [op.replace("@DIR@", confdir) for op in sc.ops]
    p = subprocess.run(cmd, env=dict(env, **{k: v.replace("@DIR@", confdir) for k, v in sc.env.items()}), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    text = p.stdout.decode(errors="replace")
    if p.returncode != 0:
        text += f"[exit {p.returncode}] {p.stderr.decode(errors='replace')}"
    return text + left_behind(sc, confdir)


def memcheck(valgrind, log):
    """The command line that puts a program under valgrind's memcheck. The
    exit code stays the program's; what memcheck has to say goes to files,
    one per process."""
    return [valgrind, "--quiet", "--leak-check=full", "--show-leak-kinds=definite,indirect",
            "--errors-for-leak-kinds=definite", "--track-origins=yes", "--num-callers=30", "--vgdb=no",
            f"--log-file={log}.%p"]


def memcheck_reports(work):
    """scenario -> what memcheck said, where it said anything."""
    out = {}
    for n in sorted(os.listdir(work)):
        if n.startswith("memcheck."):
            with open(os.path.join(work, n), errors="replace") as f:
                text = f.read()
            # A stack may set a limit on memory that valgrind cannot live with.
            if text.strip() and "Valgrind cannot continue" not in text:
                name = n[len("memcheck."):].rsplit(".", 1)[0]
                out[name] = out.get(name, "") + text
    return out


class HelperService:
    """What systemd does for oxipam-modhost.socket (Accept=true)."""

    def __init__(self, path, program):
        self.path, self.started, self.running = path, 0, []
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(path)
        os.chmod(path, 0o600)
        self.sock.listen(128)

        def loop():
            while True:
                try:
                    conn, _ = self.sock.accept()
                except OSError:
                    return
                with conn:
                    # A variable of the service manager's, which modules must not see.
                    p = subprocess.Popen([program, "--served"], stdin=conn, stdout=subprocess.DEVNULL,
                                         env={"INVOCATION_ID": "x", "DISPLAY": "wrong"})
                self.started += 1
                self.running = [q for q in self.running if q.poll() is None] + [p]
        threading.Thread(target=loop, daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--random", type=int, default=300)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--only")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--all-diffs", action="store_true", help="print every scenario that differs, not the first ten")
    ap.add_argument("--show", action="store_true", help="print the transcript of every scenario that matched")
    ap.add_argument("--system", action="store_true",
                    help="also compare pam_unix on real accounts: adds test users to /etc/passwd and "
                         "/etc/shadow and removes them again (root, throwaway machine only)")
    ap.add_argument("--flavor", choices=["upstream", "debian", "auto"], default="auto",
                    help="which libpam the reference is; auto = debian if /etc/debian_version exists "
                         "and REAL_LIBPAM is unset")
    ap.add_argument("--daemon", help="use this oxipamd instead of building one (needs --shim-dir)")
    ap.add_argument("--shim-dir", help="directory with a prebuilt libpam.so.0")
    ap.add_argument("--modhost", help="prebuilt oxipam-modhost (default: next to libpam.so.0)")
    ap.add_argument("--valgrind", metavar="PROGRAM",
                    help="run oxipam's side under this valgrind and report memory errors and leaks (slow)")
    ap.add_argument("--part", metavar="I/N", help="only every N-th scenario, from the I-th (from 0)")
    ap.add_argument("--build-only", action="store_true", help="build for this reference library, print where, and exit")
    ap.add_argument("--private", action="store_true",
                    help="start no daemon: every transaction gets a private engine, as when the "
                         "system daemon is down and the caller is root")
    ap.add_argument("--hosted", action="store_true",
                    help="make oxipam run every module from the reference library's own .so files, in the "
                         "module host, instead of its native ports")
    ap.add_argument("--served", action="store_true",
                    help="helpers come from a socket, one per connection, as systemd starts them on NixOS")
    ap.add_argument("--syslog", choices=["auto", "yes", "no"], default="auto",
                    help="also compare what the test program writes to the system log, by serving "
                         "/dev/log (auto: when root and nothing serves it)")
    ap.add_argument("--model", action="store_true",
                    help="afterwards replay every stack walk the daemon did through the Lean model "
                         "(needs lake; see tests/model/run.py)")
    args = ap.parse_args()

    real = find_real_libpam()
    flavor = args.flavor
    if flavor == "auto":
        flavor = "debian" if os.path.exists("/etc/debian_version") and not os.environ.get("REAL_LIBPAM") else "upstream"
    print(f"reference: {real} (flavor {flavor})")
    if bool(args.daemon) != bool(args.shim_dir):
        sys.exit("--daemon and --shim-dir go together")
    exe, shim_dir, daemon = build(real, (args.daemon, args.shim_dir) if args.daemon else None)
    if args.build_only:
        print(f"built {daemon} {shim_dir}")
        return
    work = tempfile.mkdtemp(prefix="oxipam-diff-")
    os.chmod(work, 0o755)  # an unprivileged heir must reach the socket
    sock = os.path.join(work, "pamd.sock")
    log = open(os.path.join(work, "daemon.log"), "w")
    eval_log = os.path.join(work, "eval.log")
    # The helper is always there, as in an installed system: a native
    # module may leave a function to its C original (pam_unix: passwords).
    hosted = ["--modhost", args.modhost or os.path.join(shim_dir, "oxipam-modhost"),
              "--legacy-dir", os.path.join(os.path.dirname(real), "security")]
    if args.hosted:
        native = subprocess.run([daemon, "--list-modules"], capture_output=True, text=True, check=True).stdout.split()
        # Not the modules that act on the calling process: run in the
        # helper they would change the helper.
        hosted += ["--prefer-legacy", ",".join(m for m in native
                                               if m not in ("pam_limits", "pam_umask", "pam_loginuid", "pam_systemd",
                                                             "pam_keyinit"))]
    helpers = None
    if args.served:
        helpers = HelperService(os.path.join(work, "modhost.sock"), hosted[1])
        hosted += ["--modhost-socket", helpers.path]
    # Where the reference library looks for a module named without a path;
    # it shows in the log line about a module that is not there.
    module_dir = os.path.join(os.path.dirname(real), "security") + "/"
    daemon_args = (["--debug", "--no-enforce-delay", "--flavor", flavor, "--module-dir", module_dir]
                   + (["--hash-schemes", NIXPKGS_HASHES, "--vendor-dir", real.rsplit("/lib/", 1)[0] + "/etc"] if real.startswith("/nix/store/") else [])
                   + hosted + (["--eval-log", eval_log] if args.model else []))
    d = None
    private_env = {}
    if args.private:
        # Nobody listens on `sock`. The shim starts the engine named here
        # with an empty environment and the single argument --stdio; the
        # wrapper adds the options the daemon would have had.
        wrapper = os.path.join(work, "engine")
        with open(wrapper, "w") as f:
            f.write("#!/bin/sh\nexec " + " ".join("'" + a + "'" for a in [daemon] + daemon_args) + ' "$@"\n')
        os.chmod(wrapper, 0o755)
        private_env = {"OXIPAM_PRIVATE_ENGINE": wrapper}
    else:
        d = subprocess.Popen([daemon, "--socket", sock] + daemon_args, stderr=log, stdout=log)
        for _ in range(100):
            if os.path.exists(sock):
                break
            time.sleep(0.02)

    env_real = dict(os.environ)
    env_real.pop("LD_LIBRARY_PATH", None)
    # LD_PRELOAD rather than LD_LIBRARY_PATH: the test binary may carry an
    # rpath to the reference library, which would win over the latter.
    env_ours = dict(env_real, LD_PRELOAD=os.path.join(shim_dir, "libpam.so.0"), OXIPAM_SOCKET=sock, **private_env)

    scenarios = fixed_scenarios() + random_scenarios(args.random, args.seed)
    made_wrapper = None
    if args.system:
        if os.geteuid() != 0:
            sys.exit("--system needs root")
        remove_system_users()
        install_system_users()
        scenarios += unix_scenarios()
        scenarios += password_scenarios(flavor)
        scenarios += module_scenarios(flavor)
        if flavor == "upstream":
            scenarios += limits_scenarios()
        else:
            # Debian patches pam_limits heavily (limits start from kernel
            # defaults, `*` does not apply to root, a failing setrlimit is
            # not an error). The native port follows upstream.
            print("pam_limits scenarios skipped: the native port follows upstream, not Debian's patched module")
        # nixpkgs' pam_unix execs NixOS's setuid wrapper. Outside NixOS that
        # path does not exist; point it at the helper next to the library.
        wrapper = "/run/wrappers/bin/unix_chkpwd"
        helper = os.path.join(os.path.dirname(os.path.dirname(real)), "bin", "unix_chkpwd")
        if real.startswith("/nix/store/") and not os.path.exists(wrapper) and os.path.exists(helper):
            os.makedirs(os.path.dirname(wrapper), exist_ok=True)
            os.symlink(helper, wrapper)
            made_wrapper = wrapper
    if args.private:
        # A private engine is reachable only through the descriptor it was
        # started with. If the application closes that, the transaction is
        # lost and the next call fails (closed), by design. For the same
        # reason two processes cannot use one at the same time.
        skipped = [s.name for s in scenarios if "closefds" in s.name or "reusefds" in s.name
                   or s.name == "fork-two-heirs"]
        scenarios = [s for s in scenarios if s.name not in skipped]
        print(f"skipped with a private engine: {', '.join(skipped)}")
    if args.only:
        scenarios = [s for s in scenarios if args.only in s.name]
    if args.part:
        part, parts = map(int, args.part.split("/"))
        scenarios = scenarios[part::parts]
    failed = []
    crashed = []
    known = []
    syslog = None
    if args.syslog == "yes" or (args.syslog == "auto" and os.geteuid() == 0 and not os.path.exists(Syslog.PATH)):
        syslog = Syslog()
        print("comparing system log lines too")
    else:
        print("system log lines not compared")
    log_lines = 0
    replaced = {}
    deliberate = {n: why for n, (kind, why) in DELIBERATE.items()
                  if kind == "nix" and real.startswith("/nix/store/") and not args.hosted}
    try:
        for i, sc in enumerate(scenarios):
            confdir = os.path.join(work, f"c{i}")
            os.makedirs(confdir)
            for name, body in sc.files.items():
                with open(os.path.join(confdir, name), "w") as f:
                    f.write(body.replace("@DIR@", confdir).replace("@MODULES@", os.path.dirname(exe)))
                    os.fchmod(f.fileno(), 0o755 if body.startswith("#!") else 0o644)
            for path, body in sc.etc.items():
                replaced[path] = open(path).read()
                with open(path, "w") as f:
                    f.write(body)
            if sc.reset:
                remove_system_users()
                install_system_users()
            if syslog:
                syslog.take()
            a = run_one(exe, env_real, sc, confdir)
            if syslog:
                la = comparable(syslog.take())
                log_lines += len(la)
                a += "".join(f"[log] {l}\n" for l in la)
            if sc.reset:
                a += accounts_after()
                remove_system_users()
                install_system_users()
            under = memcheck(args.valgrind, os.path.join(work, f"memcheck.{sc.name}")) if args.valgrind else ()
            b = run_one(exe, env_ours, sc, confdir, under)
            if syslog:
                b += "".join(f"[log] {l}\n" for l in comparable(syslog.take(), args.private))
            if sc.reset:
                b += accounts_after()
                remove_system_users()
                install_system_users()
            for path in list(replaced):
                with open(path, "w") as f:
                    f.write(replaced.pop(path))
            if "[exit -" in a:
                # The reference library crashed (Linux-PAM 1.5.3 overflows
                # its stack on an include loop; 1.6 fixed that). Nothing to
                # compare against; we must merely survive.
                crashed.append(sc.name)
                if "[exit" in b:
                    failed.append((sc, confdir, a, b))
            elif a != b and sc.name in deliberate:
                known.append(sc.name)
            elif a != b:
                failed.append((sc, confdir, a, b))
            elif args.show:
                print(f"== {sc.name}\n{a}")
            elif args.verbose:
                print(f"ok   {sc.name}")
            if not args.keep and (a == b or sc.name in known):
                shutil.rmtree(confdir)
    finally:
        if args.system:
            remove_system_users()
        if made_wrapper:
            os.unlink(made_wrapper)
        if d:
            d.terminate()
            d.wait()
        if syslog:
            syslog.close()
        log.close()

    for sc, confdir, a, b in (failed if args.all_diffs else failed[:10]):
        print(f"\nDIFF {sc.name}  (files in {confdir})")
        print("  cmd:", sc.service, sc.user, " ".join(sc.ops))
        for name, body in sc.files.items():
            print(f"  --- {name}\n" + "".join("      " + l + "\n" for l in body.splitlines()))
        print("  --- linux-pam\n" + "".join("      " + l + "\n" for l in a.splitlines()))
        print("  --- oxipam\n" + "".join("      " + l + "\n" for l in b.splitlines()))
    if crashed:
        print(f"reference library crashed on: {', '.join(crashed)} (oxipam did not)")
    for name in known:
        print(f"deliberately different, {name}: {deliberate[name]}")
    same = len(scenarios) - len(failed) - len(crashed) - len(known)
    if syslog:
        print(f"{log_lines} system log lines from the reference library were compared")
    print(f"\n{same} of {len(scenarios)} scenarios identical; {len(failed)} differ"
          + (f"; {len(known)} deliberately different" if known else "")
          + (f" (work dir {work})" if failed or args.keep else ""))
    if helpers:
        with open(os.path.join(work, "daemon.log")) as f:
            fell_back = sum("no helper from" in line for line in f)
        print(f"{helpers.started} helpers came from the socket, {fell_back} times none did")
        if fell_back or not (helpers.started or args.only):
            failed.append("helpers from the socket")
    memory = memcheck_reports(work) if args.valgrind else {}
    if args.valgrind:
        for name, text in memory.items():
            print(f"\nMEMORY {name}\n{text}")
        print(f"memcheck: {len(memory)} of {len(scenarios)} scenarios with errors or leaks")
    model_failed = False
    if args.model:
        model = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "model", "run.py")
        model_failed = subprocess.run([sys.executable, model, "--log", eval_log]).returncode != 0
    if not failed and not model_failed and not memory and not args.keep:
        shutil.rmtree(work)
    sys.exit(1 if failed or model_failed or memory else 0)


if __name__ == "__main__":
    main()
