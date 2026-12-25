#!/usr/bin/env python3
"""What a child that dropped its rights can make the daemon do.

A privileged program opens a session and exits; its child, now an ordinary
user, holds the handle (systemd's (sd-pam) works like this). Closing that
session is allowed. Choosing what is closed is not: the child's service,
user and environment must not reach the stack, which runs as root.

Needs root (for the first half of the story). Real Linux-PAM is no
reference here: there the close runs with the child's own rights, so it
may say what it likes.
"""

import os, re, socket, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run

PLAIN = ("account required pam_permit.so\nauth required pam_permit.so\npassword required pam_permit.so\n"
         "session required pam_unix.so\n")

# name, operations of the child, what the close must be logged as, extra
# strings that must not appear in the log
CASES = [
    ("plain close", ["close"], ("svc", "nobody"), []),
    ("another user", ["set:user=root", "close"], ("svc", "nobody"), ["for user root"]),
    ("another service", ["set:service=evil", "close"], ("svc", "nobody"), ["evil"]),
    ("both, and an environment", ["set:user=root", "set:service=evil", "putenv:LD_PRELOAD=/tmp/x", "close"],
     ("svc", "nobody"), ["evil", "for user root"]),
    ("open another session", ["set:user=root", "open"], None, ["session opened for user root", "evil"]),
    ("close twice", ["close", "close"], ("svc", "nobody"), []),
]


def main():
    if os.geteuid() != 0:
        sys.exit("needs root")
    exe, shim_dir, daemon = run.build(run.find_real_libpam())
    bad = 0
    with tempfile.TemporaryDirectory(prefix="oxipam-heir-") as work:
        os.chmod(work, 0o755)
        conf = os.path.join(work, "pam.d")
        os.mkdir(conf)
        for name in ("svc", "evil", "other"):
            with open(os.path.join(conf, name), "w") as f:
                f.write(PLAIN)
        sock = os.path.join(work, "pamd.sock")
        log_path = os.path.join(work, "daemon.log")
        with open(log_path, "w") as log:
            # The daemon logs everything itself here: the test reads what
            # it did, not what the child was told.
            d = subprocess.Popen([daemon, "--socket", sock, "--debug", "--log-in-daemon"], stderr=log, stdout=log)
        try:
            while not os.path.exists(sock):
                time.sleep(0.01)
            env = dict(os.environ, LD_PRELOAD=os.path.join(shim_dir, "libpam.so.0"), OXIPAM_SOCKET=sock)
            for reconnect in (False, True):
                for name, ops, close, never in CASES:
                    start = os.path.getsize(log_path)
                    # With `closefds` the child has to connect itself, and
                    # joins with the token instead of the inherited stream.
                    ops = ["open", "fork-parent-exits", "become:61000"] + (["closefds"] if reconnect else []) + ops
                    p = subprocess.run([exe, "svc", "nobody", conf] + ops + ["end:0x40000000"],
                                       env=env, capture_output=True, text=True, timeout=30)
                    time.sleep(0.05)
                    with open(log_path) as f:
                        f.seek(start)
                        said = f.read()
                    closes = re.findall(r"pam_unix\((\S+):session\): session closed for user (\S+)", said)
                    want = [close] if close else []
                    ok = closes == want and not any(n in said for n in never)
                    label = f"{name}{' (own connection)' if reconnect else ''}"
                    print(f"{'ok  ' if ok else 'BAD '} {label}")
                    if not ok:
                        bad += 1
                        print("  closes:", closes, "wanted", want, "\n  log:\n" + said + "\n  program:\n" + p.stdout + p.stderr)
        finally:
            d.terminate()
            d.wait()
    print(f"heir: {2 * len(CASES) - bad} of {2 * len(CASES)} as expected")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
