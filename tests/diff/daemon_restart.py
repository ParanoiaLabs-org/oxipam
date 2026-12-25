#!/usr/bin/env python3
"""What an application sees when the daemon goes away under it.

Three runs of the same program, which authenticates, waits, and then runs
the account and session stacks:

  restarted   the daemon is killed during the wait and a new one started.
              A privileged caller must not notice: same transcript as an
              undisturbed run.
  private     the daemon is killed and stays down; the library may start a
              private engine. Same transcript again.
  gone        the daemon is killed, stays down, no private engine. Every
              later call fails closed, and the program is not killed by a
              signal for writing to a dead socket.

  tests/diff/daemon_restart.py [--daemon PATH --shim-dir DIR]
"""
import argparse, os, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as R  # noqa: E402

OPS = ["auth", "sleep:1500", "acct", "open", "putenv:A=1", "close", "getenv:A", "end"]
STACK = "auth required pam_permit.so\naccount required pam_permit.so\nsession required pam_permit.so\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--daemon")
    ap.add_argument("--shim-dir")
    args = ap.parse_args()
    real = R.find_real_libpam()
    exe, shim_dir, daemon = R.build(real, (args.daemon, args.shim_dir) if args.daemon else None)
    flavor = "debian" if os.path.exists("/etc/debian_version") and not os.environ.get("REAL_LIBPAM") else "upstream"
    work = tempfile.mkdtemp(prefix="oxipam-restart-")
    sock = os.path.join(work, "pamd.sock")
    conf = os.path.join(work, "conf")
    os.makedirs(conf)
    with open(os.path.join(conf, "svc"), "w") as f:
        f.write(STACK)
    engine = os.path.join(work, "engine")
    with open(engine, "w") as f:
        f.write(f"#!/bin/sh\nexec '{daemon}' --flavor {flavor} \"$@\"\n")
    os.chmod(engine, 0o755)

    def start():
        d = subprocess.Popen([daemon, "--socket", sock, "--flavor", flavor], stderr=subprocess.DEVNULL)
        for _ in range(200):
            if os.path.exists(sock):
                break
            time.sleep(0.02)
        return d

    def run(disturb, extra_env=None):
        env = dict(os.environ, LD_PRELOAD=os.path.join(shim_dir, "libpam.so.0"), OXIPAM_SOCKET=sock, **(extra_env or {}))
        d = start()
        p = subprocess.Popen([exe, "svc", "alice", conf] + OPS, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if disturb != "nothing":
            time.sleep(0.5)
            d.kill()
            d.wait()
            if os.path.exists(sock):
                os.unlink(sock)
            if disturb == "restart":
                d = start()
        out, _ = p.communicate(timeout=60)
        if d.poll() is None:
            d.kill()
            d.wait()
        if os.path.exists(sock):
            os.unlink(sock)
        return p.returncode, out.decode(errors="replace")

    calm = run("nothing")
    restarted = run("restart")
    private = run("kill", {"OXIPAM_PRIVATE_ENGINE": engine})
    gone = run("kill")

    failures = []
    if calm[0] != 0 or "open -> 0" not in calm[1]:
        failures.append(("undisturbed run is not clean", calm))
    if restarted != calm:
        failures.append(("a restart was visible", restarted))
    if private != calm:
        failures.append(("the private engine was visible", private))
    lines = gone[1].splitlines()
    unavailable = [l for l in lines if l.startswith(("acct ->", "open ->", "close ->"))]
    if gone[0] != 0 or len(unavailable) != 3 or not all(l.split()[2] == "9" for l in unavailable):
        failures.append(("with the daemon gone, calls must fail closed and the program must live", gone))
    for what, (code, text) in failures:
        print(f"FAILED: {what} (exit {code})\n{text}")
    print(f"daemon restart: {4 - len(failures)} of 4 runs as expected")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
