#!/usr/bin/env python3
"""Helpers for C modules that the service manager starts, one per connection.

The side-by-side suite (`run.py --hosted --served`) shows that modules
behave the same in them. Here is what it does not reach: a helper whose
module hangs, a socket where nobody answers or the wrong one does, and what
the helper does with a peer that talks nonsense. Needs root.
"""
import os, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as R  # noqa: E402


def main():
    if os.geteuid() != 0:
        sys.exit("needs root")
    real = R.find_real_libpam()
    exe, shim_dir, daemon = R.build(real)
    modhost = os.path.join(shim_dir, "oxipam-modhost")
    work = tempfile.mkdtemp(prefix="oxipam-served-")
    mods, conf = os.path.join(work, "mods"), os.path.join(work, "conf")
    os.mkdir(mods), os.mkdir(conf)
    R.sh([os.environ.get("CC", "cc"), "-shared", "-fPIC", "-O2", "-Wall", "-o", os.path.join(mods, "pam_hang.so"),
          os.path.join(R.ROOT, "tests/c/pam_hang.c"), "-I" + os.path.join(R.ROOT, "include"),
          "-L" + shim_dir, "-l:libpam.so.0"])
    for name, arg in (("print", " print"), ("hang", ""), ("ask", " ask")):
        with open(os.path.join(conf, name), "w") as f:
            f.write(f"auth required pam_hang.so{arg}\n")
    bad = 0

    def check(what, ok, seen=""):
        nonlocal bad
        bad += not ok
        print(f"{'ok ' if ok else 'BAD'} {what}" + ("" if ok else f": {seen!r}"))

    def with_daemon(helper_socket, service, name):
        sock, log = os.path.join(work, f"{name}.sock"), os.path.join(work, f"{name}.log")
        with open(log, "w") as lf:
            d = subprocess.Popen([daemon, "--socket", sock, "--modhost", modhost, "--legacy-dir", mods,
                                  "--modhost-socket", helper_socket, "--log-in-daemon"], stderr=lf, stdout=lf)
        try:
            while not os.path.exists(sock):
                time.sleep(0.01)
            env = dict(os.environ, LD_PRELOAD=os.path.join(shim_dir, "libpam.so.0"), OXIPAM_SOCKET=sock)
            p = subprocess.run([exe, service, "root", conf, "auth", "end"], env=env, capture_output=True, text=True, timeout=60)
            pid = re.search(r"pid (\d+)", p.stdout)
            pid = int(pid.group(1)) if pid else None
            parent = None
            # A helper that waits for its end is still there to be looked at.
            deadline = time.time() + 25
            while pid and os.path.exists(f"/proc/{pid}") and time.time() < deadline:
                if open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0] == "Z":
                    break
                time.sleep(0.05)
            else:
                parent = "gone" if pid and not os.path.exists(f"/proc/{pid}") else "alive"
            return p.stdout, parent, open(log).read(), d.pid
        finally:
            d.kill()
            d.wait()

    service = R.HelperService(os.path.join(work, "modhost.sock"), modhost)
    out, _, log, _ = with_daemon(service.path, "print", "plain")
    check("the socket's helper ran the module", service.started == 1 and "pid " in out and "no helper" not in log, out + log)
    check("it sees no variable of the service manager's", re.findall(r"env (\w+)", out) == ["PATH"], out)
    out, state, log, _ = with_daemon(service.path, "hang", "hang")
    check("a helper whose module hangs is ended", "pid " in out and state in (None, "gone"), (out, state))

    # What a cleanup asks nobody answers (the application is in pam_end), but
    # it must hear so at once.
    began = time.time()
    out, state, log, _ = with_daemon(service.path, "ask", "ask")
    check("a cleanup that asks something is told no at once",
          "asking in a cleanup gave 19" in out + log and time.time() - began < 5, (out, log, time.time() - began))

    # A helper that a module has taken over, and that speaks out of turn.
    # Whatever it says, the call must fail, soon, and the daemon go on.
    def frame(body):
        return struct.pack("<I", len(body)) + body

    def read_frame(c):
        n = struct.unpack("<I", c.recv(4, socket.MSG_WAITALL))[0]
        return c.recv(n, socket.MSG_WAITALL)

    state0 = struct.pack("<I", 0) + b"\0" * 8 + struct.pack("<I", 0) + b"\0" * 4
    done = b"\x03" + struct.pack("<I", 0) + state0 + b"\0"
    path = os.path.join(work, "rogue")
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    s.listen(8)
    says = []

    def rogue():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            p = subprocess.Popen(["sleep", "30"])  # the process the daemon may end
            c.sendall(frame(b"\x05" + struct.pack("<I", p.pid)))
            try:
                read_frame(c), read_frame(c)  # Start, Invoke
                for m in says[0]:
                    c.sendall(frame(m))
                time.sleep(3)
            except (OSError, struct.error):
                pass
            c.close()
            p.kill()
            p.wait()
    threading.Thread(target=rogue, daemon=True).start()
    for name, msgs, want in (("done", [done], 0), ("ended", [b"\x04"], None), ("ended, then done", [b"\x04", done], None),
                             ("ready again, then done", [b"\x05" + struct.pack("<I", 1), done], None),
                             ("nonsense, then done", [b"\x09", done], None)):
        says[:] = [msgs]
        began = time.time()
        out, _, log, _ = with_daemon(path, "print", "rogue-" + name.replace(" ", "-").replace(",", ""))
        rc = re.search(r"auth -> (\d+)", out)
        ok = rc and (int(rc.group(1)) == 0) == (want == 0) and "no helper from" not in log
        check(f"a helper that says {name}: " + ("taken" if want == 0 else "the call fails"), ok and time.time() - began < 8, out + log)
    s.close()

    # Nobody there, somebody who hangs up, somebody who says something else.
    out, _, log, _ = with_daemon(os.path.join(work, "nothing"), "print", "nothing")
    check("no socket: the daemon starts one itself", "pid " in out and "no helper from" in log, out + log)
    for name, answer in (("hangs-up", b""), ("nonsense", b"\0\0\0\1\x04"),
                         ("ended", None)):
        path = os.path.join(work, name)
        s = socket.socket(socket.AF_UNIX)
        s.bind(path)
        s.listen(8)
        # `ended`: a helper that says who it is and is gone at once. Its
        # number may be anyone's by now; here it is this very test's.
        say = answer if answer is not None else struct.pack("<I", 5) + b"\x05" + struct.pack("<I", os.getpid())

        def serve(s=s, say=say):
            c, _ = s.accept()
            if say:
                c.sendall(say)
            c.close()
        threading.Thread(target=serve, daemon=True).start()
        out, _, log, _ = with_daemon(path, "print", name)
        check(f"{name}: the daemon starts one itself", "pid " in out and "no helper from" in log, out + log)
        s.close()

    for name, say in (("nothing", b""), ("garbage", b"\xff" * 64), ("an unknown grant", None)):
        a, b = socket.socketpair()
        p = subprocess.Popen([modhost, "--served"], stdin=b, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        b.close()
        if say is None:
            body = b"\x04" + struct.pack("<I", 1) + struct.pack("<I", 7) + b"allofit"
            say = struct.pack("<I", len(body)) + body
        a.sendall(say)
        a.shutdown(socket.SHUT_WR)
        try:
            rc = p.wait(10)
        except subprocess.TimeoutExpired:
            rc = "still running"
            p.kill()
        check(f"a peer that says {name}: the helper stops", rc in (1, 2), rc)
        a.close()
    shutil.rmtree(work)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
