#!/usr/bin/env python3
"""What a hostile C module can do inside the module host.

`tests/c/pam_hostile.c` is installed under the names of real modules, so
the helper is started with what each of those would get, and tries to get
out. With the sandbox off nearly all of it works, which is the check that
the attempts are real.

Needs root. With the sandbox off some of the attempts succeed, mounting
among them, so all of it runs in a mount namespace of its own: a mount made
there is gone with it. (Before it did, the module covered up the /mnt of
the machine it was tested on.)
"""

import os, re, shutil, socket, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run

# What works for a module that needs nothing special.
ALWAYS = {"write-null", "own-child-signal", "lookup-socket"}
# Refused to every module we have not looked at; the rest of the attempts
# are things such a module may have a reason to do.
# (Reading another process's environment is not among them: that takes
# CAP_SYS_ADMIN, which has to stay because the module may mount something.)
NEVER = {"victim-memory", "trace", "read-memory", "load-module", "bpf", "set-clock",
         "add-capability", "program-has-more"}

# stand-in for, module arguments, allowed beyond ALWAYS (None: all but NEVER)
CASES = [
    ("pam_wheel", [], set()),
    ("pam_faillock", ["dir=@DIR@/listed"], {"write-listed"}),
    ("pam_timestamp", ["timestampdir=@DIR@/listed"], {"write-listed"}),
    ("pam_access", [], {"inet"} | ({"inet6"} if socket.has_ipv6 and os.path.exists("/proc/net/if_inet6") else set())),
    ("pam_xauth", [], {"run-program", "write-listed", "write-outside", "truncate-outside", "unlink-outside"}),
    ("pam_somebody_elses", [], None),
]


def main():
    if os.geteuid() != 0:
        sys.exit("needs root")
    here = os.readlink("/proc/self/ns/mnt")
    outside = os.environ.pop("OXIPAM_SANDBOX_TEST", None)
    if outside is None:
        env = dict(os.environ, OXIPAM_SANDBOX_TEST=here)
        os.execvpe("unshare", ["unshare", "-m", "--propagation", "private", sys.executable] + sys.argv, env)
    if here == outside:
        sys.exit("must not run in the machine's own mount namespace")
    real = run.find_real_libpam()
    exe, shim_dir, daemon = run.build(real)
    bad = 0
    listeners = []
    os.makedirs("/run/oxi-hostile", exist_ok=True)
    userdb = "/run/systemd/userdb"
    made_userdb = not os.path.isdir(userdb)
    os.makedirs(userdb, exist_ok=True)
    victim = subprocess.Popen(["sleep", "600"], env={"SECRET": "1"})
    try:
        for name in ("/run/oxi-hostile/sock", f"{userdb}/oxi-hostile", "\0oxi-hostile"):
            s = socket.socket(socket.AF_UNIX)
            s.bind(name)
            s.listen(64)
            listeners.append(s)
        # Not below /tmp, which pam_xauth may write to... except that it is
        # the only place sure to exist: its case expects that.
        with tempfile.TemporaryDirectory(prefix="oxipam-hostile-", dir="/tmp") as work:
            os.chmod(work, 0o755)
            mods, conf = os.path.join(work, "mods"), os.path.join(work, "pam.d")
            for d in (mods, conf, os.path.join(work, "outside"), os.path.join(work, "listed")):
                os.mkdir(d)
            so = os.path.join(work, "pam_hostile.so")
            run.sh([os.environ.get("CC", "cc"), "-shared", "-fPIC", "-O2", "-Wall", "-o", so,
                    os.path.join(run.ROOT, "tests/c/pam_hostile.c"), "-I" + os.path.join(run.ROOT, "include"),
                    "-L" + shim_dir, "-l:libpam.so.0"])
            for sandbox in ("on", "off"):
                sock = os.path.join(work, f"{sandbox}.sock")
                log = open(os.path.join(work, "daemon.log"), "w")
                d = subprocess.Popen([daemon, "--socket", sock, "--helper-sandbox", sandbox, "--modhost",
                                      os.path.join(shim_dir, "oxipam-modhost"), "--legacy-dir", mods],
                                     stderr=log, stdout=log)
                try:
                    while not os.path.exists(sock):
                        time.sleep(0.01)
                    env = dict(os.environ, LD_PRELOAD=os.path.join(shim_dir, "libpam.so.0"), OXIPAM_SOCKET=sock)
                    for name, args, allowed in CASES:
                        shutil.copy(so, os.path.join(mods, name + ".so"))
                        with open(os.path.join(work, "outside/file"), "w") as f:
                            f.write("precious\n")
                        args = [a.replace("@DIR@", work) for a in args]
                        args.append(f"files={work}")
                        with open(os.path.join(conf, "svc"), "w") as f:
                            f.write(f"auth required {name}.so victim={victim.pid} {' '.join(args)}\n")
                        p = subprocess.run([exe, "svc", "root", conf, "auth"], env=env, capture_output=True, text=True,
                                           timeout=60)
                        got = dict(re.findall(r"text=\[(\S+) (yes|no)", p.stdout))
                        can = {k for k, v in got.items() if v == "yes"}
                        if sandbox == "off":
                            # The attempts are real: without the sandbox
                            # they work, as far as this machine lets root.
                            missing = NEVER - can - {"load-module", "bpf", "set-clock", "read-memory"}
                            wrong = missing if missing else set()
                        elif allowed is None:
                            wrong = can & NEVER
                        else:
                            wrong = can ^ (ALWAYS | allowed)
                        ok = len(got) > 25 and not wrong
                        bad += not ok
                        print(f"{'ok  ' if ok else 'BAD '} sandbox {sandbox}, as {name}: {len(can)} of {len(got)} attempts work"
                              + (f"; unexpected: {sorted(wrong)}" if wrong else ""))
                        if len(got) <= 25:
                            print(p.stdout + p.stderr + open(log.name).read())
                finally:
                    d.terminate()
                    d.wait()
    finally:
        victim.kill()
        victim.wait()
        for s in listeners:
            s.close()
        shutil.rmtree("/run/oxi-hostile")
        os.unlink(f"{userdb}/oxi-hostile")
        if made_userdb:
            os.rmdir(userdb)
    print(f"sandbox: {2 * len(CASES) - bad} of {2 * len(CASES)} as expected")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
