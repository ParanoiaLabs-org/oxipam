#!/usr/bin/env python3
"""Changing passwords when things go wrong, and what the real library makes
of the result.

* killed: the engine is killed at one system call after another while it
  changes a password. Afterwards the files must be the old ones or the new
  ones, whole, and the next change must work and clean up.
* full: /etc has no room. Nothing may change, and the caller must be told.
* crossed: a hash oxipam made lets its user in with the real library, and
  the other way round, for every kind of hash.
* at once: many changes at the same time, half of them made by the real
  library. None may be lost.

Needs root, strace and a mount namespace (it makes its own).
"""

import concurrent.futures, os, shutil, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

INSIDE = r"""
set -e
box=$1; shift
cp -a /etc "$box/etc"; mount --bind "$box/etc" /etc
mount -t tmpfs -o mode=755 none /run
export OXIPAM_BOX=1
exec "$@"
"""

if os.geteuid() != 0:
    sys.exit("needs root")
if "OXIPAM_BOX" not in os.environ:
    box = tempfile.mkdtemp(prefix="oxipam-pwsafe-box-")
    code = subprocess.run(["unshare", "-m", "--propagation", "private", "bash", "-c", INSIDE, "box", box,
                           sys.executable, os.path.abspath(__file__)] + sys.argv[1:]).returncode
    shutil.rmtree(box)
    sys.exit(code)

import run

OLD, NEW = run.PW, "tr0ub4dor and 3"
UID = 61000
FILES = ("/etc/passwd", "/etc/shadow", run.OPASSWD)
bad = 0


def check(ok, label, detail=""):
    global bad
    print(f"{'ok  ' if ok else 'BAD '} {label}")
    if not ok:
        bad += 1
        print(detail)


def read(path):
    with open(path) as f:
        return f.read()


def reset():
    run.remove_system_users()
    run.install_system_users()


def left_behind():
    return [n for d in ("/etc", "/etc/security") for n in os.listdir(d) if n.endswith(".oxipam") or n.startswith(".pam.")]


def main():
    real = run.find_real_libpam()
    exe, shim_dir, daemon = run.build(real)
    work = tempfile.mkdtemp(prefix="oxipam-pwsafe-")
    os.chmod(work, 0o755)
    conf = os.path.join(work, "pam.d")
    os.mkdir(conf)

    def service(name, args):
        with open(os.path.join(conf, name), "w") as f:
            f.write(f"auth required pam_unix.so nodelay\naccount required pam_unix.so\npassword required pam_unix.so {args}\n")

    nixpkgs = real.startswith("/nix/store/")
    wrapper, helper = "/run/wrappers/bin/unix_chkpwd", os.path.join(os.path.dirname(os.path.dirname(real)), "bin", "unix_chkpwd")
    if nixpkgs:
        os.makedirs(os.path.dirname(wrapper))
        os.symlink(helper, wrapper)
    options = ["--no-enforce-delay", "--flavor", "upstream" if nixpkgs else "debian"]
    options += ["--hash-schemes", run.NIXPKGS_HASHES] if nixpkgs else []

    def engine(name, before=()):
        path = os.path.join(work, name)
        with open(path, "w") as f:
            f.write("#!/bin/sh\nexec " + " ".join(f"'{a}'" for a in [*before, daemon, *options]) + ' "$@"\n')
        os.chmod(path, 0o755)
        return path

    env_real = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}
    preload = os.path.join(shim_dir, "libpam.so.0")

    def ours(engine_path):
        return dict(env_real, LD_PRELOAD=preload, OXIPAM_SOCKET=os.path.join(work, "nobody-here"),
                    OXIPAM_PRIVATE_ENGINE=engine_path)

    def change(env, svc="svc", user="oxi_ok", ruid=UID, answers=f"{OLD},{NEW},{NEW}"):
        p = subprocess.run([exe, svc, user, conf, "--ruid", str(ruid), "--answers", answers, "chauthtok"],
                           env=env, capture_output=True, text=True, timeout=60)
        return "chauthtok -> 0 " in p.stdout, p.stdout + p.stderr

    def login(env, password, svc="svc", user="oxi_ok"):
        p = subprocess.run([exe, svc, user, conf, "--answers", password, "auth"], env=env, capture_output=True, text=True,
                           timeout=60)
        return "auth -> 0 " in p.stdout

    plain = ours(engine("engine"))

    # --- killed ---
    # `remember=` too: three files change in one go.
    service("svc", "sha512 remember=2")
    trace = os.path.join(work, "trace")
    points = done_before = done_after = 0
    problems = []
    for call in ("rename", "fsync", "fchown", "fchmod", "unlink", "fcntl", "write", "openat"):
        n = 0
        while True:
            n += 1
            reset()
            before = {f: read(f) for f in FILES}
            if os.path.exists(trace):
                os.unlink(trace)
            env = ours(engine("killed", ["strace", "-f", "-qq", "-o", trace, "-e", f"trace={call}", "-e",
                                         f"inject={call}:signal=KILL:when={n}"]))
            ok, _ = change(env)
            if "killed by SIGKILL" not in read(trace):
                if not ok:
                    problems.append(f"{call} {n}: not killed, and failed")
                break
            points += 1
            after = {f: read(f) for f in FILES}
            for f in FILES:
                # Whole: every other line as it was, and this user's too or
                # with a new hash.
                b, a = before[f].splitlines(), after[f].splitlines()
                changed = [l for l in a if l not in b]
                gone = [l for l in b if l not in a]
                limit = 1 if f != "/etc/passwd" else 0
                if len(changed) > limit or len(gone) > limit or not after[f].endswith("\n") or any(
                        not l.startswith("oxi_ok:") for l in changed + gone):
                    problems.append(f"{call} {n}: {f} is damaged: {changed} {gone}")
            was, now = login(plain, OLD), login(plain, NEW)
            if was == now:
                problems.append(f"{call} {n}: old password {was}, new password {now}")
            done_before, done_after = done_before + was, done_after + now
            current = NEW if now else OLD
            ok, text = change(plain, answers=f"{current},{NEW}2,{NEW}2")
            if not ok or not login(plain, NEW + "2"):
                problems.append(f"{call} {n}: the next change failed\n{text}")
            if left_behind():
                problems.append(f"{call} {n}: left behind: {left_behind()}")
    check(points > 20 and not problems,
          f"killed at {points} points: {done_before} times the old password held, {done_after} times the new one",
          "\n".join(problems[:10]))

    # --- full ---
    reset()
    small = os.path.join(work, "small")
    os.mkdir(small)
    size = sum(os.lstat(os.path.join(d, f)).st_blocks * 512 for d, _, fs in os.walk("/etc") for f in fs) // 1024 + 8192
    subprocess.run(["mount", "-t", "tmpfs", "-o", f"mode=755,size={size}k", "none", small], check=True)
    subprocess.run(["cp", "-a", "/etc/.", small], check=True)
    subprocess.run(["mount", "--bind", small, "/etc"], check=True)
    try:
        # A shadow file longer than what the last page will hold.
        with open("/etc/shadow", "a") as f:
            f.writelines(f"filler{i}:!:1::::::\n" for i in range(2000))
        try:
            with open("/etc/filler", "wb") as f:
                while True:
                    f.write(b"x" * 4096)
                    f.flush()
        except OSError:
            pass
        service("svc", "sha512")
        before = {f: read(f) for f in FILES}
        ok, text = change(plain)
        check(not ok and "-> 20 " in text, "full: the change is refused", text)
        check(before == {f: read(f) for f in FILES} and not left_behind(), "full: nothing changed, nothing left behind",
              str(left_behind()))
        os.unlink("/etc/filler")
        ok, text = change(plain)
        check(ok and login(plain, NEW), "full: works again when there is room", text)
    finally:
        subprocess.run(["umount", "/etc"], check=True)
        subprocess.run(["umount", small], check=True)

    # --- crossed ---
    kinds = ["sha512", "sha512 rounds=1234", "yescrypt", "yescrypt rounds=3", "gost_yescrypt", "blowfish", "md5"]
    kinds += [] if nixpkgs else ["sha256", "sha256 rounds=9999"]
    for args in kinds:
        service("svc", args)
        for name, maker, checker in (("oxipam makes, linux-pam checks", plain, env_real),
                                     ("linux-pam makes, oxipam checks", env_real, plain)):
            reset()
            ok, text = change(maker)
            check(ok and login(checker, NEW) and not login(checker, OLD), f"{args}: {name}", text)

    # --- at once ---
    service("svc", "md5")
    sock = os.path.join(work, "pamd.sock")
    d = subprocess.Popen([daemon, "--socket", sock] + options, stderr=subprocess.DEVNULL)
    try:
        while not os.path.exists(sock):
            time.sleep(0.01)
        through_daemon = dict(env_real, LD_PRELOAD=preload, OXIPAM_SOCKET=sock)
        reset()
        many = [f"oxi_many{i}" for i in range(48)]
        with open("/etc/passwd", "a") as p, open("/etc/shadow", "a") as s:
            for i, u in enumerate(many):
                p.write(f"{u}:x:{62000 + i}:{62000 + i}:{run.MARK}:/:/bin/sh\n")
                s.write(f"{u}:{run.H6}:20000:0:99999:7:::\n")
        lines = {f: len(read(f).splitlines()) for f in FILES}

        def one(i):
            env = env_real if i % 2 else through_daemon
            for _ in range(20):
                # The real library gives up on the lock after a tenth of a
                # second, and lckpwdf(3) may say no at once.
                ok, text = change(env, user=many[i], ruid=62000 + i, answers=f"{OLD},{NEW}{i},{NEW}{i}")
                if ok or "-> 22 " not in text:
                    break
            return ok, text

        with concurrent.futures.ThreadPoolExecutor(12) as pool:
            results = list(pool.map(one, range(len(many))))
        check(all(ok for ok, _ in results), f"at once: {len(many)} changes went through",
              "\n".join(t for ok, t in results if not ok)[:2000])
        lost = [u for i, u in enumerate(many) if not login(plain, f"{NEW}{i}", user=u)]
        check(not lost and lines == {f: len(read(f).splitlines()) for f in FILES}, "at once: none was lost", str(lost))
    finally:
        d.terminate()
        d.wait()
    shutil.rmtree(work)
    print("all good" if not bad else f"{bad} failed")
    sys.exit(1 if bad else 0)


main()
