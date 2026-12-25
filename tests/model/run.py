#!/usr/bin/env python3
"""Run the Lean model of the stack walk and the Rust evaluator on the same
cases and compare what they print.

    tests/model/run.py                 # 5000 random cases
    tests/model/run.py --random 50000 --seed 3
    tests/model/run.py --log FILE      # replay walks logged by
                                       # `oxipamd --eval-log FILE`

With --log, each logged line holds a case and what the daemon's evaluator
computed for it during a real transaction; the Lean model must compute the
same. Together with tests/diff (daemon against real Linux-PAM) this ties
the model to the C library on those walks.

Needs `lake` (Lean 4) on PATH, or OXIPAM_MODEL pointing at a built
`oxipam-model`; OXIPAM_EVALCASE likewise replaces the cargo build. LEAN_CC selects the C compiler Lean links with.
"""
import argparse
import os
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SUCCESS, PERM_DENIED, AUTH_ERR, NEW_AUTHTOK_REQD, IGNORE, INCOMPLETE = 0, 6, 7, 12, 25, 31
IGN, OK, DONE, BAD, DIE, RESET = 0, -1, -2, -3, -4, -5


def keyword(success, ignore, default):
    t = [default] * 32
    t[SUCCESS] = success
    t[NEW_AUTHTOK_REQD] = success
    if ignore is not None:
        t[IGNORE] = ignore
    return t


PRESETS = [
    keyword(OK, IGN, BAD),      # required
    keyword(OK, IGN, DIE),      # requisite
    keyword(DONE, None, IGN),   # sufficient
    keyword(OK, None, IGN),     # optional
]


def random_table(rng):
    kind = rng.random()
    if kind < 0.55:
        return list(rng.choice(PRESETS))
    if kind < 0.75:
        # The usual jump idiom.
        t = [rng.choice([IGN, BAD, DIE])] * 32
        t[SUCCESS] = rng.randint(1, 4)
        return t
    pool = [IGN, OK, DONE, BAD, DIE, RESET, 1, 2, 3, 7]
    if kind < 0.9:
        d = rng.choice(pool)
        t = [d] * 32
        for _ in range(rng.randint(1, 4)):
            t[rng.choice([SUCCESS, AUTH_ERR, IGNORE, PERM_DENIED, NEW_AUTHTOK_REQD, 10])] = rng.choice(pool)
        return t
    return [rng.choice(pool) for _ in range(32)]


def random_levels(rng, n):
    """Mostly well-formed nesting (a substack marker, then deeper entries),
    sometimes arbitrary levels, which the evaluator must also survive."""
    if rng.random() < 0.15:
        return [(rng.choice("mmmfs"), rng.randint(0, 15)) for _ in range(n)]
    out, level = [], 0
    while len(out) < n:
        r = rng.random()
        if r < 0.18 and level < 15:
            out.append(("s", level))
            level += 1
        elif r < 0.36 and level > 0:
            level -= rng.randint(1, level)
        else:
            out.append(("f" if rng.random() < 0.06 else "m", level))
    return out


def random_value(rng, incomplete):
    r = rng.random()
    if r < 0.45:
        return SUCCESS
    if r < 0.60:
        return AUTH_ERR
    if r < 0.70:
        return IGNORE
    if r < 0.70 + incomplete:
        return INCOMPLETE
    if r < 0.93:
        return rng.choice([PERM_DENIED, 10, NEW_AUTHTOK_REQD, 9, 28, 30])
    return rng.choice([32, 99, -1, -7, 1 << 20])


def random_case(rng):
    n = rng.choice([0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 8, 12])
    mode = rng.choice([0, 0, 0, 1, 1, 2])
    fj = rng.randint(0, 1)
    ents = ["%s %d %s" % (k, lvl, ",".join(map(str, random_table(rng)))) for k, lvl in random_levels(rng, n)]
    if mode == 0 and rng.random() < 0.7:
        cached = [-1] * n
    else:
        cached = [rng.choice([-1, -1, SUCCESS, SUCCESS, AUTH_ERR, IGNORE, 99, -3]) for _ in range(n)]
    inc = 0.08 if rng.random() < 0.3 else 0.0
    res = [random_value(rng, inc) for _ in range(n)]
    res2 = [random_value(rng, 0.03) for _ in range(n)] if inc else []
    return "%d %d;%s;%s;%s;%s" % (
        mode, fj, "|".join(ents), ",".join(map(str, cached)), ",".join(map(str, res)), ",".join(map(str, res2)))


def build():
    rust = os.environ.get("OXIPAM_EVALCASE")
    if not rust:
        subprocess.run(["cargo", "build", "--release", "-q", "-p", "oxipam-core", "--example", "evalcase"],
                       cwd=ROOT, check=True)
        rust = ROOT / "target/release/examples/evalcase"
    model = os.environ.get("OXIPAM_MODEL")
    if not model:
        subprocess.run(["lake", "build", "-q"], cwd=ROOT / "lean", check=True)
        model = ROOT / "lean/.lake/build/bin/oxipam-model"
    return str(rust), str(model)


def run(prog, cases):
    p = subprocess.run([prog], input="\n".join(cases) + "\n", capture_output=True, text=True, check=True)
    return p.stdout.splitlines()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--random", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--log")
    ap.add_argument("-v", action="store_true")
    a = ap.parse_args()

    rust, model = build()
    if a.log:
        cases, logged = [], []
        for line in Path(a.log).read_text().splitlines():
            if "\t" in line:
                c, out = line.split("\t", 1)
                cases.append(c)
                logged.append(out)
        cases_u = list(dict.fromkeys(zip(cases, logged)))
        cases = [c for c, _ in cases_u]
        logged = [o for _, o in cases_u]
        what = "logged walks (%d distinct)" % len(cases)
    else:
        rng = random.Random(a.seed)
        cases = [random_case(rng) for _ in range(a.random)]
        logged = None
        what = "random cases"

    if not cases:
        print("no cases")
        return 1
    lean_out = run(model, cases)
    rust_out = run(rust, cases)
    if len(lean_out) != len(cases) or len(rust_out) != len(cases):
        print("output length mismatch: %d cases, lean %d, rust %d" % (len(cases), len(lean_out), len(rust_out)))
        return 1

    bad = 0
    suspended = sum(1 for o in rust_out if o.startswith("I ") or " > " in o)
    for i, c in enumerate(cases):
        want = [rust_out[i]] + ([logged[i]] if logged else [])
        if any(lean_out[i] != w for w in want):
            bad += 1
            if bad <= 5 or a.v:
                print("DIFFER case: %s\n  lean:   %s\n  rust:   %s" % (c, lean_out[i], rust_out[i]))
                if logged:
                    print("  daemon: %s" % logged[i])
    print("%d %s: %d identical, %d differ (%d involve a suspension)" % (
        len(cases), what, len(cases) - bad, bad, suspended))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
