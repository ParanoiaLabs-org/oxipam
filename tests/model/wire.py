#!/usr/bin/env python3
"""Compare the Rust wire reader and writer with the Lean codecs.

The Rust side generates random valid messages. This script adds damaged
copies (flipped bytes, cut and extended payloads, random bytes, and the
exact edge cases of each rule). Both sides then decode every payload and
encode it again; they must accept and refuse the same payloads and produce
the same bytes.

    tests/model/wire.py [--random N] [--seed S]
"""
import argparse
import os
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def build():
    rust = os.environ.get("OXIPAM_WIRECASE")
    if not rust:
        subprocess.run(["cargo", "build", "--release", "-q", "-p", "oxipam-proto", "--example", "wirecase"],
                       cwd=ROOT, check=True)
        rust = ROOT / "target/release/examples/wirecase"
    model = os.environ.get("OXIPAM_MODEL")
    if not model:
        subprocess.run(["lake", "build", "-q"], cwd=ROOT / "lean", check=True)
        model = ROOT / "lean/.lake/build/bin/oxipam-model"
    return str(rust), str(model)


def u32(n):
    return n.to_bytes(4, "little").hex()


def edge_cases():
    big = "00" * 65536
    return [
        "Q", "R", "Q 00", "R 00", "Q 07", "R 08", "Q ff",
        # option byte must be 0 or 1
        "Q 02" + u32(0) + "0000", "Q 02" + u32(0) + "0200", "Q 02" + u32(0) + "00ff",
        "Q 02" + u32(0) + "01" + u32(1) + "4100",
        # trailing byte
        "Q 06" + u32(5), "Q 06" + u32(5) + "00", "Q 06" + "000000",
        # byte string limit: 65536 allowed, 65537 not
        "R 07" + u32(1) + u32(65536) + big,
        "R 07" + u32(1) + u32(65537) + big + "00",
        "R 07" + u32(1) + u32(0xFFFFFFFF),
        # op must be 1..6
        *["Q 04%02x" % op + u32(0) + u32(0) + "00" * 8 + u32(0) for op in (0, 1, 6, 7, 255)],
        # list limit: 4096 allowed, 4097 not
        "R 04" + u32(4096) + (u32(1) + u32(0)) * 4096,
        "R 04" + u32(4097) + (u32(1) + u32(0)) * 4097,
        "Q 05" + u32(0) + u32(4096) + "00" * 4096,
        "Q 05" + u32(0) + u32(4097) + "00" * 4097,
        # token is exactly 32 bytes
        "Q 03" + "ab" * 32, "Q 03" + "ab" * 31, "Q 03" + "ab" * 33,
        # effects, including a group list at and over the limit
        "R 05" + u32(0) + u32(0) + "00" * 8 + u32(0) + "00" + u32(1) + "06",
        "R 05" + u32(0) + u32(0) + "00" * 8 + u32(0) + "00" + u32(1) + "08",
        "R 05" + u32(0) + u32(0) + "00" * 8 + u32(0) + "00" + u32(1) + "09",
        *["R 07" + u32(1) + t for t in ("0b" + u32(1) + u32(2) + u32(3), "0b" + u32(1) + u32(2), "0c" + u32(4), "0c", "0d", "06")],
        # the audit daemon question has no payload; 14 is the first tag not in use
        "R 07" + u32(1) + "0d00", "R 07" + u32(1) + "0e", "R 07" + u32(2) + "0d0d", "R 07" + u32(2) + "0d", "R 07" + u32(2) + "0d08",
        "R 05" + u32(0) + u32(0) + "00" * 8 + u32(0) + "00" + u32(1) + "0d",
        "R 05" + u32(0) + u32(0) + "00" * 8 + u32(0) + "00" + u32(1) + "05" + u32(4096) + u32(7) * 4096,
        "R 05" + u32(0) + u32(0) + "00" * 8 + u32(0) + "00" + u32(1) + "05" + u32(4097) + u32(7) * 4097,
        "R 05" + u32(0) + u32(0) + "00" * 8 + u32(0) + "02" + u32(0),
        # daemon and helper: every tag and one beyond, with nothing behind it
        *[k + " %02x" % t for k in "DH" for t in range(7)], "D", "H", "H 0400", "D 03" + u32(1), "D 03" + u32(1) + "00",
        *["H 02%02x" % p + u32(0) for p in (0, 7, 8, 255)],
        *["D 01" + u32(0) + "%02x" % op + u32(0) * 5 + u32(0) + "00" * 8 + u32(0) + "00" * 4 for op in (0, 1, 6, 7)],
        "D 04" + u32(4096) + u32(0) * 4096, "D 04" + u32(4097) + u32(0) * 4097,
    ]


def mutate(rng, line):
    kind, _, h = line.partition(" ")
    b = bytearray.fromhex(h)
    r = rng.random()
    if r < 0.45 and b:
        for _ in range(rng.choice([1, 1, 1, 2, 3])):
            i = rng.randrange(min(len(b), 64)) if rng.random() < 0.7 else rng.randrange(len(b))
            b[i] = rng.choice([0, 1, 2, 255, b[i] ^ (1 << rng.randrange(8)), rng.randrange(256)])
    elif r < 0.65 and b:
        del b[rng.randrange(len(b)):]
    elif r < 0.8:
        b += bytes(rng.randrange(256) for _ in range(rng.randint(1, 4)))
    elif r < 0.9 and b:
        i = rng.randrange(len(b))
        del b[i:i + rng.randint(1, 4)]
    else:
        b = bytearray(rng.randrange(256) for _ in range(rng.randint(0, 40)))
        if b and rng.random() < 0.8:
            b[0] = rng.randint(1, 7)
    if rng.random() < 0.1:
        kind = rng.choice("QRDH")
    return kind + " " + b.hex()


def run(cmd, lines):
    p = subprocess.run(cmd, input="\n".join(lines) + "\n", capture_output=True, text=True, check=True)
    return p.stdout.splitlines()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--random", type=int, default=6000)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    rust, model = build()
    rng = random.Random(a.seed)
    valid = subprocess.run([rust, "gen", str(a.random), str(a.seed)], capture_output=True, text=True,
                           check=True).stdout.splitlines()
    cases = edge_cases() + valid
    for line in valid:
        for _ in range(3):
            cases.append(mutate(rng, line))
    r = run([rust], cases)
    m = run([model, "wire"], cases)
    if len(r) != len(cases) or len(m) != len(cases):
        print("output length mismatch: %d cases, rust %d, lean %d" % (len(cases), len(r), len(m)))
        return 1
    bad = 0
    accepted = 0
    for c, x, y in zip(cases, r, m):
        if x.startswith("ok"):
            accepted += 1
            # Canonical: what is accepted re-encodes to the very same bytes.
            if x != "ok " + c.partition(" ")[2].lower():
                bad += 1
                print("NOT CANONICAL (rust): %s -> %s" % (c[:100], x[:100]))
        if x != y:
            bad += 1
            if bad <= 5:
                print("DIFFER: %s\n  rust: %s\n  lean: %s" % (c[:160], x[:160], y[:160]))
    for v, x in zip(valid, r[len(edge_cases()):]):
        if not x.startswith("ok"):
            bad += 1
            print("generated message refused: %s" % v[:100])
    print("%d payloads (%d valid as generated, %d accepted in all): %d differ" % (
        len(cases), len(valid), accepted, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
