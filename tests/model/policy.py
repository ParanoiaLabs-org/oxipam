#!/usr/bin/env python3
"""The Lean model of who may call what (lean/Oxipam/Policy.lean) against the
engine's own table, on every input.

The Rust side is `policycase`, which drives the real transaction with a
scripted module. Both print one line per case:

    root own state op answer -> next-state stack-ran

There are 2 x 2 x 5 x 6 x 3 = 360 cases, so this comparison is complete:
if it passes, the theorems proved about the model's table are statements
about the table the daemon runs (at the level of detail of the model: three
kinds of answer, and "a stack ran or not").

  tests/model/policy.py
"""
import os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def lean_model():
    exe = os.environ.get("OXIPAM_MODEL")
    if exe:
        return exe
    env = dict(os.environ)
    subprocess.run(["lake", "build"], cwd=os.path.join(ROOT, "lean"), check=True, env=env,
                   stdout=subprocess.DEVNULL)
    return os.path.join(ROOT, "lean", ".lake", "build", "bin", "oxipam-model")


def rust_table():
    exe = os.environ.get("OXIPAM_POLICYCASE")
    if exe:
        return subprocess.run([exe], capture_output=True, text=True, check=True).stdout
    return subprocess.run(["cargo", "run", "-q", "--release", "--manifest-path", os.path.join(ROOT, "Cargo.toml"),
                           "-p", "oxipam-core", "--example", "policycase"],
                          capture_output=True, text=True, check=True).stdout


def main():
    lean = subprocess.run([lean_model(), "policy"], capture_output=True, text=True, check=True).stdout.splitlines()
    rust = rust_table().splitlines()
    differ = [(a, b) for a, b in zip(lean, rust) if a != b]
    for a, b in differ[:20]:
        print(f"lean: {a}\nrust: {b}\n")
    if len(lean) != len(rust):
        print(f"lean printed {len(lean)} lines, rust {len(rust)}")
    ok = not differ and len(lean) == len(rust) == 450
    print(f"{len(lean)} cases: {len(differ)} differ")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
