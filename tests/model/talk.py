#!/usr/bin/env python3
"""Who says what when: the tables the Rust code sends and receives through
(`after` in crates/oxipam-proto/src) against the ones in the Lean model, on
every entry.

- daemon and the helper that runs C modules: hostwire.rs, HostTalk.lean;
  7 phases, 9 kinds of message
- application and daemon: turns.rs, CallTalk.lean; 10 phases, 16 kinds

  tests/model/talk.py
"""
import subprocess, sys

import wire


def main():
    rust, model = wire.build()
    out = [subprocess.run([exe, "talk"], capture_output=True, text=True, check=True).stdout.splitlines()
           for exe in (rust, model)]
    differ = [(a, b) for a, b in zip(*out) if a != b]
    for a, b in differ:
        print(f"rust: {a}\nlean: {b}\n")
    print(f"{len(out[1])} entries: {len(differ)} differ")
    sys.exit(0 if not differ and len(out[0]) == len(out[1]) == 63 + 160 else 1)


if __name__ == "__main__":
    main()
