# Specifications for modules written without their source

Linux-PAM's `pam_keyinit.c` and `pam_loginuid.c` are under the GNU General
Public License only, unlike the rest of Linux-PAM. oxipam is
LGPL-2.1-or-later, so its versions of these two modules must not be derived
from that code.

The first versions here were, and were taken out on 2026-12-25. What is in
the tree now was made in two steps, by two parties:

1. **A description of behaviour** (the two files next to this one), written
   by someone who had read the C code, from three kinds of source only: the
   modules' manual pages, the Linux man-pages for the kernel interfaces
   involved, and what the compiled modules of Linux-PAM 1.7.3 can be seen
   to do when the test suite runs them (`tests/diff/run.py`, scenarios
   `mod-keyinit-*`, `mod-loginuid-*`, `mod-tell-*`). It says what happens,
   not how the C code is laid out.
2. **The code**, written from that description and by running the same
   tests against the compiled originals, by an implementer who was not
   given the C code, the earlier Rust versions or the repository's history.

Both parties were AI sessions (Claude). The first had read the C code. The
second reported that it neither opened nor searched for it, and worked on a
copy of this tree without history, with the two C files locked away. What
such a model may have met in training can't be shown from here. Afterwards
the first party compared the result with the C files: what they share is
kernel constants, paths, argument names and the log lines and prompt, which
have to be the same.

Each description ends with what could not be determined, and what the
implementer found out by testing.

This is the usual way to reimplement an interface without copying. Whether
it is enough in a given jurisdiction is a legal question that this file
does not answer.
