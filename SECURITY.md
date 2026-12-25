# Security

oxipam is experimental. Please do not run it where a wrong answer to "may
this user log in?" would matter. See "Where it stands" in the README.

## Reporting a problem

Report anything that looks like a security problem privately: open the
**Security** tab of this repository and choose **Report a vulnerability**.
Please do not open a public issue for it.

Useful in a report: the commit, what you did, what happened and what you
expected. A failing test or a scenario for `tests/diff/run.py` is the best
report there is.

## What counts

- Anyone logging in, opening a session or changing a password who would be
  refused by Linux-PAM with the same configuration.
- An unprivileged process getting the daemon or a privileged program to do
  something for it.
- A C module getting out of the helper's sandbox.
- Memory unsafety reachable through `libpam.so.0`.
- The account files being damaged.

The threat model in full is in [docs/AUDITS.md](docs/AUDITS.md).

## Review

Review by people is welcome, of any part. The parts that most need it are
listed in order in [docs/AUDITS.md](docs/AUDITS.md).
