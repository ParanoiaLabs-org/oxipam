# Copyright and licence

oxipam is free software; you can redistribute it and/or modify it under the
terms of the GNU Lesser General Public License as published by the Free
Software Foundation; either version 2.1 of the License, or (at your option)
any later version. The text is in [LICENSE](LICENSE). It comes with no
warranty.

SPDX-License-Identifier: LGPL-2.1-or-later

## What it is derived from

Much of this code was written to behave exactly like existing C code, with
that code open next to it. Those parts are derived works, and their authors'
notices are kept here.

### Linux-PAM 1.7.3 (and 1.5.3 where Debian's build differs)

Linux-PAM may be distributed under a BSD-style permission notice or under
the GNU General Public License. It is used here under the BSD-style terms,
which ask that the copyright notices and the permission notice be kept. The
permission notice is in [include/COPYING.linux-pam](include/COPYING.linux-pam),
unchanged.

Two of its files say otherwise for themselves:
`modules/pam_keyinit/pam_keyinit.c` and `modules/pam_loginuid/pam_loginuid.c`
are under the GNU General Public License, version 2 or later, only. **oxipam
contains no port of those two.** Its `pam_keyinit` and `pam_loginuid` were
written from a description of their behaviour by an implementer who was not
given their source: see [docs/specs/README.md](docs/specs/README.md).
Earlier versions that were ports were removed.

`include/security/*.h` are Linux-PAM's public headers, unmodified, and stay
under Linux-PAM's own terms.

Ported to Rust, and the notices found in the files they were ported from:

| Here | From |
|---|---|
| `crates/oxipam-core/src/eval.rs`, `action.rs`, `config.rs`, `lines.rs`, `tx.rs` | `libpam/pam_dispatch.c`, `pam_handlers.c`, `pam_misc.c`, `pam_auth.c`, `pam_account.c`, `pam_session.c`, `pam_password.c`, `libpam_internal/pam_line.c` |
| `crates/oxipam-proto/src/delay.rs`, `env.rs`; `crates/oxipam-client/src/audit.rs` | `libpam/pam_delay.c`, `pam_env.c`, `pam_audit.c` |
| `crates/oxipam-shim/src/*.rs`, `crates/oxipam-shim/c/variadic.c` | `libpam/*.c` (the application and module API, `pam_get_authtok.c`, `pam_modutil_*.c`, `pam_vprompt.c`, `pam_syslog.c`) |
| `crates/oxipam-core/src/modules/unix.rs`, `pwfile.rs` | `modules/pam_unix/*.c` |
| `crates/oxipam-core/src/modules/limits.rs` | `modules/pam_limits/pam_limits.c` |
| `crates/oxipam-core/src/modules/env.rs` | `modules/pam_env/pam_env.c` |
| `crates/oxipam-core/src/modules/simple.rs` | the small modules listed last below |

**libpam, libpam_internal (the library: stack walk, configuration, items, environment, delay, audit, module utilities)**

- Copyright Theodore Ts'o, 1996.  All rights reserved.
- Copyright (c) Andrew G. Morgan <morgan@linux.kernel.org>, 1996-8
- Copyright (C) 2005, 2006, 2008, 2009 Thorsten Kukuk.
- Copyright (C) Theodore Ts'o, 1996.
- Copyright (C) Andrew Morgan, 1996-8.
- Copyright (c) 2001-2002 Andrew Morgan <morgan@kernel.org>
- Copyright (c) Andrew G. Morgan <morgan@kernel.org> 1996-9
- Copyright (c) 1998, 2005 Andrew G. Morgan <morgan@kernel.org>
- Copyright (c) Andrew G. Morgan <morgan@parc.power.net> 1996,1997
- Copyright (c) Andrew G. Morgan <morgan@kernel.org> 2000-2003
- Copyright (c) 2001 Andrew Morgan <morgan@kernel.org>
- Copyright (C) 1995 by Red Hat Software, Marc Ewing
- Copyright (c) 1996-8,2001 by Andrew G. Morgan <morgan@kernel.org>
- Copyright (C) 1998,2001 Andrew G. Morgan <morgan@kernel.org>

**modules/pam_unix**

- Written by Marek Michalkiewicz <marekm@i17linuxb.ists.pwr.wroc.pl>,
- written by Colin Plumb in 1993, no copyright is claimed.
- Copyright Elliot Lee, 1996.  All rights reserved.
- Copyright Jan Rękorajski, 1999.  All rights reserved.
- Copyright Alexander O. Yuriev, 1996.  All rights reserved.
- Copyright (C) 1996.
- Copyright (c) Jan Rękorajski, 1999.
- Copyright (c) Red Hat, Inc., 2007, 2008.
- Copyright (c) Jan Rękorajski 1999.
- Copyright (c) Andrew G. Morgan 1996-8.
- Copyright (c) Alex O. Yuriev, 1996.
- Copyright (c) Cristian Gafton 1996.
- Copyright (c) Red Hat, Inc. 1996, 2007, 2008.
- Copyright (c) Red Hat, Inc. 2007.
- Copyright (c) Andrew G. Morgan, 1996. All rights reserved
- Copyright (c) Red Hat, Inc., 2007,2008. All rights reserved
- Copyright (c) Red Hat, Inc., 2007, 2008. All rights reserved

**modules/pam_limits**

- Copyright (c) Cristian Gafton, 1996-1997, <gafton@redhat.com>

**modules/pam_env**

- Written by Dave Kinchlea <kinch@kinch.ark.com> 1997/01/31
- Copyright (c) 2020-2022 Dmitry V. Levin <ldv@altlinux.org>
- Copyright (c) 2022 Stefan Schubert <schubi@suse.de>

**modules/pam_umask, pam_shells, pam_nologin, pam_rootok, pam_localuser, pam_faildelay, pam_echo, pam_warn, pam_debug, pam_permit, pam_deny**

- Copyright (c) 2005, 2006, 2007, 2010, 2013 Thorsten Kukuk <kukuk@thkukuk.de>
- Written by Michael K. Johnson <johnsonm@redhat.com> 1996/10/24
- Copyright (c) 2020 Dmitry V. Levin <ldv@altlinux.org>
- Written by Andrew Morgan <morgan@linux.kernel.org> 1996/3/11
- Copyright 2001, 2004 Red Hat, Inc.
- Copyright (c) 2006 Thorsten Kukuk <kukuk@thkukuk.de>
- Portions Copyright (c) 2005 Darren Tucker <dtucker at zip com au>.
- Copyright (c) 2005, 2006 Thorsten Kukuk <kukuk@suse.de>
- Written by Andrew Morgan <morgan@kernel.org> 2001/02/04
- Written by Andrew Morgan <morgan@parc.power.net> 1996/3/11

Files without a notice of their own fall under Linux-PAM's general notice.

### systemd

`crates/oxipam-core/src/modules/systemd.rs` is a port of
`src/login/pam_systemd.c` from systemd, which is under the GNU Lesser General
Public License, version 2.1 or later, the licence of this project. systemd's
source files name no individual holders; its authors are recorded in the
systemd repository's history.

### libaudit and libxcrypt

`crates/oxipam-client/src/audit.rs` writes the records that libaudit
(LGPL-2.1-or-later) writes, and `crates/oxipam-core/src/crypt.rs` makes and
checks the password hashes that libxcrypt (LGPL-2.1-or-later) does.

### Rust crates

The crates this builds against keep their own licences; `Cargo.lock` lists
them and `cargo metadata` shows each one's licence.

### The Paranoia Labs logo

`docs/brand/` holds Paranoia Labs' logo. It is the company's mark, shown
here to say whose project this is, and is not under the licence above.
