# Logging in, becoming root and what a session looks like afterwards, on
# stock NixOS and on NixOS with oxipam.
{ module }:
{
  name = "oxipam-login";

  # Generous: without KVM both machines run under software emulation.
  globalTimeout = 3 * 60 * 60;

  nodes =
    let
      common =
        { pkgs, lib, ... }:
        let
          # The key that nixpkgs' own tests use.
          inherit (import (pkgs.path + "/nixos/tests/ssh-keys.nix") pkgs) snakeOilPrivateKey snakeOilPublicKey;
        in
        {
          # sudo by asking an SSH agent: a C module from outside Linux-PAM
          # that reads the environment of the program that called PAM.
          security.pam.sshAgentAuth.enable = true;
          users.users.alice.openssh.authorizedKeys.keys = [ snakeOilPublicKey ];
          environment.etc."test-key".source = snakeOilPrivateKey;
          virtualisation.cores = 2;
          users.users.alice = {
            isNormalUser = true;
            password = "correct horse";
            extraGroups = [ "wheel" ];
          };
          users.users.bob = {
            isNormalUser = true;
            password = "battery staple";
          };
          security.sudo.wheelNeedsPassword = true;
          security.pam.loginLimits = [
            {
              domain = "alice";
              type = "soft";
              item = "nofile";
              value = "4242";
            }
          ];
          environment.sessionVariables.OXIPAM_TEST_VAR = "from-pam-env";
          services.openssh = {
            enable = true;
            settings.PasswordAuthentication = true;
            settings.KbdInteractiveAuthentication = true;
          };
          environment.systemPackages = [ pkgs.sshpass ];
          # Not on by default for these services; gives every login a kernel
          # keyring of its own.
          security.pam.services = lib.genAttrs [ "sshd" "login" ] (_: {
            rules.session.keyinit = {
              order = 10050;
              control = "optional";
              modulePath = "${pkgs.linux-pam}/lib/security/pam_keyinit.so";
              args = [ "force" "revoke" ];
            };
          });
          # libpam reports every stack function to the kernel's audit
          # system. With auditd running the records land in a file we can
          # compare. A large backlog: a slow machine must not drop any.
          security.audit.enable = true;
          security.audit.backlogLimit = 8192;
          security.auditd.enable = true;
        };
    in
    {
      stock = common;
      oxi = {
        imports = [
          common
          module
        ];
        security.oxipam.enable = true;
      };
    };

  testScript = ''
    import re
    from concurrent.futures import ThreadPoolExecutor

    def ssh(m, user, password, command):
        return m.execute(
            f"sshpass -p '{password}' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
            f"-o PreferredAuthentications=password,keyboard-interactive -o NumberOfPasswordPrompts=1 "
            f"{user}@localhost '{command}' 2>/dev/null"
        )

    def pam_journal(m):
        """The distinct PAM lines in the journal, as 'program: text', with
        numbers (process ids, user ids, ports) blanked."""
        out = m.succeed("journalctl -b --no-pager -o short | grep -E ': (pam_[a-z0-9_]+[(]|PAM )' || true")
        lines = set()
        for line in out.splitlines():
            # "Dec 24 13:00:00 host program[pid]: text"
            rest = line.split(None, 4)[4]
            program, text = rest.split(": ", 1)
            program = re.sub(r"\[[0-9]+\]$", "", program)
            # Linux-PAM's own helper program; oxipam's pam_unix checks
            # passwords itself.
            if program == "unix_chkpwd":
                continue
            lines.add(program + ": " + re.sub(r"[0-9]+", "N", text))
        # With stock PAM, systemd's (sd-pam) logs "session closed" itself,
        # moments before it is killed, and most of these lines get lost
        # (1 of 5 arrived in one run). So what stock would have logged is
        # filled in. oxipam's daemon writes the line: there it must be.
        if m is stock:
            for line in list(lines):
                opened = re.match(r"\(systemd\): (pam_unix\(systemd-user:session\): session )opened for user (\w+)", line)
                if opened:
                    lines.add(f"(sd-pam): {opened[1]}closed for user {opened[2]}")
        return sorted(lines)

    def pam_audit(m):
        """The distinct PAM records in the audit log: type, who wrote it
        (user and audit login id) and what it says. Process ids, session
        numbers and the directory of the program are left out."""
        out = m.succeed("grep -a 'op=PAM:' /var/log/audit/audit.log || true")
        records = set()
        # Not splitlines(): auditd appends translated fields after a
        # group separator character, which Python counts as a line end.
        for line in filter(None, out.split("\n")):
            kind = re.search(r"type=(\S+)", line)
            who = re.search(r" (uid=[0-9]+ auid=[0-9]+) ", line)
            text = re.search(r"msg='([^']*)'", line)
            assert kind and who and text, f"unexpected audit record: {line}"
            said = re.sub(r'exe="[^"]*/([^"/]+)"', r'exe="\1"', text.group(1))
            # Local terminals are recorded with the machine's own name.
            said = said.replace(f"hostname={m.name} ", "hostname=SELF ")
            records.add(f"{kind.group(1)} {who.group(1)} {said}")
        assert records, "no PAM records in the audit log: is auditing on?"
        return sorted(records)

    def observe(m):
        """Everything we compare between the two machines."""
        seen = {}

        def note(key, value):
            # Printed as it is collected, so a run that stops half way
            # still shows what it saw.
            seen[key] = value
            print(f"SEEN {m.name} {key}: {value!r}")

        # The driver waits five minutes for a guest's shell. Without KVM and
        # on a busy host that can be too short, so ask more than once.
        for _ in range(3):
            try:
                m.connect()
                break
            except RuntimeError:
                print(f"{m.name} is still booting")
        m.wait_for_unit("multi-user.target")
        m.wait_for_unit("sshd.service")

        # Passwords: right, wrong, unknown user.
        note("ssh alice ok", ssh(m, "alice", "correct horse", "id -un"))
        note("ssh alice wrong", ssh(m, "alice", "nope", "id -un")[0] != 0)
        note("ssh nobody", ssh(m, "mallory", "x", "id -un")[0] != 0)

        # What a session gets.
        note("env", ssh(m, "alice", "correct horse", "echo $OXIPAM_TEST_VAR"))
        note("env names", ssh(m, "alice", "correct horse", "env | cut -d= -f1 | sort | tr \"\\n\" \" \""))
        note("xdg", ssh(m, "alice", "correct horse", "env | grep -E \"^(XDG_|HOME=|DBUS_)\" | grep -v XDG_SESSION_ID | sort"))
        note("id", ssh(m, "alice", "correct horse", "id; umask"))
        note("nofile", ssh(m, "alice", "correct horse", "ulimit -Sn"))
        note("nofile bob", ssh(m, "bob", "battery staple", "ulimit -Sn"))
        note("loginuid", ssh(m, "alice", "correct horse", "cat /proc/self/loginuid"))
        # The kernel keyrings of the session (pam_keyinit), without numbers.
        note("keyrings", ssh(m, "alice", "correct horse", "tr -s \" \" </proc/keys | cut -d\" \" -f5- | sort"))
        note("caps", ssh(m, "alice", "correct horse", "grep -E \"^Cap(Inh|Amb|Bnd)\" /proc/self/status"))
        # The session logind knows: its properties, that the shell runs in
        # the session's own scope, and that its leader is sshd, not a helper.
        note("logind", ssh(
            m, "alice", "correct horse",
            "loginctl show-session $XDG_SESSION_ID -p Name -p Remote -p Service -p Class -p Type -p TTY -p Seat -p State; "
            "sed -e s/session-[0-9]*/session-N/ /proc/self/cgroup; "
            "ps -o comm= -p $(loginctl show-session $XDG_SESSION_ID -p Leader --value)",
        ))
        note("session id is numeric", ssh(m, "alice", "correct horse", "echo $XDG_SESSION_ID | grep -cE \"^[0-9]+$\""))
        note("runtime dir", ssh(m, "alice", "correct horse", "test -d /run/user/$(id -u) && stat -c %U /run/user/$(id -u)"))

        # sudo and su.
        note("sudo ok", ssh(m, "alice", "correct horse", "echo \"correct horse\" | sudo -S -p \"\" id -u"))
        note("sudo by agent", ssh(m, "alice", "correct horse",
            "eval `ssh-agent` >/dev/null; install -m600 /etc/test-key k; ssh-add -q k 2>&1; "
            "sudo -S -p none id -u </dev/null; kill $SSH_AGENT_PID; rm k"))
        note("sudo wrong", ssh(m, "alice", "correct horse", "echo wrong | sudo -S -p \"\" id -u")[0] != 0)
        note("sudo not allowed", ssh(m, "bob", "battery staple", "echo \"battery staple\" | sudo -S -p \"\" id -u")[0] != 0)
        note("su as root", m.execute("su alice -c 'id -un'"))
        note("su - env", m.execute("su - alice -c 'echo $OXIPAM_TEST_VAR'"))

        # Console login. The prompt may have scrolled away under late
        # kernel messages (slow machines), so ask getty for a fresh one.
        m.wait_until_succeeds("pgrep -f 'agetty.*tty1'")
        m.send_chars("\n")
        m.wait_until_tty_matches("1", "login: ")
        m.send_chars("alice\n")
        m.wait_until_tty_matches("1", "Password: ")
        m.send_chars("correct horse\n")
        m.wait_until_succeeds("pgrep -u alice bash")
        m.send_chars("(id -un; tty; echo $XDG_SEAT $XDG_VTNR $XDG_SESSION_TYPE $XDG_SESSION_CLASS; grep CapAmb /proc/self/status; ulimit -Sn) > /tmp/console 2>&1; echo $XDG_SESSION_ID > /tmp/console-session\n")
        m.wait_for_file("/tmp/console-session")
        note("console", m.succeed("cat /tmp/console"))
        note("console session", m.succeed(
            "s=$(cat /tmp/console-session); "
            "loginctl show-session $s -p Name -p Seat -p VTNr -p TTY -p Class -p Type -p Remote -p Service -p State; "
            "ps -o comm= -p $(loginctl show-session $s -p Leader --value)"
        ))

        # Changing a password on the console, then using the new one.
        m.send_chars("passwd\n")
        m.wait_until_tty_matches("1", "Current password: ")
        m.send_chars("correct horse\n")
        m.wait_until_tty_matches("1", "New password: ")
        m.send_chars("tr0ub4dor and 3\n")
        m.wait_until_tty_matches("1", "Retype new password: ")
        m.send_chars("tr0ub4dor and 3\n")
        m.wait_until_tty_matches("1", "password updated successfully")
        note("new password works", ssh(m, "alice", "tr0ub4dor and 3", "id -un"))
        note("old password is gone", ssh(m, "alice", "correct horse", "id -un")[0] != 0)

        # Logging out ends the session.
        m.send_chars("exit\n")
        m.wait_until_fails("pgrep -u alice bash")
        m.wait_until_succeeds("! loginctl show-session $(cat /tmp/console-session) -p State --value | grep -qx active")
        note("after logout", m.succeed("loginctl list-sessions --no-legend | grep -c tty1 || true"))

        # What PAM wrote to the journal: which program said what. Once the
        # users' service managers are gone, so that their lines are in.
        m.wait_until_succeeds("test -z \"$(loginctl list-users --no-legend)\"", timeout=300)
        note("journal", pam_journal(m))
        note("audit", pam_audit(m))
        return seen

    start_all()
    # Both machines at once: they share nothing, and one round of logins
    # takes minutes where there is no KVM.
    with ThreadPoolExecutor(max_workers=2) as pool:
        a, b = pool.map(observe, [stock, oxi])

    with subtest("the sandbox for C modules takes effect on this kernel"):
        helper = oxi.succeed("grep -A1 -x -- --modhost /etc/oxipam/oxipamd.conf | tail -n1").strip()
        print(oxi.succeed(f"{helper} --check listed write=/etc"))
        # What a C module could reach otherwise is there to be hidden.
        oxi.succeed("test -S /run/dbus/system_bus_socket")

    with subtest("the daemon is held to little, and C modules do not run under it"):
        # sudo by SSH agent above ran a C module in a helper.
        journal = oxi.succeed("journalctl --no-pager -b")
        assert "no helper from" not in journal, "the helper socket did not answer"
        started = oxi.succeed("systemctl show oxipam-modhost.socket -p NAccepted --value").strip()
        print(f"helpers started by the socket: {started}")
        assert int(started) > 0
        about = [line for line in journal.splitlines() if "systemd[1]" in line and "oxipam-modhost@" in line]
        assert not about, f"journal lines for helpers that only did their work: {about}"
        assert "Started Helper that runs C modules" not in journal
        oxi.fail("systemctl list-units --no-legend --failed | grep oxipam")

    with subtest("with the daemon stopped, root callers start an engine of their own"):
        oxi.succeed("systemctl stop oxipamd.service")
        oxi.succeed("su alice -c 'id -un' | grep -x alice")
        status, out = ssh(oxi, "alice", "tr0ub4dor and 3", "id -un")
        assert (status, out.strip()) == (0, "alice"), (status, out)
        status, out = ssh(oxi, "alice", "tr0ub4dor and 3", "echo \"tr0ub4dor and 3\" | sudo -S -p \"\" id -u")
        assert (status, out.strip()) == (0, "0"), (status, out)
        assert ssh(oxi, "alice", "wrong", "id -un")[0] != 0
        oxi.succeed("journalctl --no-pager | grep -q 'private engine started'")
        oxi.succeed("systemctl start oxipamd.service")
        oxi.succeed("su alice -c 'id -un' | grep -x alice")

    # The oxipam machine really runs oxipam.
    oxi.succeed("systemctl is-active oxipamd.service")
    oxi.succeed("ldd $(readlink -f /run/current-system/sw/bin/login) | grep -q oxide-pam")
    stock.fail("systemctl is-active oxipamd.service")

    different = {k: (a[k], b[k]) for k in a if a[k] != b[k]}
    for k, (x, y) in different.items():
        print(f"DIFFERENT {k}:\n  stock: {x!r}\n  oxi:   {y!r}")
    assert not different, f"{len(different)} observations differ: {sorted(different)}"
  '';
}
