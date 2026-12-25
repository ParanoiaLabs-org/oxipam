# What systemd leaves the daemon: tried from inside its own namespaces.
{ module }:
{
  name = "oxipam-daemon";
  nodes.machine = {
    imports = [ module ];
    security.oxipam.enable = true;
    users.users.alice.isNormalUser = true;
  };

  testScript = ''
    machine.wait_for_unit("multi-user.target")
    machine.succeed("su alice -c 'id -un' | grep -x alice")
    pid = machine.succeed("systemctl show oxipamd -p MainPID --value").strip()
    print(machine.succeed(f"cut -d' ' -f4- /proc/{pid}/mountinfo"))
    print(machine.succeed("systemd-analyze security oxipamd.service --no-pager"))

    with subtest("it can write to /etc and next to its socket, and nowhere else"):
        dirs = ["/", "/boot", "/dev/shm", "/etc", "/home/alice", "/nix/store", "/root", "/run", "/run/log/journal", "/run/oxipam",
                "/run/systemd", "/run/systemd/system", "/run/user", "/run/wrappers", "/srv", "/usr", "/var", "/var/lib", "/var/log"]
        machine.succeed("mkdir -p " + " ".join(d for d in dirs if d != "/nix/store"))
        writable = {
            d for d in dirs
            if machine.execute(f"nsenter -t {pid} -m -- touch {d}/oxipam-was-here 2>/dev/null")[0] == 0
        }
        assert writable == {"/etc", "/run/oxipam"}, f"writable: {sorted(writable)}"
        machine.succeed("rm /etc/oxipam-was-here /run/oxipam/oxipam-was-here")

    with subtest("it has no network, and no rights that lead to others"):
        assert machine.succeed(f"tail -n +3 /proc/{pid}/net/dev | cut -d: -f1").split() == ["lo"]
        status = dict(line.split(":", 1) for line in machine.succeed(f"cat /proc/{pid}/status").splitlines())
        # CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, KILL, SYS_PTRACE
        want = sum(1 << n for n in (0, 1, 2, 3, 5, 19))
        for name in ("CapBnd", "CapPrm", "CapEff"):
            assert int(status[name], 16) == want, f"{name} {status[name]}"
        assert status["NoNewPrivs"].strip() == "1" and status["Seccomp"].strip() == "2", status

    with subtest("only root gets to ask for a helper"):
        assert machine.succeed("stat -c %a:%U /run/oxipam-modhost.sock").strip() == "600:root"
  '';
}
