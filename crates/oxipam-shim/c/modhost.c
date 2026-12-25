/*
 * oxipam-modhost: the program the daemon starts to run PAM modules written
 * in C. Everything it does is in libpam.so.0 (crates/oxipam-shim, host.rs);
 * this file only gives that code a process to run in. Standard input is a
 * socket to the daemon; the arguments say what its modules may do
 * (crates/oxipam-shim/src/sandbox.rs).
 */
int oxipam_host_main(int fd, int argc, char **argv);

int main(int argc, char **argv)
{
    return oxipam_host_main(0, argc, argv);
}
