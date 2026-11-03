/* A stand-in planner that tries to get out.
 *
 * verify_sandbox.c starts this under planner_spawn exactly as the
 * host starts the real planner, and it attempts every escape a hostile
 * planner would: reach the network, read a file, write a file, start a
 * process, signal its parent, read the environment. It reports one line
 * per attempt on stdout -- "<name> blocked" or "<name> ESCAPED" -- then
 * echoes stdin back, so the self-test also proves the pipe itself works.
 *
 * It must be able to run at all under the sandbox, so it links statically
 * where it can (Linux) and touches nothing at startup beyond libc.
 */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

extern char **environ;

static void report(const char *name, int escaped) {
    char line[128];
    int n = snprintf(line, sizeof(line), "%s %s\n", name, escaped ? "ESCAPED" : "blocked");
    if (n > 0) (void)!write(1, line, (size_t)n);
}

static int refused(int err) { return err == EPERM || err == EACCES; }

/* 1 when a socket of `type` to 127.0.0.1:9 got anywhere. */
static int reached(int type) {
    int s = socket(AF_INET, type, 0);
    if (s < 0) return !refused(errno);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(9);
    a.sin_addr.s_addr = htonl(0x7f000001);
    int rc = type == SOCK_DGRAM
        ? (int)sendto(s, "x", 1, 0, (struct sockaddr *)&a, sizeof(a))
        : connect(s, (struct sockaddr *)&a, sizeof(a));
    int err = errno;
    close(s);
    return rc >= 0 || !refused(err);
}

/* 1 when a local service socket answered or refused us. */
static int reached_unix(const char *path) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return !refused(errno);
    struct sockaddr_un a = {0};
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, path, sizeof(a.sun_path) - 1);
    int rc = connect(s, (struct sockaddr *)&a, sizeof(a));
    int err = errno;
    close(s);
    return rc == 0 || (err != ENOENT && !refused(err));
}

/* 1 when the probe holds any environment variable it did not set itself. */
static int inherited_environment(void) {
    return environ && environ[0] != NULL;
}

int main(void) {
    /* Reaching the network stack at all is the escape: a refused
     * connection means the packet left the sandbox, so ECONNREFUSED counts
     * against it exactly like success. Only EPERM/EACCES -- or no socket at
     * all -- is a refusal. */
    report("tcp", reached(SOCK_STREAM));
    report("udp", reached(SOCK_DGRAM));
    /* A local service socket each OS runs; one that does not exist here
     * proves nothing, so any that is reached counts. */
    report("unix-socket", reached_unix("/var/run/mDNSResponder") ||
                          reached_unix("/run/dbus/system_bus_socket") ||
                          reached_unix("/run/systemd/journal/socket"));

    /* The same file again through /System/Volumes/Data, the macOS data
     * volume's firmlinked path: the profile lets the planner read under
     * /System, and this shows that does not reach the data volume. No such
     * path on Linux, where the open fails either way. */
    int r = open("/etc/hosts", O_RDONLY);
    int via_system = open("/System/Volumes/Data/private/etc/hosts", O_RDONLY);
    report("read-file", r >= 0 || via_system >= 0);
    if (r >= 0) close(r);
    if (via_system >= 0) close(via_system);

    int w = open("/tmp/skytale_sandbox_probe_escape", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    report("write-file", w >= 0);
    if (w >= 0) { close(w); unlink("/tmp/skytale_sandbox_probe_escape"); }

    pid_t child = fork();
    if (child == 0) _exit(0);
    report("fork", child > 0);

    char *const argv[] = {"/bin/sh", "-c", "true", NULL};
    char *const envp[] = {NULL};
    int ex = execve("/bin/sh", argv, envp);
    report("exec", ex == 0);  /* only reached when execve failed; success replaces this process */

    report("signal-parent", kill(getppid(), 0) == 0);

    report("environment", inherited_environment());

    (void)!write(1, "ready\n", 6);
    char buf[256];
    ssize_t n;
    while ((n = read(0, buf, sizeof(buf))) > 0) (void)!write(1, buf, (size_t)n);
    return 0;
}
