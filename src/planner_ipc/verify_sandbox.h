/* See verify_sandbox.c. */
#ifndef SKYTALE_VERIFY_SANDBOX_H
#define SKYTALE_VERIFY_SANDBOX_H

/* verify_sandbox.c's whole run: 0 when every escape was refused, 1 when
 * any was not, 2 when the probe cannot be found, 77 when it is missing and
 * `skip_when_missing`. */
int verify_sandbox_run(int argc, char **argv, int skip_when_missing);

#endif /* SKYTALE_VERIFY_SANDBOX_H */
