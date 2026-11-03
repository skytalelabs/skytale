/* The command-line modes of the scanner host that are not the MCP loop.
 * Each returns the process exit status. */
#ifndef SKYTALE_SVS_HOST_MODES_H
#define SKYTALE_SVS_HOST_MODES_H

#include "svs_cli.h"
#include "svs_host.h"

/* The three statuses an audit on the command line returns, the same three
 * audit_exit_code names inside the planner: a CI job gates on 1, so a run
 * that never completed (a planner that died, a server error, a spent
 * allowance, --offline) must not look like a finding. */
typedef enum {
    SVS_EXIT_OK = 0,          /* the audit ran and found nothing */
    SVS_EXIT_FINDINGS = 1,    /* the audit ran and a pin is affected */
    SVS_EXIT_INCOMPLETE = 2,  /* the audit could not be completed */
} SvsExitCode;

/* `--setup`: this host's and user's fingerprint, one hex line on stdout. */
int svs_run_setup(const char *user);

/* `--repair`: drop every re-fetchable cache file in the data dir. */
int svs_run_repair(const char *data_dir);

/* `--refresh-keys`: a clean keypair, uploaded. */
int svs_run_refresh_keys(SvsHost *h);

/* `--compat`: the client/server verdict against /snapshot. 0 only when compatible. */
int svs_run_compat(SvsHost *h);

/* `--verify`: forced key upload plus one verification hop. */
int svs_run_verify(SvsHost *h);

/* `--check-hop N`: N sequential probe hops, one verdict line each. */
int svs_run_check_hop(SvsHost *h, int rounds);

/* `--audit <file|->`: read the manifest here, have the planner audit the
 * text, print the document (JSON, or SARIF with --sarif) on stdout.
 * Returns an SvsExitCode. */
int svs_run_audit(SvsHost *h, const SvsCli *cli);

/* `--known-answers`: the fixed pins whose advisory is published, audited
 * through the same path an audit takes. The report on stdout; 0 when every
 * answer was the known one, 1 when any was not (audit_known.h), 2 when the
 * check could not run. */
int svs_run_known_answers(SvsHost *h);

#endif /* SKYTALE_SVS_HOST_MODES_H */
