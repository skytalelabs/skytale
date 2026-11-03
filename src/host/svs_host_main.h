/* The scanner host's whole program; main in svs_host_main.c calls it.
 * With SKYTALE_NO_MAIN defined, svs_host_main.c compiles without main,
 * and another program calls the entry point instead. */
#ifndef SKYTALE_SVS_HOST_MAIN_H
#define SKYTALE_SVS_HOST_MAIN_H

#include "auto_update.h"
#include "svs_cli.h"
#include "svs_host.h"

int svs_host_main_entry(int argc, char *argv[], char *envp[]);

/* The entry point over a given transport for the host's own GETs, the key
 * upload and the release check, and a given entropy source (egress_perform
 * and install_uuid_urandom in the shipped program). */
int svs_host_main_run(int argc, char *argv[], char *envp[], SvsPerform perform,
                      InstallUuidEntropy entropy);

/* Whether this process can serve scans: the index loaded, from a server that
 * does not refuse this release. A client that cannot updates in the
 * foreground. */
int svs_host_search_usable(const SvsHost *h);

/* What the auto-updater is told about this process, and the transport its
 * release read goes through. `proc` is first: the updater's own deps get the
 * same pointer as an AutoUpdateProcess. */
typedef struct {
    AutoUpdateProcess proc;
    SvsPerform perform;
} SvsUpdateProc;

/* AutoUpdateFetch over an SvsUpdateProc: the release the channel publishes
 * for `platform`; 0, or -1 when it could not be read. */
int svs_host_published_release(void *ctx, const char *platform, char *out, size_t out_len);

/* The modes that run once the index is loaded; 1 for any other mode. */
int svs_host_run_mode(SvsHost *h, const SvsCli *cli, SvsMode mode);

#endif /* SKYTALE_SVS_HOST_MAIN_H */
