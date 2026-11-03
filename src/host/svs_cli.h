#ifndef SKYTALE_SVS_CLI_H
#define SKYTALE_SVS_CLI_H

#include <stddef.h>
#include <stdio.h>

/* The scanner host's command line. svs_cli_parse is a pure scan (no I/O,
 * no globals); svs_cli_validate applies the cross-flag rules and sets
 * main() owns all dispatch and side effects. */
typedef struct {
    int version;                 /* --version */
    int help;                    /* --help, -h */
    int setup;                   /* --setup */
    int repair;                  /* --repair */
    int uninstall;               /* --uninstall */
    int refresh_keys;            /* --refresh-keys */
    int offline;                 /* --offline: no request leaves, no update */
    int check_hop;               /* --check-hop [N]; bare flag -> 10, absent -> 0 */
    int verify;                  /* --verify */
    int compat;                  /* --compat */
    int usage;                   /* --usage: print the account's allowance */
    const char *audit;           /* --audit <manifest|-> */
    int known_answers;           /* --known-answers: the spot checks (audit_known.h) */
    int json;                    /* --json: --audit prints JSON */
    int sarif;                   /* --sarif: --audit prints a SARIF 2.1.0 log */
    /* What the scan could not make sense of, reported by
     * svs_cli_validate so the parse itself stays free of I/O. */
    const char *missing_value;
    const char *unknown_flag;
} SvsCli;

/* The one thing a command line selects. --help and --version are taken by
 * svs_cli_early_exit before any mode is considered. */
typedef enum {
    SVS_MODE_MCP = 0,   /* no mode flag: MCP over stdio */
    SVS_MODE_SETUP,
    SVS_MODE_UNINSTALL,
    SVS_MODE_REPAIR,
    SVS_MODE_REFRESH_KEYS,
    SVS_MODE_COMPAT,
    SVS_MODE_VERIFY,
    SVS_MODE_USAGE,
    SVS_MODE_CHECK_HOP,
    SVS_MODE_AUDIT,
    SVS_MODE_KNOWN_ANSWERS,
} SvsMode;

void svs_cli_parse(int argc, char *argv[], SvsCli *cli);

/* The mode `cli` selects; precedence is the declaration order above. */
SvsMode svs_cli_mode(const SvsCli *cli);

void svs_cli_usage(FILE *out);

/* --help, --version and the warning for an unrecognised flag, before any
 * initialisation. Returns 1 when the caller should exit 0. */
int svs_cli_early_exit(const SvsCli *cli, const char *version);

/* 0 when the flags are coherent; -1 with a message in err. */
int svs_cli_validate(SvsCli *cli, char *err, size_t err_len);

#endif /* SKYTALE_SVS_CLI_H */
