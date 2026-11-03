/* Command-line parsing for the scanner host. Parse and validate only: the
 * scan does no I/O and touches no globals. */
#include "svs_cli.h"

#include "client_product.h"
#include "parse_int.h"
#include "version.h"

#include <stdio.h>
#include <string.h>

/* One row per flag, so the parser and the help text cannot drift apart. */
typedef enum {
    FLAG_SET,      /* presence sets the int to 1 */
    FLAG_STR,      /* takes the next token */
    FLAG_COUNT,    /* optional number; bare flag means `bare` */
} FlagKind;

typedef struct {
    const char *name;
    const char *alias;
    FlagKind kind;
    size_t offset;
    int bare;
    const char *arg;
    const char *help;
} FlagSpec;

#define FLAG_AT(cli, spec, type) (*(type *)((char *)(cli) + (spec)->offset))
#define OFF(field) offsetof(SvsCli, field)

static const FlagSpec FLAGS[] = {
    {"--help", "-h", FLAG_SET, OFF(help), 0, NULL, "print this list and exit"},
    {"--version", NULL, FLAG_SET, OFF(version), 0, NULL, "print version and protocol, then exit"},
    {"--audit", NULL, FLAG_STR, OFF(audit), 0, "<manifest|diff|->",
     "audit a manifest or a unified diff; exit 1 on a finding, 2 when it could not complete"},
    {"--known-answers", NULL, FLAG_SET, OFF(known_answers), 0, NULL,
     "audit pins whose advisory is known; exit 1 on a wrong answer, 2 when one could not be checked"},
    {"--json", NULL, FLAG_SET, OFF(json), 0, NULL, "--audit output as JSON"},
    {"--sarif", NULL, FLAG_SET, OFF(sarif), 0, NULL, "--audit output as a SARIF 2.1.0 log"},
    {"--setup", NULL, FLAG_SET, OFF(setup), 0, NULL, "print this device's id, then exit"},
    {"--repair", NULL, FLAG_SET, OFF(repair), 0, NULL, "delete the cached index; it downloads again"},
    {"--uninstall", NULL, FLAG_SET, OFF(uninstall), 0, NULL,
     "remove this install and its MCP entries"},
    {"--refresh-keys", NULL, FLAG_SET, OFF(refresh_keys), 0, NULL, "make new keys here, upload the public ones"},
    {"--offline", NULL, FLAG_SET, OFF(offline), 0, NULL, "send no request and do not update"},
    {"--check-hop", NULL, FLAG_COUNT, OFF(check_hop), 10, "[n]", "time n hops (default 10)"},
    {"--verify", NULL, FLAG_SET, OFF(verify), 0, NULL, "verify the key upload"},
    {"--compat", NULL, FLAG_SET, OFF(compat), 0, NULL, "print the client/server verdict, exit 0/1"},
    {"--usage", NULL, FLAG_SET, OFF(usage), 0, NULL, "print this account's allowance"},
};

#define FLAG_N (sizeof(FLAGS) / sizeof(FLAGS[0]))

static const FlagSpec *flag_for(const char *token) {
    for (size_t f = 0; f < FLAG_N; f++) {
        if (strcmp(token, FLAGS[f].name) == 0) return &FLAGS[f];
        if (FLAGS[f].alias && strcmp(token, FLAGS[f].alias) == 0) return &FLAGS[f];
    }
    return NULL;
}

/* A number, not the next flag: "--check-hop --audit m" leaves the manifest
 * alone and takes the flag's own default. */
static int takes_number(int argc, char *argv[], int i) {
    return i + 1 < argc && parse_whole_number(argv[i + 1], strlen(argv[i + 1])) > 0;
}

/* The index of the last token the flag consumed, or -1 when a value flag
 * has nothing to take. */
static int apply_flag(const FlagSpec *spec, SvsCli *cli, int argc, char *argv[], int i) {
    switch (spec->kind) {
    case FLAG_SET:
        FLAG_AT(cli, spec, int) = 1;
        return i;
    case FLAG_STR:
        if (i + 1 >= argc) return -1;
        FLAG_AT(cli, spec, const char *) = argv[i + 1];
        return i + 1;
    default:
        if (!takes_number(argc, argv, i)) {
            FLAG_AT(cli, spec, int) = spec->bare;
            return i;
        }
        FLAG_AT(cli, spec, int) = parse_whole_number(argv[i + 1], strlen(argv[i + 1]));
        return i + 1;
    }
}

void svs_cli_usage(FILE *out) {
    (void)fprintf(out, "usage: %s [options]\n\n"
                 "With no options the binary serves MCP over stdio.\n\n",
            client_product_name(CLIENT_PRODUCT_SVS));
    for (size_t f = 0; f < FLAG_N; f++) {
        char left[48];
        (void)snprintf(left, sizeof(left), "%s%s%s %s", FLAGS[f].name,
                 FLAGS[f].alias ? ", " : "", FLAGS[f].alias ? FLAGS[f].alias : "",
                 FLAGS[f].arg ? FLAGS[f].arg : "");
        (void)fprintf(out, "  %-34s %s\n", left, FLAGS[f].help);
    }
}

int svs_cli_early_exit(const SvsCli *cli, const char *version) {
    /* An unrecognised flag warns rather than refuses: callers that drive
     * the binary with extra arguments keep working. */
    if (cli->unknown_flag)
        (void)fprintf(stderr, "%s: unknown option %s (try --help)\n",
                client_product_name(CLIENT_PRODUCT_SVS), cli->unknown_flag);
    if (cli->help) {
        svs_cli_usage(stdout);
        return 1;
    }
    if (cli->version) {
        printf("%s %s (protocol %d.%d, floor %d)\n", client_product_name(CLIENT_PRODUCT_SVS),
               version, SKYTALE_PROTOCOL_FMT_MAJOR, SKYTALE_PROTOCOL_FMT_MINOR,
               SKYTALE_PROTOCOL_FMT_FLOOR);
        return 1;
    }
    return 0;
}

void svs_cli_parse(int argc, char *argv[], SvsCli *cli) {
    memset(cli, 0, sizeof(*cli));
    /* --version and --help win wherever they appear, including where the
     * scan below would take one as another flag's value. */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) cli->version = 1;
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) cli->help = 1;
    }
    for (int i = 1; i < argc; i++) {
        const FlagSpec *spec = flag_for(argv[i]);
        if (!spec) {
            /* Only a flag-shaped token is wrong: a bare word is a value the
             * scan already consumed. */
            if (!cli->unknown_flag && argv[i][0] == '-' && argv[i][1] != '\0')
                cli->unknown_flag = argv[i];
            continue;
        }
        int last = apply_flag(spec, cli, argc, argv, i);
        if (last < 0) {
            cli->missing_value = spec->name;
            continue;
        }
        i = last;
    }
}

/* One row per mode, in precedence order: the first row whose field is set
 * names the mode. */
typedef struct {
    SvsMode mode;
    size_t offset;
    int pointer;     /* 1 when the field is a const char *, 0 for an int */
} ModeSpec;

static const ModeSpec MODES[] = {
    {SVS_MODE_SETUP,        OFF(setup),              0},
    {SVS_MODE_UNINSTALL,    OFF(uninstall),          0},
    {SVS_MODE_REPAIR,       OFF(repair),             0},
    {SVS_MODE_REFRESH_KEYS, OFF(refresh_keys),       0},
    {SVS_MODE_COMPAT,       OFF(compat),             0},
    {SVS_MODE_VERIFY,       OFF(verify),             0},
    {SVS_MODE_USAGE,        OFF(usage),              0},
    {SVS_MODE_CHECK_HOP,    OFF(check_hop),          0},
    {SVS_MODE_AUDIT,        OFF(audit),              1},
    {SVS_MODE_KNOWN_ANSWERS, OFF(known_answers),     0},
};

SvsMode svs_cli_mode(const SvsCli *cli) {
    for (size_t m = 0; m < sizeof(MODES) / sizeof(MODES[0]); m++) {
        const void *field = (const char *)cli + MODES[m].offset;
        int selected = MODES[m].pointer ? *(const char *const *)field != NULL
                                        : *(const int *)field > 0;
        if (selected) return MODES[m].mode;
    }
    return SVS_MODE_MCP;
}

int svs_cli_validate(SvsCli *cli, char *err, size_t err_len) {
    if (cli->missing_value) {
        (void)snprintf(err, err_len, "%s needs a value", cli->missing_value);
        return -1;
    }
    return 0;
}
