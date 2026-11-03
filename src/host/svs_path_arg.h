/*
 * The 'path' argument of audit and scan, read here in the host.
 *
 * The planner is sandboxed with no way to open a file, so a call naming a
 * manifest by its path is rewritten before it is relayed: this host opens
 * the file read-only, checks it is a regular file no larger than
 * SVS_PATH_ARG_MAX, and passes its contents as 'manifest' with 'path'
 * dropped. For audit, a call with no 'filename' gets the path's last
 * component as one, so the format can still be told from the name. The
 * planner never sees the path.
 */
#ifndef SKYTALE_SVS_PATH_ARG_H
#define SKYTALE_SVS_PATH_ARG_H

#include <stddef.h>

#include "json_rpc.h"
#include "strbuf.h"

/* The largest manifest read from a path. */
#define SVS_PATH_ARG_MAX (64u << 20)

typedef enum {
    SVS_PATH_ARG_NONE = 0,     /* no 'path': relay the call as it came */
    SVS_PATH_ARG_INLINED = 1,  /* `call` holds the rewritten request line */
    SVS_PATH_ARG_REFUSED = -1, /* `out` holds the tool answer saying why */
} SvsPathArg;

/* For the request line `line` of the tools/call `req` (audit when
 * `is_audit`, else scan). */
SvsPathArg svs_path_arg_inline(const char *line, size_t len, const JsonRpcReq *req,
                               int is_audit, Strbuf *call, Strbuf *out);

#endif /* SKYTALE_SVS_PATH_ARG_H */
