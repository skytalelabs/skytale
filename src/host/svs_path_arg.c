/* See svs_path_arg.h. */
#include "svs_path_arg.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "json_scan.h"
#include "json_walk.h"
#include "mcp_tool_args.h"

typedef enum { READ_OK, READ_MISSING, READ_NOT_REGULAR, READ_TOO_LARGE, READ_UNREADABLE } ReadStatus;

/* O_NONBLOCK so a fifo cannot hang the open; the mode is checked on the
 * descriptor, so the answer is about the file that was opened. A failed
 * fstat leaves the mode zeroed, which is not a regular file either. The
 * size is the one fstat reports; a file still growing is read to its end. */
static ReadStatus read_manifest(const char *path, Strbuf *sb) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? READ_MISSING : READ_UNREADABLE;
    struct stat st;
    memset(&st, 0, sizeof(st));
    (void)fstat(fd, &st);
    ReadStatus rs = READ_OK;
    if (!S_ISREG(st.st_mode)) rs = READ_NOT_REGULAR;
    else if ((unsigned long long)st.st_size > SVS_PATH_ARG_MAX) rs = READ_TOO_LARGE;
    char chunk[8192];
    ssize_t got = 0;
    while (rs == READ_OK && (got = read(fd, chunk, sizeof(chunk))) > 0) sb_add(sb, chunk, (size_t)got);
    if (rs == READ_OK && got < 0) rs = READ_UNREADABLE;
    (void)close(fd);
    return rs;
}

static const char *read_reason(ReadStatus rs) {
    switch (rs) {
    case READ_MISSING: return "no such file";
    case READ_NOT_REGULAR: return "not a regular file";
    case READ_TOO_LARGE: return "larger than 64 MiB";
    default: return "cannot be read";
    }
}

static void refuse(Strbuf *out, int64_t id, const char *path, ReadStatus rs) {
    Strbuf msg;
    sb_init(&msg);
    sb_adds(&msg, "Error: cannot read path ");
    sb_adds(&msg, path);
    sb_adds(&msg, ": ");
    sb_adds(&msg, read_reason(rs));
    sb_adds(&msg, ". Give the path of a manifest file on this machine, "
                  "or pass its contents as 'manifest'.");
    mcp_tool_text(out, id, sb_cstr(&msg));
    sb_free(&msg);
}

static const char *last_component(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* The call again, with the arguments' 'path' and 'manifest' members
 * replaced by the file's contents as 'manifest'. 0 when the line does not
 * have the shape json_parse_rpc already accepted. */
static int rebuild(const char *line, size_t len, const JsonRpcReq *req, const char *filename,
                   const Strbuf *manifest, Strbuf *call) {
    JsonStr doc = {line, len}, params, name, args, key, val;
    if (!json_walk_find(doc, "params", &params) || !json_walk_find(params, "name", &name) ||
        !json_walk_find(params, "arguments", &args))
        return 0;
    JsonWalk w = json_walk(args);
    if (!json_walk_open(&w, '{')) return 0;
    sb_adds(call, "{\"jsonrpc\":\"2.0\",\"id\":");
    json_emit_int(call, req->id);
    sb_adds(call, ",\"method\":\"tools/call\",\"params\":{\"name\":");
    sb_add(call, name.ptr, name.len);
    sb_adds(call, ",\"arguments\":{\"manifest\":");
    json_emit_str(call, manifest->buf ? manifest->buf : "", manifest->len);
    if (filename) {
        sb_adds(call, ",\"filename\":");
        json_emit_cstr(call, filename);
    }
    while (json_walk_member(&w, &key, &val) == JSON_WALK_ITEM) {
        if (json_str_eq(key, "path") || json_str_eq(key, "manifest")) continue;
        sb_adds(call, ",\"");
        sb_add(call, key.ptr, key.len);
        sb_adds(call, "\":");
        sb_add(call, val.ptr, val.len);
    }
    sb_adds(call, "}}}");
    return 1;
}

SvsPathArg svs_path_arg_inline(const char *line, size_t len, const JsonRpcReq *req,
                               int is_audit, Strbuf *call, Strbuf *out) {
    if (req->param_path.len == 0) return SVS_PATH_ARG_NONE;
    char *path = json_str_dup(req->param_path);
    Strbuf manifest;
    sb_init(&manifest);
    ReadStatus rs = read_manifest(path, &manifest);
    SvsPathArg result = SVS_PATH_ARG_REFUSED;
    if (rs != READ_OK) {
        refuse(out, req->id, path, rs);
    } else {
        const char *filename = is_audit && req->param_filename.len == 0 ? last_component(path) : NULL;
        if (rebuild(line, len, req, filename, &manifest, call)) result = SVS_PATH_ARG_INLINED;
        else refuse(out, req->id, path, READ_UNREADABLE);
    }
    sb_free(&manifest);
    free(path);
    return result;
}
