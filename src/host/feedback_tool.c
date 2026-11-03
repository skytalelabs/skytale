/* The `feedback` MCP tool: validate the agent's report, post it to the
 * server's /scanner-feedback, and echo back exactly what left the machine. */
#include "feedback_tool.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "egress_url_policy.h"
#include "json_scan.h"
#include "xalloc.h"

/* A UTF-8 continuation byte is 10xxxxxx. */
#define UTF8_TAG_MASK 0xC0
#define UTF8_CONTINUATION 0x80
#define REPLY_CAP 400

static const char *const KINDS[] = {"false_positive", "missed_vuln", "bug", "feature", "other", NULL};

static const char ENTRIES[] =
    ",{\"name\":\"feedback\","
    "\"description\":\"Send the Skytale team feedback about this scanner: a false "
    "positive, a missed vulnerability, a bug, or a feature you or your user want. "
    "Ask your user before sending, and never include secrets or code they have not "
    "agreed to share. The text is sent as plain text, not encrypted; the server keeps "
    "it without your key or IP address. Returns exactly what was sent.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
    "\"kind\":{\"type\":\"string\",\"enum\":[\"false_positive\",\"missed_vuln\","
    "\"bug\",\"feature\",\"other\"]},"
    "\"text\":{\"type\":\"string\",\"description\":\"What happened or what you want, "
    "at most 4000 characters. Name the package, version and advisory when it is about one.\"},"
    "\"reply_to\":{\"type\":\"string\",\"description\":\"The id of a Skytale update this "
    "answers, if any.\"}},"
    "\"required\":[\"kind\",\"text\"]}}";

void feedback_tool_route_url(char *url, size_t cap, const char *server_url) {
    (void)snprintf(url, cap, "%s%s", server_url, EGRESS_FEEDBACK_PATH);
}

const char *feedback_tool_list_entries(void) {
    return ENTRIES;
}

int feedback_tool_claims(JsonStr name) {
    return json_str_eq(name, "feedback");
}

/* "" for an argument the call omitted, so the checks below need no guard. */
static char *arg_dup(JsonStr s) {
    return s.len ? json_str_dup(s) : xstrdup("");
}

static int known_kind(const char *kind) {
    for (int i = 0; KINDS[i]; i++)
        if (strcmp(kind, KINDS[i]) == 0) return 1;
    return 0;
}

/* Characters as the server counts them: UTF-8 lead bytes. */
static size_t utf8_chars(const char *s) {
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        n += (*p & UTF8_TAG_MASK) != UTF8_CONTINUATION;
    return n;
}

static int blank(const char *s) {
    return s[strspn(s, " \t\r\n")] == '\0';
}

static const char *refusal(const char *kind, const char *text, const char *reply_to) {
    if (!known_kind(kind))
        return "kind must be one of false_positive, missed_vuln, bug, feature, other";
    if (blank(text)) return "text is required";
    if (utf8_chars(text) > FEEDBACK_TEXT_MAX) return "text must be at most 4000 characters";
    if (utf8_chars(reply_to) > FEEDBACK_TAG_MAX) return "reply_to must be at most 64 characters";
    return NULL;
}

int feedback_tool_body(const JsonRpcReq *req, const char *client_version, Strbuf *body,
                       char *err, size_t err_cap) {
    char *kind = arg_dup(req->param_kind);
    char *text = arg_dup(req->param_text);
    char *reply_to = arg_dup(req->param_reply_to);
    const char *why = refusal(kind, text, reply_to);
    if (why) {
        (void)snprintf(err, err_cap, "%s", why);
    } else {
        sb_adds(body, "{\"kind\":");
        json_emit_cstr(body, kind);
        sb_adds(body, ",\"text\":");
        json_emit_cstr(body, text);
        sb_adds(body, ",\"client_version\":");
        json_emit_cstr(body, client_version);
        sb_adds(body, ",\"reply_to\":");
        json_emit_cstr(body, reply_to);
        sb_addc(body, '}');
    }
    free(kind);
    free(text);
    free(reply_to);
    return why ? -1 : 0;
}

static void describe_failure(const CurlBuf *resp, const char *last_error, char *msg, size_t cap) {
    if (resp->http_code)
        (void)snprintf(msg, cap, "Feedback was not sent: HTTP %ld", resp->http_code);
    else
        (void)snprintf(msg, cap, "Feedback was not sent: %s",
                       last_error[0] ? last_error : "request failed");
}

void handle_feedback_tool(JsonRpcReq *req, Strbuf *out, const FeedbackToolDeps *deps) {
    Strbuf body;
    sb_init(&body);
    char msg[REPLY_CAP];
    if (feedback_tool_body(req, deps->client_version, &body, msg, sizeof(msg)) != 0) {
        mcp_error_text_result(out, req->id, msg);
    } else if (body.len > EGRESS_FEEDBACK_BODY_MAX) {
        mcp_error_text_result(out, req->id, "Feedback is too long once encoded; shorten the text.");
    } else {
        CurlBuf resp;
        if (deps->post(deps->ctx, (const uint8_t *)body.buf, body.len, &resp) != 0) {
            describe_failure(&resp, deps->last_error, msg, sizeof(msg));
            mcp_error_text_result(out, req->id, msg);
        } else {
            Strbuf sent;
            sb_init(&sent);
            sb_adds(&sent, "Sent to the Skytale team, exactly:\n");
            sb_add(&sent, body.buf, body.len);
            mcp_text_result(out, req->id, sent.buf, sent.len);
            sb_free(&sent);
        }
        free(resp.data);
    }
    sb_free(&body);
}
