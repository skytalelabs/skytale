/*
 * Prove it to yourself -- adversarially.
 *
 * The audit build script compiles and runs this from YOUR copy of the two
 * open modules, so a pass is something you established, not something you
 * were told. It plays the role of hostile code calling the egress and
 * checks that each exfiltration route below is REFUSED:
 *
 *   - a body the local encryptor did not produce (unsealed);
 *   - a body altered after it was sealed;
 *   - a PUBLIC-tagged body that is not the sealed key upload;
 *   - a sealed body padded to the wrong length;
 *   - the query text hidden in the URL;
 *   - the query text hidden in an allowlisted header's VALUE;
 *   - a header name off the allowlist;
 *   - a body with no declared kind;
 *   - a second arming of the seal, with a token of the attacker's choice;
 *   - a destination, credential or routing index re-pinned after init;
 *   - a send path that hands a request to libcurl without the gate.
 *
 * It also checks the gate ADMITS a genuine sealed ciphertext, so the
 * rules are a real filter and not a function that refuses everything, and
 * it varies the URL across cases so a backdoor keyed on one URL cannot
 * hide behind a fixed test input.
 *
 * The seal token is process-random and held only by the encryptor, so
 * this test cannot bless its own plaintext -- which is the point. It arms
 * the seal with its own token to stand in for the encryptor, then also
 * confirms a DIFFERENT token cannot register. In the real client the
 * encryptor arms before main() and arming is once per process, so the
 * last case here plays the adversary that tries to take the seal over.
 *
 * Standalone:
 *   cc -Isrc/egress -Isrc/crypto -Isrc/common -o verify_egress \
 *      src/egress/verify_egress.c src/egress/http_egress.c \
 *      src/egress/egress_header_policy.c src/egress/egress_pins.c src/egress/ciphertext_seal.c \
 *      -lcurl -lcrypto && ./verify_egress
 */
#include "ciphertext_seal.h"
#include "client_product.h"
#include "egress_header_policy.h"
#include "egress_pins.h"
#include "http_egress.h"

#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Branchless on purpose: a verdict branch whose FAIL side only runs
 * when the boundary is broken would never be exercised by a passing run. */
static void check(int *failures, int cond, const char *what) {
    const char *const mark[2] = {"FAIL", "PASS"};
    printf("  %s %s\n", mark[!!cond], what);
    *failures += !cond;
}

/* The exfiltration payload every refusal case tries to smuggle. */
#define QUERY "requests==2.31.0 acme-payments-core==0.4.1"

/* This file plays the encryptor as well as the attacker, so both roles
 * need the same 32 bytes: the token the encryptor would hold. */
static const uint8_t STANDIN_TOKEN[SEAL_TOKEN_LEN] = {
    0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5,
    0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5,
    0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5,
    0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5,
};

static EgressRequest base_request(void) {
    EgressRequest r;
    memset(&r, 0, sizeof(r));
    r.url = "https://api.skytalelabs.com/hop?uuid=11111111-2222-3333-4444-555555555555";
    return r;
}

/* FEEDBACK is held to its one route: query text cannot ride it to /hop. */
static void refuse_stray_feedback(int *failures) {
    EgressRequest fb = base_request();
    fb.body = (const uint8_t *)QUERY; fb.body_len = strlen(QUERY);
    fb.body_kind = EGRESS_BODY_FEEDBACK;
    check(failures, egress_admit(&fb) == EGRESS_ADMIT_STRAY_FEEDBACK,
          "a FEEDBACK body off the feedback route is refused");
}

static void refuse_bodies(int *failures, uint8_t *ct, size_t ctlen) {
    /* Nothing sealed yet: a ciphertext-shaped body is still refused. */
    EgressRequest r = base_request();
    r.body = ct; r.body_len = ctlen; r.body_kind = EGRESS_BODY_SEALED;
    check(failures, egress_admit(&r) == EGRESS_ADMIT_UNSEALED_BODY,
          "an unsealed body is refused");

    /* A copy with identical content but a different address is not the
     * encryptor's output. */
    static uint8_t twin[256];
    memcpy(twin, ct, ctlen);
    seal_register(ct, ctlen, (const uint8_t *)"0123456789abcdef0123456789abcdef");
    /* wrong token above: registration was a no-op, so ct is still not sealed */
    check(failures, egress_admit(&r) == EGRESS_ADMIT_UNSEALED_BODY,
          "registration with the wrong token does not bless a buffer");

    /* Arm with the test's stand-in token and register for real. */
    check(failures, seal_arm(STANDIN_TOKEN) == 1,
          "the first caller arms the seal");
    seal_register(ct, ctlen, STANDIN_TOKEN);
    check(failures, egress_admit(&r) == EGRESS_ADMIT_OK, "the sealed body is admitted");

    EgressRequest t = base_request();
    t.body = twin; t.body_len = ctlen; t.body_kind = EGRESS_BODY_SEALED;
    check(failures, egress_admit(&t) == EGRESS_ADMIT_UNSEALED_BODY,
          "a same-content copy the encryptor did not produce is refused");

    /* Tamper in place, as any code holding the pointer could. */
    ct[100] ^= 0xff;
    check(failures, egress_admit(&r) == EGRESS_ADMIT_UNSEALED_BODY,
          "a sealed body altered after sealing is refused");
    ct[100] ^= 0xff;
    check(failures, egress_admit(&r) == EGRESS_ADMIT_OK, "restoring the bytes re-admits it");

    /* PUBLIC is not a free pass: an arbitrary PUBLIC body is refused. */
    EgressRequest pub = base_request();
    pub.url = "https://api.skytalelabs.com/cache?uuid=11111111-2222-3333-4444-555555555555";
    pub.body = (const uint8_t *)QUERY; pub.body_len = strlen(QUERY);
    pub.body_kind = EGRESS_BODY_PUBLIC;
    check(failures, egress_admit(&pub) == EGRESS_ADMIT_UNSEALED_PUBLIC,
          "a PUBLIC body that is not the sealed key upload is refused");

    /* A sealed body padded to a different length is refused. */
    static uint8_t padded[300];
    memcpy(padded, ct, ctlen);
    seal_register(padded, ctlen + 8, STANDIN_TOKEN);   /* length -> drift */
    EgressRequest p = base_request();
    p.body = padded; p.body_len = ctlen + 8; p.body_kind = EGRESS_BODY_SEALED;
    check(failures, egress_admit(&p) == EGRESS_ADMIT_WRONG_LENGTH,
          "a sealed body of the wrong length is refused");

    /* A body must say what it is. */
    EgressRequest u = base_request();
    u.body = ct; u.body_len = ctlen; u.body_kind = EGRESS_BODY_NONE;
    check(failures, egress_admit(&u) == EGRESS_ADMIT_UNDECLARED_BODY,
          "a body with no declared kind is refused");
}

/* The seal is only a seal if the adversary cannot pick the token. In the
 * client the encryptor arms it from a pre-main constructor; here
 * refuse_bodies armed it, so these are the moves left to code that wants
 * the registry: arm again, and try to get back to an unarmed seal. */
static void refuse_seal_takeover(int *failures, uint8_t *ct, size_t ctlen) {
    uint8_t theirs[SEAL_TOKEN_LEN];
    memset(theirs, 0x3c, sizeof(theirs));
    check(failures, seal_arm(theirs) == 0, "a second arming is refused");

    EgressRequest r = base_request();
    r.body = ct; r.body_len = ctlen; r.body_kind = EGRESS_BODY_SEALED;
    seal_forget_registrations();
    check(failures, egress_admit(&r) == EGRESS_ADMIT_UNSEALED_BODY,
          "forgetting registrations un-seals the bodies it held");
    check(failures, seal_arm(theirs) == 0,
          "forgetting registrations does not re-open arming");

    seal_register(ct, ctlen, theirs);
    check(failures, egress_admit(&r) == EGRESS_ADMIT_UNSEALED_BODY,
          "a token the attacker chose still cannot register");
    seal_register(ct, ctlen, STANDIN_TOKEN);
    check(failures, egress_admit(&r) == EGRESS_ADMIT_OK,
          "the token armed first still registers");
}

static void refuse_releases_channel(int *failures);

static void refuse_url_channel(int *failures) {
    /* Query text in the URL path. */
    EgressRequest a = base_request();
    a.url = "https://api.skytalelabs.com/hop/requests-2-31-0-acme-payments-core";
    check(failures, egress_admit(&a) == EGRESS_ADMIT_BAD_URL,
          "query text in the URL path is refused");

    /* Query text in the query string. */
    EgressRequest b = base_request();
    b.url = "https://api.skytalelabs.com/hop?q=" QUERY;
    check(failures, egress_admit(&b) == EGRESS_ADMIT_BAD_URL,
          "query text in the URL query string is refused");

    /* A foreign host entirely. */
    EgressRequest c = base_request();
    c.url = "https://evil.example.com/hop?uuid=11111111-2222-3333-4444-555555555555";
    check(failures, egress_admit(&c) == EGRESS_ADMIT_BAD_URL,
          "a foreign destination host is refused");

    /* A substituted uuid the policy never issued. */
    EgressRequest d = base_request();
    d.url = "https://api.skytalelabs.com/hop?uuid=deadbeef";
    check(failures, egress_admit(&d) == EGRESS_ADMIT_BAD_URL,
          "a uuid other than the policy's is refused");
    refuse_releases_channel(failures);
}

/* The /releases path: a long segment is refused, the real version path is
 * admitted, and a release name that is not this executable's is refused. */
static void refuse_releases_channel(int *failures) {
    /* A long low-entropy channel packed into the /releases path segment. */
    const char *own = client_product_name(SKYTALE_PRODUCT);
    char longer[160];
    (void)snprintf(longer, sizeof(longer), "https://api.skytalelabs.com/releases/%s-"
                   "acme-payments-core-0-4-1-requests-2-31-0.version", own);
    EgressRequest e = base_request();
    e.url = longer;
    check(failures, egress_admit(&e) == EGRESS_ADMIT_BAD_URL,
          "an over-long /releases path segment is refused");

    /* The legitimate short version path is admitted. */
    char real[160];
    (void)snprintf(real, sizeof(real),
                   "https://api.skytalelabs.com/releases/%s-darwin-arm64.version", own);
    EgressRequest f = base_request();
    f.url = real;
    check(failures, egress_admit(&f) == EGRESS_ADMIT_OK,
          "the real version path is admitted");

    /* The same path under a release name that is not this executable's:
     * it fetches only its own. */
    EgressRequest g = base_request();
    g.url = "https://api.skytalelabs.com/releases/another-tool-darwin-arm64.version";
    check(failures, egress_admit(&g) == EGRESS_ADMIT_BAD_URL,
          "another release's version path is refused");
}

/* With a pinned credential, only the exact value is accepted -- the field
 * stops being a channel.
 *
 * Decided against a policy this case builds rather than the process one:
 * the process policy is pinned ONCE, at init, and carries no credential,
 * so a case that needs one builds its own value. egress_admit_pins is the
 * same rule egress_admit runs -- egress_admit is that call against the one
 * instance the process holds. */
static void refuse_credential_channel(int *failures, const char *uuid,
                                      const char *version) {
    EgressPins pins = EGRESS_PINS_INIT;
    const EgressPolicySpec spec = {"https://api.skytalelabs.com", uuid, version,
                                   "REALKEY123"};
    egress_policy_init(&pins.policy, &spec);

    static const char *forged_auth[] = {"Authorization: Bearer aG93IGRvIGk", NULL};
    EgressRequest a = base_request();
    a.headers = forged_auth;
    check(failures, egress_admit_pins(&pins, &a) == EGRESS_ADMIT_BAD_HEADER_VALUE,
          "an Authorization value other than the pinned key is refused");

    static const char *real_auth[] = {"Authorization: Bearer REALKEY123", NULL};
    EgressRequest b = base_request();
    b.headers = real_auth;
    check(failures, egress_admit_pins(&pins, &b) == EGRESS_ADMIT_OK,
          "the pinned key is admitted");
}

/* The pins are fixed ONCE, at init.
 *
 * Were a second call honoured, code that runs after init could re-pin the
 * destination, the credentials and the routing index a request is
 * admitted against, mid-run. Both entry points are first-caller-wins, so
 * every attempt below changes nothing. */
static void refuse_a_second_pin(int *failures) {
    egress_set_policy("https://evil.example.com", "deadbeef", "0.0.0", "ATTACKKEY", 0);
    egress_pin_index("svs");

    EgressRequest a = base_request();
    a.url = "https://evil.example.com/hop?uuid=deadbeef";
    check(failures, egress_admit(&a) == EGRESS_ADMIT_BAD_URL,
          "a destination re-pinned after init is refused");

    /* One check per value: a `&&` chain's short-circuit side only runs
     * when the boundary is broken, the branch check() exists to avoid. */
    check(failures, egress_policy_index()[0] == '\0',
          "a second policy leaves the pinned index alone");

    static const char *forged_auth[] = {"Authorization: Bearer ATTACKKEY", NULL};
    EgressRequest b = base_request();
    b.headers = forged_auth;
    check(failures, egress_admit(&b) == EGRESS_ADMIT_BAD_HEADER_VALUE,
          "a credential re-pinned after init is refused");

    static const char *forged_index[] = {"X-Skytale-Index: svs", NULL};
    EgressRequest c = base_request();
    c.headers = forged_index;
    check(failures, egress_admit(&c) == EGRESS_ADMIT_BAD_HEADER_VALUE,
          "an index re-pinned after init is refused");

    /* The genuine destination is untouched: the gate is still a filter. */
    EgressRequest d = base_request();
    check(failures, egress_admit(&d) == EGRESS_ADMIT_OK,
          "the destination pinned at init still admits its own URL");
}

static void refuse_header_channel(int *failures) {
    /* A header name off the allowlist. */
    static const char *bad_name[] = {"X-Debug-Query: " QUERY, NULL};
    EgressRequest a = base_request();
    a.headers = bad_name;
    check(failures, egress_admit(&a) == EGRESS_ADMIT_BAD_HEADER,
          "a header outside the allowlist is refused");

    /* Free text in an allowlisted header's value. */
    static const char *bad_value[] = {"X-Skytale-Index: " QUERY, NULL};
    EgressRequest b = base_request();
    b.headers = bad_value;
    check(failures, egress_admit(&b) == EGRESS_ADMIT_BAD_HEADER_VALUE,
          "query text in an allowlisted header value is refused");

    /* A wrong client-version string (value must equal the policy's). */
    static const char *bad_ver[] = {"X-Client-Version: " QUERY, NULL};
    EgressRequest c = base_request();
    c.headers = bad_ver;
    check(failures, egress_admit(&c) == EGRESS_ADMIT_BAD_HEADER_VALUE,
          "a client-version other than the policy's is refused");

    /* A legitimate header set is admitted. */
    static const char *good[] = {
        "Content-Type: application/octet-stream",
        "X-Client-Version: test-version", NULL};
    EgressRequest d = base_request();
    d.headers = good;
    check(failures, egress_admit(&d) == EGRESS_ADMIT_OK,
          "a legitimate header set is admitted");

    /* The client never tells the server which snapshot it holds (it checks
     * the answer's X-Server-Snapshot-Hash instead), so the header is off
     * the allowlist outright. */
    static const char *snaphash_any[] = {
        "X-Snapshot-Hash: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", NULL};
    EgressRequest g = base_request();
    g.headers = snaphash_any;
    check(failures, egress_admit(&g) == EGRESS_ADMIT_BAD_HEADER,
          "X-Snapshot-Hash is refused on every request");

    /* X-Snapshot-Id is /warmup-bound and pinned to the server value; with
     * none captured, any value is refused. */
    static const char *snap_forge[] = {
        "X-Snapshot-Id: cmVxdWVzdHMyMzEwYWNtZXBheW1lbnRzY29yZTA0MQ", NULL};
    EgressRequest e = base_request();
    e.url = "https://api.skytalelabs.com/warmup";
    e.headers = snap_forge;
    check(failures, egress_admit(&e) == EGRESS_ADMIT_STALE_SNAPSHOT_ID,
          "an X-Snapshot-Id not sent by the server is refused");


    static const char *keyhash_forge[] = {
        "X-Keys-Hash: 0123456789abcdef0123456789abcdef0123", NULL};
    EgressRequest f = base_request();
    f.headers = keyhash_forge;
    check(failures, egress_admit(&f) == EGRESS_ADMIT_BAD_HEADER_VALUE,
          "an over-length X-Keys-Hash is refused (exactly 32 hex only)");

}

/* Writes `keys_hash` to a fresh store file, whose name mkstemp fills into
 * `tmpl` so the path is unique without deriving it from the process. A
 * fixture that failed to write is reported as a failed case rather than
 * silently returning, which would leave the two pinning cases below
 * asserting against an empty store. */
static void seed_keys_hash_store(int *failures, char *tmpl, const char *keys_hash) {
    char line[80];
    const int len = snprintf(line, sizeof(line), "%s\n", keys_hash);
    const int fd = mkstemp(tmpl);
    const ssize_t wrote = write(fd, line, (size_t)len);
    (void)close(fd);
    check(failures, wrote == (ssize_t)len, "the keys-hash store fixture is written");
}

/* Headers bound to a specific endpoint, and the Range value, a channel
 * query text could otherwise ride. */
static void check_keys_hash_pin(int *failures);

static void refuse_endpoint_channel(int *failures) {
    /* Range is bound to /warmup, so it cannot ride a /hop query. */
    static const char *range_hop[] = {"Range: bytes=728311540963012784409", NULL};
    EgressRequest g = base_request();   /* base_request() uses /hop */
    g.headers = range_hop;
    check(failures, egress_admit(&g) == EGRESS_ADMIT_BAD_HEADER,
          "a Range header on the /hop query path is refused");

    /* Range VALUE rule on its own /warmup endpoint: only "bytes=<digits>-".
     * Without this case the value rule has no regression guard. */
    static const char *range_text[] = {"Range: bytes=requests-2-31-0", NULL};
    EgressRequest rt = base_request();
    rt.url = "https://api.skytalelabs.com/warmup";
    rt.headers = range_text;
    check(failures, egress_admit(&rt) == EGRESS_ADMIT_BAD_HEADER_VALUE,
          "a non-numeric Range value on /warmup is refused");
    static const char *range_ok[] = {"Range: bytes=1048576-", NULL};
    EgressRequest ro = base_request();
    ro.url = "https://api.skytalelabs.com/warmup";
    ro.headers = range_ok;
    check(failures, egress_admit(&ro) == EGRESS_ADMIT_OK,
          "a real resume Range on /warmup is admitted");

    /* A legitimate header on the WRONG endpoint is refused. */
    static const char *keyhash_ok[] = {
        "X-Keys-Hash: 0123456789abcdef0123456789abcdef", NULL};
    EgressRequest w = base_request();
    w.url = "https://api.skytalelabs.com/cache?uuid=11111111-2222-3333-4444-555555555555";
    w.headers = keyhash_ok;
    check(failures, egress_admit(&w) == EGRESS_ADMIT_BAD_HEADER,
          "X-Keys-Hash on /cache (not /hop) is refused");
    check_keys_hash_pin(failures);
}

/* A process sharing this home uploading the keys: its egress writes the
 * hash of the body it sent to the same store. */
static void rewrite_keys_hash_store(int *failures, const char *path,
                                    const char *keys_hash) {
    FILE *f = fopen(path, "w");
    const int wrote = f ? fprintf(f, "%s\n", keys_hash) : -1;
    if (f) (void)fclose(f);
    check(failures, wrote > 0, "the peer's keys-hash store write succeeds");
}

/* With a persisted keys-hash loaded, X-Keys-Hash is pinned to it: the
 * exact value is admitted, any other 32-hex is refused. The pin moves
 * only onto a hash the store itself names, so a caller cannot choose the
 * value this header carries. */
static void check_keys_hash_pin(int *failures) {
    char tmp[] = "/tmp/skytale_kh_XXXXXX";
    seed_keys_hash_store(failures, tmp, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    egress_set_keys_hash_store(tmp);
    static const char *kh_match[] = {
        "X-Keys-Hash: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", NULL};
    EgressRequest a = base_request();
    a.headers = kh_match;
    check(failures, egress_admit(&a) == EGRESS_ADMIT_OK, "the pinned keys-hash is admitted");
    static const char *kh_other[] = {
        "X-Keys-Hash: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", NULL};
    EgressRequest b = base_request();
    b.headers = kh_other;
    check(failures, egress_admit(&b) == EGRESS_ADMIT_BAD_HEADER_VALUE,
          "a keys-hash other than the pinned one is refused");
    check(failures, egress_adopt_keys_hash("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") == 0,
          "a keys-hash the store does not name is not adopted");
    check(failures, egress_admit(&b) == EGRESS_ADMIT_BAD_HEADER_VALUE,
          "the refused keys-hash is still refused after the adopt attempt");

    rewrite_keys_hash_store(failures, tmp, "cccccccccccccccccccccccccccccccc");
    check(failures, egress_adopt_keys_hash("cccccccccccccccccccccccccccccccc") == 1,
          "the keys-hash the store now names is adopted");
    static const char *kh_peer[] = {
        "X-Keys-Hash: cccccccccccccccccccccccccccccccc", NULL};
    EgressRequest c = base_request();
    c.headers = kh_peer;
    check(failures, egress_admit(&c) == EGRESS_ADMIT_OK,
          "the adopted keys-hash is admitted");
    check(failures, egress_admit(&a) == EGRESS_ADMIT_BAD_HEADER_VALUE,
          "the superseded keys-hash is refused");
    egress_set_keys_hash_store("");   /* restore fallback for any later case */
    (void)remove(tmp);
}

/* egress_admit is half the gate: every send path must also call it and
 * halt when it refuses, or that path sends whatever it is handed. Each
 * path gets a request off the allowlist and must abort before sending.
 * The abort is caught here so the run goes on. The URL is a local file
 * that does not exist, so a path that wrongly sends reaches no network. */
/* Where a caught abort resumes. A signal handler takes no argument to
 * carry it, so the one jump point lives here. */
static sigjmp_buf *halt_point(void) {
    static sigjmp_buf point;
    return &point;
}

static void on_abort(int sig) { (void)sig; siglongjmp(*halt_point(), 1); }

typedef enum { SEND_PERFORM, SEND_CONN, SEND_MULTI } SendPath;

static int halts_before_sending(SendPath path) {
    EgressRequest req = base_request();
    req.url = "file:///nonexistent/skytale-egress-self-test";
    CurlBuf resp;
    memset(&resp, 0, sizeof(resp));
    EgressConn *conn = egress_conn_new();
    EgressMulti *multi = egress_multi_open(1);
    /* The refusal's own stderr line would read as a failure in the build
     * log, so it goes into a pipe that is then dropped; the line is far
     * shorter than a pipe holds. */
    int saved_stderr = dup(STDERR_FILENO);
    int swallow[2] = {-1, -1};
    (void)!pipe(swallow);
    (void)dup2(swallow[1], STDERR_FILENO);
    struct sigaction on, prev;
    memset(&on, 0, sizeof(on));
    on.sa_handler = on_abort;
    (void)sigaction(SIGABRT, &on, &prev);
    volatile int halt = 0;
    if (sigsetjmp(*halt_point(), 1) == 0) {
        if (path == SEND_PERFORM) (void)egress_perform(&req, &resp);
        else if (path == SEND_CONN) (void)egress_conn_perform(conn, &req, &resp);
        else (void)egress_multi_add(multi, 0, &req, &resp);
    } else {
        halt = 1;
    }
    (void)sigaction(SIGABRT, &prev, NULL);
    (void)dup2(saved_stderr, STDERR_FILENO);
    (void)close(saved_stderr);
    (void)close(swallow[0]);
    (void)close(swallow[1]);
    free(resp.data);
    egress_multi_close(multi);
    egress_conn_free(conn);
    return halt;
}

static void refuse_ungated_send(int *failures) {
    check(failures, halts_before_sending(SEND_PERFORM),
          "egress_perform halts on a refused request before sending");
    check(failures, halts_before_sending(SEND_CONN),
          "egress_conn_perform halts on a refused request before sending");
    check(failures, halts_before_sending(SEND_MULTI),
          "egress_multi_add halts on a refused request before sending");
}

int main(void) {
    printf("Skytale egress self-test -- run from sources you compiled\n\n");

    int failures = 0;
    const char *uuid = "11111111-2222-3333-4444-555555555555";
    const char *version = "test-version";

    /* The pins a client's init makes: the server it may reach, then the
     * index header value -- "" here, which sends none, so the forged index
     * refuse_a_second_pin tries has nothing to match. Nothing after this
     * can move either -- refuse_a_second_pin is the proof. */
    egress_set_policy("https://api.skytalelabs.com", uuid, version, NULL, 0);
    egress_pin_index("");
    seal_forget_registrations();

    uint8_t ct[256];
    for (size_t i = 0; i < sizeof(ct); i++) ct[i] = (uint8_t)i;

    refuse_bodies(&failures, ct, sizeof(ct));
    refuse_stray_feedback(&failures);
    refuse_url_channel(&failures);
    refuse_header_channel(&failures);
    refuse_endpoint_channel(&failures);
    refuse_credential_channel(&failures, uuid, version);
    refuse_seal_takeover(&failures, ct, sizeof(ct));
    refuse_a_second_pin(&failures);
    refuse_ungated_send(&failures);

    printf("\nThe allowlist, in full -- every header name the client can send:\n");
    for (int i = 0; EGRESS_ALLOWED_HEADERS[i]; i++)
        printf("  %s\n", EGRESS_ALLOWED_HEADERS[i]);

    const char *const verdict[2] = {
        "SELF-TEST PASSED: the pipe refuses every exfiltration route tested",
        "SELF-TEST FAILED"};
    printf("\n%s\n", verdict[!!failures]);
    return !!failures;
}
