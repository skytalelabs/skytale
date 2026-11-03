/* See snapshot_ledger.h. */
#include "snapshot_ledger.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json_walk.h"
#include "snapshot_body.h"

/* Room for any string member the check compares: ids, hashes, provenance. */
#define LEDGER_FIELD_CAP 96

/* The sentence, once. The two readouts differ only in how their leading
 * newlines are spelled -- plain for a terminal, JSON-escaped for a tool
 * reply -- so the wording cannot drift between them. */
#define LEDGER_MISS \
    "Snapshot unpublished: no signed record of this index was found in the " \
    "public ledger at " SNAPSHOT_LEDGER_BASE ", so this answer has no " \
    "independent reference."

static const char LEDGER_MISS_PLAIN[] = "\n\n" LEDGER_MISS;
static const char LEDGER_MISS_ESCAPED[] = "\\n\\n" LEDGER_MISS;

/* The id lands in a URL and in a file name, so it is held to the shape
 * the publisher writes: it arrives from the server, which is the party
 * the ledger exists to check. */
static int id_alnum(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static int publishable_id(const char *id) {
    if (!id || !id_alnum(id[0])) return 0;
    size_t n = strlen(id);
    if (n > SNAPSHOT_LEDGER_ID_MAX) return 0;
    for (size_t i = 1; i < n; i++)
        if (!id_alnum(id[i]) && !strchr("_.-", id[i])) return 0;
    return 1;
}

void snapshot_ledger_url(const char *snapshot_id, int sig, char *out, size_t out_len) {
    out[0] = '\0';
    if (!publishable_id(snapshot_id)) return;
    (void)snprintf(out, out_len, "%s/%s.json%s", SNAPSHOT_LEDGER_BASE, snapshot_id,
                   sig ? ".sig" : "");
}

/* No signing pair has been generated yet (snapshot_pubkey.h). Nothing
 * this binary fetched could be verified, so it fetches nothing and the
 * user is told the snapshot was not checked -- NOT that it is
 * unpublished, which would blame the ledger for a key this client does
 * not carry. */
static int key_is_placeholder(const char *pem) {
    return !pem || strstr(pem, "PLACEHOLDER") != NULL;
}

int snapshot_ledger_signature_ok(const SnapshotLedgerDoc *doc, const char *pem) {
    if (!doc->record || !doc->sig || !doc->sig_len || key_is_placeholder(pem)) return 0;
    /* Neither allocation is checked: a NULL BIO reads back as a key that
     * does not parse, and both fail only on OOM, which nothing else in
     * this client handles either. */
    BIO *bio = BIO_new_mem_buf(pem, -1);
    EVP_PKEY *key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!key) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, key) == 1 &&
             EVP_DigestVerify(ctx, doc->sig, doc->sig_len,
                              (const unsigned char *)doc->record, doc->record_len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

/* 1 when the record's string member `name` is exactly `want`. */
static int record_names(const SnapshotLedgerDoc *doc, const char *name, const char *want) {
    const JsonStr record = {doc->record, doc->record_len};
    JsonStr value;
    char got[LEDGER_FIELD_CAP];
    if (!want || !*want) return 0;
    if (!json_walk_find(record, name, &value)) return 0;
    if (!json_walk_string(value, got, sizeof(got))) return 0;
    return strcmp(got, want) == 0;
}

SnapshotLedgerVerdict snapshot_ledger_judge(const SnapshotLedgerDoc *doc,
                                            const char *snapshot_id,
                                            const char *snapshot_hash, const char *pem) {
    if (snapshot_ledger_signature_ok(doc, pem) &&
        record_names(doc, "snapshot_id", snapshot_id) &&
        record_names(doc, "snapshot_hash", snapshot_hash))
        return SNAPSHOT_LEDGER_PUBLISHED;
    return SNAPSHOT_LEDGER_UNPUBLISHED;
}

SnapshotLedgerVerdict snapshot_ledger_check(const SnapshotLedgerDeps *deps,
                                            const char *snapshot_id,
                                            const char *snapshot_hash) {
    char record_url[SNAPSHOT_LEDGER_URL_CAP], sig_url[SNAPSHOT_LEDGER_URL_CAP];
    snapshot_ledger_url(snapshot_id, 0, record_url, sizeof(record_url));
    snapshot_ledger_url(snapshot_id, 1, sig_url, sizeof(sig_url));
    if (!record_url[0] || key_is_placeholder(deps->pubkey_pem))
        return SNAPSHOT_LEDGER_UNCHECKED;
    uint8_t *record = NULL, *sig = NULL;
    size_t record_len = 0, sig_len = 0;
    SnapshotLedgerVerdict verdict = SNAPSHOT_LEDGER_UNPUBLISHED;
    if (deps->fetch(deps->ctx, record_url, &record, &record_len) == 0 &&
        deps->fetch(deps->ctx, sig_url, &sig, &sig_len) == 0) {
        const SnapshotLedgerDoc doc = {(const char *)record, record_len, sig, sig_len};
        verdict = snapshot_ledger_judge(&doc, snapshot_id, snapshot_hash, deps->pubkey_pem);
    }
    free(record);
    free(sig);
    return verdict;
}

const char *snapshot_ledger_note(SnapshotLedgerVerdict verdict) {
    return verdict == SNAPSHOT_LEDGER_UNPUBLISHED ? LEDGER_MISS_PLAIN : NULL;
}

const char *snapshot_ledger_note_escaped(SnapshotLedgerVerdict verdict) {
    return verdict == SNAPSHOT_LEDGER_UNPUBLISHED ? LEDGER_MISS_ESCAPED : NULL;
}

const char *snapshot_ledger_status(SnapshotLedgerVerdict verdict) {
    if (verdict == SNAPSHOT_LEDGER_PUBLISHED) return "published and signed";
    if (verdict == SNAPSHOT_LEDGER_UNPUBLISHED) return "unpublished";
    return "not checked";
}
