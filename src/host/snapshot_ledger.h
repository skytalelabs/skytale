/* The published snapshot ledger, as the scanner reads it.
 *
 * Every answer is stamped with the snapshot the server says it served
 * from, and that stamp comes off the server that produced the answer, so
 * on its own it is a claim rather than evidence. The build host publishes
 * the same manifest to skytalelabs.com/releases/skytale-snapshots, signed
 * with a key whose public half is compiled in here
 * (snapshot_pubkey.h) and never fetched. Checking one against the other
 * is the whole module: a record that verifies under that key and names
 * this snapshot's hash is a second, independent witness to what the
 * audit ran against.
 *
 * The check runs ONCE per session, not per audit: the snapshot a session
 * is pinned to does not change under it, and a fetch per audit would put
 * one request on the site for every file a user scans.
 *
 * Every verdict other than PUBLISHED reads the same way to the user --
 * "snapshot unpublished" -- because they mean the same thing to them: no
 * independent record of this index exists that this binary can verify.
 * The module never blocks an audit over it.
 */
#ifndef SKYTALE_SNAPSHOT_LEDGER_H
#define SKYTALE_SNAPSHOT_LEDGER_H

#include <stddef.h>
#include <stdint.h>

/* Where the records live. A constant, not a setting: a ledger a caller
 * could repoint is a ledger that proves nothing. */
#define SNAPSHOT_LEDGER_BASE "https://skytalelabs.com/releases/skytale-snapshots"
#define SNAPSHOT_LEDGER_URL_CAP 256

typedef enum {
    SNAPSHOT_LEDGER_UNCHECKED = 0,   /* no snapshot yet, or offline */
    SNAPSHOT_LEDGER_PUBLISHED = 1,
    SNAPSHOT_LEDGER_UNPUBLISHED = 2, /* absent, unsigned, or naming another index */
} SnapshotLedgerVerdict;

/* One fetched record and its detached signature. */
typedef struct {
    const char *record;
    size_t record_len;
    const uint8_t *sig;
    size_t sig_len;
} SnapshotLedgerDoc;

/* <base>/<snapshot_id>.json, with ".sig" appended when `sig`. Empty out
 * when the id is not a name a record can be published under: the id came
 * off the server, and it lands in a URL. */
void snapshot_ledger_url(const char *snapshot_id, int sig, char *out, size_t out_len);

/* 1 when `doc->sig` is an RSA/SHA-256 signature over `doc->record` under
 * the PEM public key `pem`. */
int snapshot_ledger_signature_ok(const SnapshotLedgerDoc *doc, const char *pem);

/* PUBLISHED when the signature verifies AND the record names this
 * snapshot id with this snapshot hash; UNPUBLISHED otherwise. */
SnapshotLedgerVerdict snapshot_ledger_judge(const SnapshotLedgerDoc *doc,
                                            const char *snapshot_id,
                                            const char *snapshot_hash, const char *pem);

/* One GET: 0 with the body in *body (the caller frees it) and its length
 * in *len, -1 when the site did not answer with one. */
typedef int (*SnapshotLedgerFetch)(void *ctx, const char *url, uint8_t **body, size_t *len);

typedef struct {
    SnapshotLedgerFetch fetch;
    void *ctx;
    const char *pubkey_pem;    /* SKYTALE_SNAPSHOT_PUBKEY_PEM in the shipped host */
} SnapshotLedgerDeps;

/* Fetch this snapshot's record and its signature, and judge them.
 * UNCHECKED when there is no snapshot id to ask for. */
SnapshotLedgerVerdict snapshot_ledger_check(const SnapshotLedgerDeps *deps,
                                            const char *snapshot_id,
                                            const char *snapshot_hash);

/* What the user is told, or NULL when there is nothing to say. The
 * escaped form is the same sentence ready to splice into a JSON string
 * (mcp_text_note.h), so the two can never drift apart. */
const char *snapshot_ledger_note(SnapshotLedgerVerdict verdict);
const char *snapshot_ledger_note_escaped(SnapshotLedgerVerdict verdict);

/* The verdict as the info tool prints it, for all three. */
const char *snapshot_ledger_status(SnapshotLedgerVerdict verdict);

#endif /* SKYTALE_SNAPSHOT_LEDGER_H */
