/*
 * The snapshot ledger signing public key, compiled into the scanner.
 *
 * The scanner stamps every answer with the snapshot hash the server said
 * it served from, which proves nothing on its own: whoever serves the
 * answer serves the stamp. The ledger at
 * skytalelabs.com/releases/skytale-snapshots is the independent copy, and
 * this key is what makes it independent -- it ships inside a binary a
 * human audited and is never fetched, so a compromise of the site or of
 * the TLS/DNS chain in front of it cannot produce a record the installed
 * scanner accepts.
 *
 * NOT the release key (release_pubkey.h). That one signs installable
 * code, by hand, on the release operator's machine. This one signs an
 * hourly record, unattended, on the build host: a separate pair, so the
 * key with the weaker custody cannot sign a release.
 *
 * The private half is not in this repository. Generate the pair with
 *
 *   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 \
 *       -out snapshot_signing_key.pem
 *   openssl pkey -in snapshot_signing_key.pem -pubout
 *
 * and paste the public half below, one C string literal per line.
 *
 * RSA + SHA-256 through `openssl dgst`, as the release key is and for the
 * same reason: SECURITY.md documents a verify command a customer runs
 * with whatever openssl(1) their machine already has, and macOS ships
 * LibreSSL, which cannot verify a raw ed25519 signature.
 */
#ifndef SKYTALE_SNAPSHOT_PUBKEY_H
#define SKYTALE_SNAPSHOT_PUBKEY_H

#define SKYTALE_SNAPSHOT_PUBKEY_PEM \
    "-----BEGIN PUBLIC KEY-----\n" \
    "PLACEHOLDER-GENERATE-THE-SNAPSHOT-SIGNING-PAIR-AND-PASTE-ITS-PUBLIC-HALF\n" \
    "-----END PUBLIC KEY-----\n"

#endif /* SKYTALE_SNAPSHOT_PUBKEY_H */
