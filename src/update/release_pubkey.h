/*
 * The release signing public key, compiled into the client.
 *
 * The updater's `.sha256` file is fetched from the same host as the
 * tarball it describes, so it proves only that the download was not
 * corrupted in transit: whoever can publish the tarball can publish a
 * matching digest. This key is the out-of-band half. It ships inside the
 * binary a human audited and is never fetched, so a compromise of the
 * release host or the TLS/DNS chain in front of it cannot produce a
 * tarball the installed client accepts.
 *
 * The private half is not in this repository.
 *
 * RSA + SHA-256 through `openssl dgst`, not ed25519: the updater is a
 * shell script verifying with whatever openssl(1) the user's machine
 * already has, and macOS ships LibreSSL, whose openssl(1) cannot verify a
 * raw ed25519 signature.
 *
 * The pair is RSA-4096. A client carrying only this key rejects releases
 * signed with any other, so a new key reaches users only through a client
 * that ships it.
 */
#ifndef SKYTALE_RELEASE_PUBKEY_H
#define SKYTALE_RELEASE_PUBKEY_H

#define SKYTALE_RELEASE_PUBKEY_PEM \
    "-----BEGIN PUBLIC KEY-----\n" \
    "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEApxHARYmQho51Z9gEaqUX\n" \
    "eA+DpNA9n653FE6QT9SznyA2bsI36HZFH/qen2kgPeurbqChL6S1gjuAnyAiUMPi\n" \
    "IwcoPlaKT0KWKLjtNjlW0ZfQaL6DJKGAgnGBpyMVjRGHjWxmNBK1NCwQ9YdZXNIO\n" \
    "PeeRgDmuvTeDd2HhrLB+9bgwZOwGiXtsPgyU+4izIU/v4SQjE+b3trKagWwvtFof\n" \
    "rZjtIoxjJ0Ee2yureJ98Nm8/PRlFe0bqx0SLIBcPpIU2PofcxJhL2vFaSNpvGF5x\n" \
    "PlBhdBC3Hn9GynO2cIMdLkoUJyIUP+DpUixXnDHTq8rmjqUKbOCnez4wUF7yqmdG\n" \
    "H+G46Yb+3WpQKwWOztMZxEyqn3Nw2A2J6UPvXj2kl1HSGif0GhqqUSLME6qBzdGo\n" \
    "s/wfLLvA838Js6KeWnQafdC+A9PNfMuOsifCD/UziTeK6cmyRvJTjvDaBDgg/oDX\n" \
    "mgjEkdeivzHlOnDsHqyOCS/qFITkMnsCM248ldL9pl19/g0u6XL05cuPr8u4i/xV\n" \
    "HuyeBZaQvDMSHY0AUwI14itM5go67ymtVuXauChTuk82Nteq6sha3ntcd/Nnkm9h\n" \
    "gbuAxJwL8MmdY+B8LTpuUuJe4Q/umOr5FWcjF7mWK+yN5TeLPmQCnXcnjiKdO3G3\n" \
    "/jYwFVV09MVXeNgQXXATr3cCAwEAAQ==\n" \
    "-----END PUBLIC KEY-----\n"

#endif /* SKYTALE_RELEASE_PUBKEY_H */
