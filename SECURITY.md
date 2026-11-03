# Skytale Vulnerability Scanner: security

The scanner installs to `~/.skytale` (or
`$SKYTALE_HOME` if you chose the location yourself). Its `bin/` directory
holds two programs and the source of one of them:

- the **host**, `skytale`: it holds your keys, reads
  your manifests, encrypts and decrypts, and is the only part that touches
  the network. All of its source is in `src/`, the same source this
  repository carries, and you compile it yourself with `build_auditable.sh`.
- the **planner**, `lib/skytale-planner`: the scanner's dataset-specific logic.
  It ships as a stripped binary, and the host starts it inside a sandbox
  (source in `src/planner_ipc/`) that gives it no network, no way to open
  a file, no new processes and an empty environment, only a pipe back to
  the host.

The commands below run from this repository after `bash fetch_release.sh`,
or from that `bin/` directory.

## In short

- The package names and versions you audit are encrypted on your machine
  before they leave it. The server only ever sees ciphertext and cannot
  decrypt it, so it holds no list of your dependencies to breach, sell or
  hand over. What it does see is how many searches an audit makes and when
  (*The count and timing of searches* below).
- Every request the scanner makes, apart from downloading a signed
  update, is in one file you compile yourself, and that file refuses any
  body the local encryptor did not produce.
- The closed search engine runs in a sandbox you compile and test: no
  network, no files, no new processes.
- The encryption hides which packages you audit; it does not make the
  answers true. `--known-answers` audits pins whose advisory is published
  and fails loudly if one comes back wrong (*What the server can do to
  your answers* below).
- The build proves its own checks would catch a broken build, and on Linux
  it confirms that the binary you run is the source you read.

Each claim below comes with the command that checks it.

## The claim

The package names and versions you audit are encrypted on your machine
before they leave it. The server only ever sees ciphertext and cannot
decrypt it.

## Why that holds: one way out

Every search passes through OpenFHE's `Encrypt()` before it reaches any
network function. OpenFHE is an open-source, peer-reviewed implementation
of fully homomorphic encryption.

```
package@version -> [ OpenFHE Encrypt() ] -> ciphertext -> network
```

1. **Encrypt() gates the query.** The planner names a search as plain
   numbers; the host turns each into a ciphertext with `skytale_encrypt()`
   (`src/crypto/encryption.cpp`), which is `cc->Encrypt(publicKey, pt)`,
   one line of OpenFHE. Nothing reaches the network before that call, and
   the planner never holds your public or secret key.

2. **The closed code has no network access, and cannot get any.** The
   planner is the only closed part. It is not given the means to reach the
   network, and you can check that three ways:

   - *It asks for none.* The planner's whole interface is a pipe
     (`src/planner_ipc/planner_pipe.h` lists every message in both
     directions). A search it wants made is a list of numbers. It never
     names a URL, a header or a byte of the wire.
   - *It is confined.* `src/planner_ipc/planner_sandbox.c` starts it with
     an empty environment and every descriptor closed except the pipe (its
     standard input and output) and its standard error, which it shares
     with the host for local messages. On Linux a seccomp filter allows
     these system calls and no others:
     - `read`, `write`, `readv`, `writev`, `lseek`, `close`, on the
       descriptors it already holds;
     - `mmap`, `munmap`, `mremap`, `mprotect`, `brk`, `madvise`;
     - `futex`, `set_robust_list`, `set_tid_address`, `rseq`;
     - `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `sigaltstack`,
       and `tgkill` aimed at its own process only;
     - `clock_gettime`, `clock_nanosleep`, `getrandom`, `sched_yield`;
     - `newfstatat` and `fstat` (a path's metadata -- whether it exists,
       its size and times -- never its contents), `uname`, `getpid`,
       `gettid`, `prlimit64`, `arch_prctl`;
     - `exit`, `exit_group`, and `execveat` once, on the descriptor that
       starts the planner itself.

     (`rseq`, `arch_prctl` and `fstat` where the architecture has them.)
     Every other call fails with `EPERM`: opening a file, creating a
     socket, starting a process or signalling another all fail. On macOS a
     Seatbelt profile denies everything except executing the planner,
     reading the planner file itself, the root directory's entry,
     `/usr/lib`, `/System`, `/private/var/db/dyld`, `/dev/urandom` and
     `/dev/random`, and reading system settings (`sysctl`): no network, no
     file writes, no user files, no new processes. On both, resource limits
     also cap file writes at zero bytes and new processes at zero.
   - *You prove the confinement yourself.* `build_auditable.sh` compiles
     the sandbox and a stand-in planner (`src/planner_ipc/sandbox_probe.c`)
     that tries to open a TCP and a UDP socket, a local service socket,
     read a file (on macOS also through `/System/Volumes/Data`, the data
     volume's path under `/System`), write a file, fork, exec, signal its
     parent and read the environment. `src/planner_ipc/verify_sandbox.c`
     starts it the way the host starts the real planner and fails the
     build unless every attempt is refused while the pipe still carries
     bytes. The build then sabotages a copy of the sandbox each way it
     could fail (on Linux: no seccomp filter, sockets allowed, file opens
     allowed, the environment passed through; on macOS: a profile that
     allows everything, no `sandbox-exec`, the environment passed through)
     and stops if the self-test passes any of them.

   On macOS, which keeps the planner's imports in the binary, you can also
   list what it asks of the system and find no network call:

   ```bash
   nm -u lib/skytale-planner | grep -iE 'curl_|socket|connect|sendto|getaddrinfo'
   # Expected: nothing
   ```

   On Linux the planner is linked statically, because the sandbox forbids
   the file opens a shared loader makes, so there are no imports to list
   and the sandbox is the guarantee.

3. **Every transfer is in open source.** Every request the scanner makes
   leaves through `src/egress/http_egress.c`, except the updater's download
   of a new release, which runs `curl` outside the egress (see *The
   updater* below):

   ```bash
   grep -c curl_easy_perform src/egress/http_egress.c    # the one-shot transfers
   grep -c curl_multi_perform src/egress/http_egress.c   # the parallel transfers
   grep -rlE 'curl_easy_perform|curl_multi_perform' src
   # Expected: src/egress/http_egress.c, and nothing else
   ```

   The planner reaches the wire only through the host, which builds every
   request itself from values it pins and hands it to the egress. The egress checks
   each one against `src/egress/egress_url_policy.h`,
   `egress_header_policy.c` and `egress_pins.c`, and `ciphertext_seal.c`
   admits only your own encryptor's output as a search body. Add a
   `printf` to your copy of `http_egress.c` and every request prints. The
   only bodies the host sends are search ciphertext and your public keys
   (never the secret key, never a package name). Its other requests, for
   the index snapshot, the encrypted warmup, the reachability check, the
   usage readouts and the version check, send no body.

4. **Build it yourself.**

   ```bash
   bash build_auditable.sh                  # about 30 seconds
   bash build_auditable.sh --build-openfhe  # OpenFHE rebuilt from pinned upstream source too, about 5 minutes
   ```

   The build compiles every file in `src/` that belongs to the host. It
   runs the egress self-test (`src/egress/verify_egress.c`), which also
   sabotages the egress ten ways and requires the self-test to notice each
   one, and the sandbox self-test above with its own sabotages, and
   refuses to link if any of them fails. You then run a host you compiled, not one we shipped, starting
   the planner we shipped.

   The release binary is this same script's output on both platforms,
   built with a pinned toolchain, a fixed `SOURCE_DATE_EPOCH` and
   `-ffile-prefix-map`, so neither the clock nor your directory reaches
   the bytes. On Linux that toolchain is the image `builder.Dockerfile`
   describes, on the base image pinned in `BASE_IMAGE`. On macOS it is the
   clang and macOS SDK recorded in `MACOS_TOOLCHAIN` beside the script,
   which the script reads and compares against what your machine has, and
   it links for a fixed deployment target so the macOS version you run
   does not reach the bytes either. A Mac on another Xcode gets a
   `DIGEST DIFFER` that names both toolchains, so you know which one to
   install.

   The run ends in `DIGEST MATCH` when your build is byte for byte the
   binary you are running, compared with the digest in the release
   (`skytale.sha256`). On macOS that comparison is
   made with both binaries' code signatures removed, on copies: the
   release carries an ad-hoc signature from Apple's `codesign`, which no
   compile and link of yours produces, and nothing else about the two
   binaries may differ. The digest in the release still anchors it --
   the binary whose signature is stripped for the comparison is the one
   beside the script, and the script checks that it is the published one.

   That digest came inside the archive it describes, so the script also
   fetches the one published separately, at
   `https://skytalelabs.com/releases/skytale-linux-x86_64.binary.sha256`
   (`-darwin-arm64.binary.sha256` on a Mac), and prints `PUBLISHED MATCH`
   or `PUBLISHED DIFFER`. The published one names the latest release, so an
   older archive differs from it without anything being wrong, and the
   build does not fail on it. `SKYTALE_AUDIT_OFFLINE=1` skips that one
   request. The digest covers the host; the planner is not rebuilt, and
   the build prints its digest for you to compare.

5. **Watch it run.**

   ```bash
   strace -e trace=network -f ~/.skytale/bin/skytale \
       --audit requirements.txt 2>&1 | grep connect
   # Expected: connections to the Skytale server only, all from the host
   ```

   The planner is a child of the host and `-f` follows it: it makes no
   network system call, because the sandbox would refuse it.

## What you are trusting

- **OpenFHE**: open source, peer reviewed, BSD-2-Clause. Statically linked;
  `otool -L` (macOS) or `ldd` (Linux) on the binary names no OpenFHE
  library.
- **OpenSSL**: it never touches a package name: that path goes through
  `Encrypt()` alone, and OpenFHE does not call libcrypto. The host uses
  libcrypto for AES-256-GCM and PBKDF2-HMAC-SHA256 on your secret-key file
  (below), random bytes for that file's salt and IV and for the seal key,
  HMAC-SHA256 for the ciphertext seal and the device fingerprint, and
  SHA-256 to check the warmup download and to hash your public keys. It
  does not decrypt the warmup: it hands the file and its key to the planner
  over the pipe. On Linux `build_auditable.sh` links the system's libssl
  and libcrypto (`-lssl -lcrypto`), which libcurl's TLS also uses, so
  `ldd` lists them and they load from your system at launch. On macOS the
  auditable build uses no libcrypto at all: `src/macos/` implements the
  same calls over Apple's CommonCrypto, and the build checks them against
  published FIPS and RFC vectors before linking.
- **The planner**: it receives every `audit`, `scan`, `get` and `expand`
  call in full and in plaintext: the manifest, source file or diff you
  pass, and its file name. A manifest named by its `path` is opened
  read-only by the host (`src/host/svs_path_arg.c`) and passed on as its
  contents; the planner is never given the path. Looking packages up means
  reading them out of that text. You do not have to trust it with your
  keys, your other files or the network, because the sandbox you compiled
  takes those away and its self-test checks that. Its answer is what your
  AI agent reads back as the tool's result: the host checks that the
  answer is a well-formed reply to that call, not what it says, so a
  planner could write anything there that your agent might act on. What
  you do trust is the sandbox itself, the operating system feature it is
  built on, and that the planner you run is the one we released (it is
  covered by the release signature).
- **The host** is the program the egress and the self-tests check. The
  egress refuses any URL, header or body it does not allow, which catches
  bugs. The planner does not share a process with it, so it cannot read
  the egress's seal key or your secret key.
- **The updater**: it downloads a new release with `curl` outside the
  egress, checks its signature, runs the new binary once to check that it
  starts, and installs it (see below). Set
  `SKYTALE_NO_UPDATE=1`, or `auto_update=off` in
  `~/.skytale/config`, to turn it off.
- **The hardness assumption**: the encryption rests on Ring Learning With
  Errors, the basis of lattice cryptography and of the NIST post-quantum
  standards. It is widely trusted, not unconditionally proven.

## What the server sees

Never a package name or version. A hosted scanner receives your full
dependency list, with versions, for every project you scan, and keeps it;
this one sends only ciphertext and the request metadata below. The scanner
talks to one server,
`https://api.skytalelabs.com` (`SVS_SERVER_URL` in
`src/host/svs_host_main.c`), and no flag, config line or variable changes
it; only the updater's check and download go elsewhere, to
`https://skytalelabs.com/releases`. `--offline` sends no request at all:
the egress refuses each one before it is built. Every request comes from
your IP address. Every request but the update check and download carries
your API key (`Authorization`) and `X-Skytale-Index: svs`, which names the
scanner's index. Searches and the public-key upload also carry your install
ID (a random UUID minted at first run into
`~/.skytale/data/uuid`, or the `uuid=` line of your
config if you set one) and the scanner's version (`X-Client-Version`);
searches also carry a hash of your public keys (`X-Keys-Hash`). The warmup
download sends back the snapshot id the server gave it (`X-Snapshot-Id`)
and, when it resumes, a byte offset (`Range`). The complete list of
headers, and the endpoints each may ride, is
`src/egress/egress_header_policy.c`. The server also sees how many
searches each audit makes and when; "The count and timing of searches"
below is what that tells it.

`skytale --setup` prints a device fingerprint, for
you to give when you register an install (on the website or in the
installer). It is an HMAC-SHA256 of `<machine-id>:<username>` under a
fixed key compiled into `src/host/device_id.c` (the ASCII string
`sky-dev-8f7a2c1e4b9d6053a7e1f284`), so the same machine and user always
give the same fingerprint. The machine ID is `/etc/machine-id` on Linux
and the platform UUID on macOS (`src/host/machine_id.c`); the username is
`$USER`, or `$LOGNAME` without it. The scanner itself never sends it:
`--setup` prints it and makes no request.

The installer does send it. When you have no API key yet, `install.sh`
runs `skytale --setup` and POSTs
`{"device_hash": "<that fingerprint>"}` to `/register` on
`https://api.skytalelabs.com`, and the reply is the API key it writes to
your config. It is sent so that re-running the installer on a machine you
already registered is recognised as the same install rather than minting
a second free-tier key, and that is what the server learns from it:
whether two registrations came from the same machine and user. The key
is published above, so the fingerprint is a hash anyone can recompute,
not a secret. The server cannot read the machine ID or the username out
of it, but it can confirm a guess at both. The machine ID is a random
value the operating system minted and never sends in the clear, so a
guess has to start from it. Where it cannot be read (no
`/etc/machine-id`, as in a minimal container) the input collapses to
`:<username>` and the fingerprint is a hash of the username alone: a
dictionary of common usernames recovers it, and every such machine with
that username registers as one install. Nothing else about the machine
goes with it -- no hostname, no package list, no directory names -- and
the request is made once, only on the run that registers. To install
without sending it, bring your own key: `install.sh --key YOUR_API_KEY`
(equivalently `curl -sL https://skytalelabs.com/install.sh | bash -s YOUR_API_KEY`,
or `SKYTALE_API_KEY` in the environment), or leave an `api_key=` line in
`~/.skytale/config`. With a key already in hand the
installer skips registration entirely, so `--setup` is never run and no
fingerprint is computed.

### The count and timing of searches

The count and timing of searches are not hidden: the server sees how many
searches an audit makes and when, as it would for any remote service. That
total grows with two things. The first is the size of the lockfile, because
every package in it is audited. The second is the number of advisories
those packages match: a package an advisory covers has further result pages
to read and a confirmation step to run, so an audit of a lockfile whose
packages match more advisories sends more searches than one of the same
size that matches fewer. The count therefore does carry a rough measure of
how much an audit found.

What it does not carry is which package any one search is for. The audit
keeps a single queue of the searches it still owes, packs several of them
into each request, and sends those requests concurrently, so one
request routinely carries searches for several unrelated packages and the
order searches arrive in does not follow the lockfile. Which package a
search is for is in the ciphertext, which the server cannot read.

The closed planner chooses the count and timing, within caps the host sets
(`PLANNER_CALL_HOP_CAP` in `src/planner_ipc/planner_call.h`, 12288 searches
per call, and `PLANNER_HOPS_IN_FLIGHT` in `src/planner_ipc/planner_pipe.h`,
32 in flight at once), so a planner built to misbehave could vary them to signal
the server; it cannot put a package name in a search, because it never
encrypts anything and the server cannot read a ciphertext, and it has no
other route out. On Linux the sandbox also lets it read file metadata
(whether a path exists, its size and times, never its contents), so what
it could signal is not only what you pass it. Against this you are
trusting that the planner is the one we released.

## What the server can do to your answers

Everything above answers one question: what the server learns. It answers
nothing about whether what comes back is true. Homomorphic encryption
gives confidentiality, not integrity.

- The server **cannot** learn which packages you audited, and cannot
  decrypt a search to find one package and answer that one differently.
  It sees ciphertext, the count of searches and when they arrived.
- The server **can** answer wrongly. An index built from stale advisory
  data, a build that dropped records, or a server that replied "No
  results." to every search would report your project clean. The report
  does say which of those clean verdicts rest on nothing (below), but a
  reply that carries plausible records for some packages and withholds
  the advisory for one is not something the audit can see.

What the scanner already checks, on every audit:

- A pin whose search fails, or whose reply is not a readable result page,
  is reported as an **error**, never as clean, and the audit exits 2
  rather than 0. Only a pin every page of which was read in full can read
  clean.
- Exit 1 means findings and nothing else. An audit that could not be
  completed at all -- the server down, the allowance spent, the planner
  gone, or `--offline`, which fetches no index and has no local database
  to fall back on -- exits 2, so a CI job gating on 1 cannot read a
  broken run as a clean or an affected one.
- A page that says part of the index could not be fetched makes its pin
  an error for the same reason, and a refusal for the day's usage limit
  is reported as that, naming the pins it left unchecked.
- A pin the index returned no record of at all -- the reply every search
  would get from an empty index, and the one a misspelled or private
  package name gets -- reads clean, and the row says so: the text report
  ends the line with it, the JSON carries it as the pin's `reason` and
  counts those pins as `summary.no_record`, and the SARIF log raises a
  `warning` notification. A project whose every pin is `no_record` was
  not audited, whatever the totals say.
- The encrypted index file is checked against the SHA-256 the `/snapshot`
  reply gives for it. That hash comes from the same server, so it catches
  a damaged download, not a server that means to mislead.
- `--compat` prints the client/server verdict and when this install's copy
  of the index last updated.

What none of that checks: nothing in the protocol shows that the advisory
data is what OSV published, or that it is current. The answers carry no
signature.

### Known-answer spot checks

```bash
skytale --known-answers
```

It audits a fixed set of pins whose advisory is published and settled --
`org.apache.logging.log4j:log4j-core` 2.14.1 (Log4Shell), `requests`
2.19.0, `flask` 0.12 and `lodash` 4.17.15 -- through the same searches,
the same confirmation step and the same ranking a real audit runs. Each
must come back affected AND carry its published advisory id. One that
does not fails the command:

```
known answers: 3 of 4 correct, 4 searches
ok    PyPI requests==2.19.0  affected, GHSA-x84v-xcm2-53pg
ok    PyPI flask==0.12  affected, GHSA-562c-5r94-xh97
WRONG npm lodash==4.17.15  expected affected GHSA-35jh-r3h4-6jhm; got clean
ok    Maven org.apache.logging.log4j:log4j-core==2.14.1  affected, GHSA-jfh8-c2jp-5v3q
The server did not return the published advisory for a pin it is known to
cover: its answers to this install are wrong or stale.
```

Exit 0 means every known answer came back, exit 1 that one came back and
was not the known one. Exit 2 means the check could not run: the usage
allowance is spent, or the server failed the searches. Those pins are
marked `ERROR`, never `WRONG`, and the last line says why, with the reset
instant when the server named one:

```
known answers: 0 of 4 correct, 4 not checked, 1 searches
ERROR PyPI requests==2.19.0  not checked: usage limit reached; pin not audited
ERROR PyPI flask==0.12  not checked: usage limit reached; pin not audited
ERROR npm lodash==4.17.15  not checked: usage limit reached; pin not audited
ERROR Maven org.apache.logging.log4j:log4j-core==2.14.1  not checked: usage limit reached; pin not audited
Could not check: You've used your Skytale Lite allowance. It resets at 2026-10-28 09:00 UTC. Upgrade to Pro: https://api.skytalelabs.com/upgrade?t=YWIxMmNkMzQ6MTc2MTcyODQwMA.k3Zq1R7pLs0aQfN2vXy8Tg.
The pins marked ERROR were never answered, so this run says nothing about whether the server's answers are right.
```

Run it beside your audit in CI and gate on exit 1: a stale or broken
index fails the build instead of passing as a clean project, while a
spent allowance (exit 2) is a billing condition, not an integrity one.
The expectations are "affected" only, and never "clean": a
published advisory is not withdrawn, while a pin expected clean would
turn affected the day a new advisory covers it, and a check that cries
wolf is one nobody runs.

What it does not do. It checks the server and the index, not the
scanner's own closed half: the check runs inside the planner, so what
holds the planner to the code we released is still the release signature
and the sandbox. The pins are fixed and the command sends only them, so a
run of exactly four searches is a pattern the server can learn to
recognise -- it cannot read the searches themselves, but it can see that
some run is not an ordinary audit. Mixing the known pins into an ordinary
audit, where they are indistinguishable from the rest of it, is the
stronger form of this check and is not here yet.

## Data retention

This section is our policy for the server, not something the code in this
repository can show. Searches and their answers are not stored, so the
server holds no inventory of your dependencies to lose or hand over. Your
public keys are kept so a later session can reuse them. The request
metadata above is kept, never search content. What the code does show is
the part that does not depend on the policy: a search reaches the server as
ciphertext it cannot decrypt.

## Encryption parameters

The parameters are set in `src/crypto/encryption.cpp`
(`generate_private_context`).

| Parameter | Value |
|---|---|
| Scheme | BFV, via OpenFHE |
| Ring dimension N | 8192 |
| Plaintext modulus t | 65537 |
| Multiplicative depth | 1 |
| Ciphertext modulus q | three 30-bit primes, log2 q = 90 |
| Key switching | HYBRID, three single-prime digits, one 30-bit auxiliary prime |
| Switching-key modulus | log2 = 120 |
| Secret key | uniform ternary, coefficients in {-1, 0, 1} |
| Error | discrete Gaussian, standard deviation 3.19 |
| Enforcement | `HEStd_128_classic` |

Two moduli matter. Searches are encrypted under q (90 bits), but the
rotation and relinearisation keys you upload are public and live under the
larger 120-bit modulus, so security is computed at 120 bits.

Every known attack on Ring-LWE reduces to lattice reduction. Priced in the
Core-SVP model the Homomorphic Encryption Standard uses, the cheaper of the
two standard attacks (primal uSVP, block size 764) costs about 2^240
operations classically and 2^219 on a quantum computer. The 2018
Homomorphic Encryption Security Standard allows up to log2 q = 218 at
N = 8192 for 128-bit security; 120 is far inside that.

`HEStd_128_classic` makes OpenFHE refuse to generate keys if the ring or
modulus ever falls outside the standard's 128-bit table, so a scanner built
at insecure parameters does not run.

The estimate does not cover implementation faults (bad randomness, key
reuse, decryption-failure oracles); the key custody below and the checks
above do.

## Self-update: what the scanner will install

Each release is published with a `.sig`, an RSA signature over the
tarball. The public key is compiled into the scanner
(`src/update/release_pubkey.h`) and never fetched. The updater verifies the
signature with your own
`openssl` before unpacking anything, and installs nothing on a machine
without `openssl`. A compromised download host, CDN, or TLS/DNS chain
cannot get a binary onto your machine without the signing key.

```bash
strings ~/.skytale/bin/skytale \
    | sed -n '/BEGIN PUBLIC KEY/,/END PUBLIC KEY/p' > key.pem
curl -sO https://skytalelabs.com/releases/skytale-darwin-arm64.tar.gz
curl -sO https://skytalelabs.com/releases/skytale-darwin-arm64.tar.gz.sig
openssl dgst -sha256 -verify key.pem \
    -signature skytale-darwin-arm64.tar.gz.sig \
    skytale-darwin-arm64.tar.gz
# Expected: Verified OK
```

`fetch_release.sh` runs the same check against the key in this repository.

Before installing, the updater runs the new binary once, to check that it
starts (`SKYTALE_UPDATE_SMOKE` in `src/update/update_script.h`). That run
is a full startup in a throwaway home (`data/update_smoke_home`, removed
afterwards), so it reads no config, keys or cache of yours and writes none.
It runs with `--offline`, so it sends no request and its own updater stays
off, and with `SKYTALE_API_KEY` set empty; otherwise it inherits the
updater's environment. It runs only after the signature and the version
check have passed.

## Your secret key on disk

The secret key that decrypts your searches lives in
`~/.skytale/data/private_ctx.bin`, which the scanner
writes encrypted with AES-256-GCM under a key derived (PBKDF2-HMAC-SHA256,
100,000 iterations, random 16-byte salt) from the machine's own identifier
mixed with a 32-byte secret kept in your operating system's keystore -- the
macOS Keychain, or the Linux Secret Service. It never leaves the machine and
is never sent anywhere. `src/crypto/device_key.h` and
`src/crypto/keystore_secret.h` are the implementation.

- **The file leaves the machine** (a backup, a synced folder, a stolen
  disk image): defended. The copy does not decrypt anywhere else.
- **Someone reads the file on this machine**: defended where a keystore is
  available. The machine identifier is world-readable and the salt is in the
  file, but the keystore secret is not on the filesystem, so reading the file
  is not enough to derive its key.
- **No keystore available** (a headless box, CI, a container): the scanner
  falls back to deriving from the machine identifier alone and records that
  in the file. In that mode reading the file *is* enough, and the file's
  `0600` mode is the only control against a local reader.

What happens when the file cannot be read depends on why, and the scanner
replaces it only where the bytes are provably its own to replace. It
deletes the file and generates fresh keys in two cases: the keystore
answers but no longer holds the secret this file was wrapped with, and the
file decrypts but holds a key this build of OpenFHE cannot parse. Every
other failure leaves the file where it is and reports it as unreadable --
a file from another machine, one whose authentication tag does not match (a
flipped byte, a truncated copy), one carrying a version the scanner does
not recognise, and a keystore that does not answer at all (a locked
Keychain, a session with no D-Bus). So a temporary condition never
destroys your keys, and a tampered file is never quietly replaced with
what would look to you like a fresh install.

The scanner writes this file only in the encrypted format, and it refuses
to read any other. An older plaintext file, holding the secret key
unencrypted, is reported as unreadable and left untouched: loading it
would defeat the at-rest encryption this section describes, and deleting
it would destroy keys the scanner cannot prove are replaceable. Remove it
yourself and the next start generates fresh, encrypted keys. A file
wrapped from the machine identifier alone, written when no keystore was
available, is re-wrapped with the keystore secret the first time it loads
where the keystore answers; that rewrite is best effort, so if it cannot
be written the keys are still loaded and a later load tries again.
