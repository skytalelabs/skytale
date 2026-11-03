# Skytale

![Skytale Vulnerability Scanner](banner.svg)

**Audit your dependencies against the freshest vulnerability data, without
telling anyone what you depend on.**

Every search is encrypted on your machine with fully homomorphic
encryption (FHE). Our server matches it against the index without being
able to read it, so no package name reaches us: not your vendors, not
your internal package names. There is no inventory of your dependencies
on our side to leak, sell or hand over, because we never had one.

What the server does see is how many searches an audit sends and when.
That total grows with the size of your lockfile and with the number of
advisories its packages match, because a package an advisory covers has
more result pages to read. Searches for different packages are sent
concurrently and share a request, so no request can be tied to a package.
[SECURITY.md](SECURITY.md) lists exactly what the server sees.

## Install

Install the scanner from a clone of this repository, so the installer
you run is one you can read first:

    git clone https://github.com/skytalelabs/skytale
    cd skytale
    bash install.sh

`install.sh` downloads the release for your platform and installs it only
if its signature checks against the Skytale release key written into the
script, the same key as `ci/release.pub`. It registers a free key for
this machine and installs to `~/.skytale`.
`bash uninstall.sh` removes it.

## Use it

### In your coding agent

The installer adds the scanner as an MCP server to Claude Code, and to
Cursor, Codex CLI and Claude Desktop where it finds them; start a new
session and it is there. Ask the agent to audit the project's
dependencies, or to check what a file or a pull request pulls in, and it
calls the scanner's tools: `audit` for a manifest, lockfile or SBOM,
`scan` for the packages a source file or a diff imports, `get` for an
advisory a finding names, and `expand` for that advisory's aliases,
weakness classes and fix commits. Every search leaves the machine
encrypted, exactly as on the command line.

### On the command line

The same binary audits a file directly:

    ~/.skytale/bin/skytale --audit package-lock.json
    git diff main | ~/.skytale/bin/skytale --audit -

`--audit` takes a manifest, a lockfile, an SBOM or a unified diff (`-`
reads one from standard input, and a diff is audited only for the pins it
adds). Add `--json` for a machine-readable report or `--sarif` for a
SARIF log that code-scanning tools ingest. The exit status is non-zero
on a finding, and distinct when the audit could not complete, so a
script can tell the two apart. `--usage` prints the account's allowance
and `--help` the rest.

### In CI

One step audits every pull request. It searches only for the pins the
change adds, marks each vulnerable one on the line that adds it, and fails the
check when one meets your bar:

```yaml
on: pull_request
jobs:
  dependencies:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: https://github.com/skytalelabs/skytale@v1
        with:
          api-key: ${{ secrets.SKYTALE_API_KEY }}
```

The key in that secret is the one the installer registered for you.
Install the scanner on any machine (`bash install.sh` from a clone, as
above):
registration mints a key and writes it to
`~/.skytale/config`. Print it with

    grep '^api_key=' ~/.skytale/config | cut -d= -f2-

and store that value as a repository secret named `SKYTALE_API_KEY` (on
GitHub under Settings, Secrets and variables, Actions; on Gitea Actions
and Forgejo Actions under Settings, Actions, Secrets). Copy your
existing key rather than registering a second one: one key covers your
machine and your runners, and a fresh registration starts again on the
free tier, which allows a fixed number of searches per session and per
week. `--usage` reports how much of each window the account has
spent and when it reopens, the same counter a refused search is measured
against. To raise it, write to hello@skytalelabs.com.

The same workflow runs unchanged on GitHub Actions, Gitea Actions and
Forgejo Actions, hosted or self-hosted, so a team that keeps its code off
GitHub gets the same check. The action downloads the signed release and
checks its signature against the release key in `ci/release.pub` before it
runs anything, so no script from our servers runs on your runner, and your
API key reaches only the audit step. Pin the action to a commit to freeze
that key and the install logic in code you have read. From there it works
like it does on your machine: the searches are encrypted on the runner, and
only ciphertext leaves it. Your dependency list never
reaches us, and neither does your CI provider's copy of it.

- `fail-on`: `any` (the default), `high`, `critical`, `exploited` (known
  exploited, or exploitation reported active) or `never`.
- `scope: all` audits every manifest in the repository instead of the
  change, for a nightly run on `schedule`.
- `home`: where the scanner keeps its keys. The default,
  `~/.skytale-ci`, lasts as long as the runner does, so
  a persistent runner makes its keys once and a hosted runner on every job.
- Outputs `affected` and `exploited` give the counts to later steps.

## Why this matters now

Your dependency list, with exact versions and which of them are
vulnerable, is a map of where to attack you. Software supply-chain
attacks have become routine: the xz-utils backdoor in 2024, the
self-spreading npm worms of 2025, malicious packages published to every
major registry every week. The tools that guard against them are targets
too: Codecov's uploader (2021), CircleCI (2023) and the tj-actions GitHub
Action (2025) were each compromised and exposed their customers' secrets.

A hosted scanner holds the exact package-and-version list of every
project of every customer, and which entries are open to attack. Anything
that holds that list can be breached, subpoenaed or sold. With this
scanner the list never exists anywhere but on your machine: a breach of
our server, a request for your data or a rogue insider all find
ciphertext they cannot read.

## What you get

- **Findings you can act on.** Every finding carries the fixed-in version
  and whether the vulnerability is being exploited: CISA's known-exploited
  catalog, FIRST EPSS, CISA's SSVC assessment, Metasploit modules, Nuclei
  templates and public proof-of-concept code. A malicious package is
  flagged to remove, not to upgrade.
- **Less noise.** When an advisory names the vulnerable functions and your
  code calls none of them, the finding is marked *unreachable*.
- **The whole tree.** A lockfile or an SBOM names every package the
  resolve settled on, and every one of them is audited -- not just the
  ones you declared. Where the file also states who requires what
  (package-lock.json, Cargo.lock, poetry.lock, uv.lock, Gemfile.lock, a
  CycloneDX SBOM with a dependency section) an indirect finding carries
  the path that pulls it in; where it only lists resolved versions
  (yarn.lock, pnpm-lock.yaml, go.sum, go.mod, gradle.lockfile) the finding
  arrives without that path. A hand-written manifest -- requirements.txt,
  pyproject.toml, pom.xml, vcpkg.json -- lists only what the project asks
  for, so its report says in as many words that indirect dependencies were
  not checked, rather than leaving you to assume they were.
- **Just the change.** Give it a pull request's diff and it checks only
  the dependencies that diff adds, by file and line.
- **Vulnerable library code.** A scanned source file is also fingerprinted
  (hashes of runs of its tokens, so the text itself stays on your machine)
  and the hashes are checked against the pre-fix code of every advisory
  that names a fix commit. A `vulnerable library code` finding means the
  file contains a named library's code from before the fix for a named
  advisory, even where nothing imports the package that code came from.
- **Broad coverage.** Exactly these files are parsed: requirements.txt,
  pyproject.toml, poetry.lock, uv.lock, package-lock.json, yarn.lock,
  pnpm-lock.yaml, Cargo.lock, go.mod, go.sum, Gemfile.lock, mix.lock,
  pom.xml, gradle.lockfile, packages.lock.json, composer.lock, conan.lock,
  vcpkg.json, Julia's Manifest.toml, pubspec.lock, Package.resolved,
  renv.lock, a cabal freeze file, an opam lock file, and CycloneDX or SPDX
  JSON SBOMs -- plus the
  imports of Python, JavaScript/TypeScript and C/C++
  source. A pom.xml resolves the versions the file itself holds (its
  properties, its parent's version, its own dependencyManagement). For a
  handful of widely used parents and BOMs -- Spring Boot's starter parent
  and dependencies BOM, the Spring Framework and Spring AI BOMs, the
  Quarkus BOM, the Kotlin BOM -- it also resolves the versions those
  manage for their own artifacts, out of a table shipped with the client
  and marked `BOM-resolved` on the report: no parent POM is ever fetched,
  so nothing tells Maven Central which parent you build against. A
  version anything else holds is reported as unchecked rather than
  guessed. The data
  is OSV, every ecosystem whose licence allows us to serve it, merged
  across the databases that publish the same advisory and expanded to
  exact versions, plus advisories OSV does not carry.
- **Always current.** The index is rebuilt from the upstream feeds every
  day; there is no database for you to download or keep fresh.
- **Works where you work.** An MCP server for AI coding agents, a command
  line, JSON or SARIF output for code-scanning tools, and a CI action for
  GitHub Actions, Gitea Actions and Forgejo Actions.

## How it compares

|  | Hosted scanners | Skytale |
|---|---|---|
| Your dependency list leaves your machine | Yes | **No: only ciphertext does** |
| The vendor sees your dependency list | Yes | **No: encrypted** |
| A vendor breach exposes your dependency list | Yes | **No: we never had it** |
| Current data with nothing to maintain | Yes | **Yes** |
| Exploitation signals and reachability | Varies | **Built in** |

## Don't trust us: check

The client's full source is here. One file holds every
request it makes, apart from downloading a signed update, and that file
refuses to send any body the local encryptor did not produce. The closed search engine runs in a
sandbox with no network and no file access. `build_auditable.sh` rebuilds
the client from this source, proves its own checks would catch a broken
build, and on Linux confirms that what you built is the binary you run.
[SECURITY.md](SECURITY.md) walks through each step and the command that
checks it.

The encryption hides which packages you audit; it does not make the
answers true. `skytale --known-answers` audits a
fixed set of pins whose advisory is published -- Log4Shell among them --
and exits 1 if any of them comes back wrong, so a stale or broken index
is something you can catch rather than something you have to trust.

## What is here

`src/` is the whole host, split by what each part does.

- `src/crypto/`: makes the ciphertext.
  - `encryption.cpp`: the OpenFHE wrapper. Encrypt, decrypt and key
    generation, one library call each.
  - `ct_transport.cpp`: turns ciphertext into wire bytes, and takes
    nothing else.
  - `crypto_pack.cpp`, `eval_key_raw.h`: key custody. The key pair every
    encryption uses is loaded here, and every byte of the public-key
    upload is packed here. The planner, in its sandbox, never sees it.
  - `device_key.h`: how the secret key is encrypted at rest.
- `src/egress/`: every request the scanner makes, except the updater's
  download of a new release (`src/update/` below).
  - `http_egress.c`: every one of those transfers.
  - `egress_url_policy.h`, `egress_header_policy.c`, `egress_pins.c`: the
    only endpoints, headers and header values a request may carry.
  - `ciphertext_seal.c`: only your own encryptor's output may be sent.
  - `verify_egress.c`: a self-test of those rules, run by every build.
- `src/host/`: the program around them: the MCP server on standard input
  and output, the command line, the config and identity files, the warmup
  download, the request loop that carries your ciphertext, and the host's end
  of the pipe to the planner.
- `src/planner_ipc/`: the planner's whole world.
  - `planner_pipe.h`: every message the host and the planner exchange.
  - `planner_sandbox.c`: starts the planner with no network, no way to open
    a file, no new processes and an empty environment.
  - `verify_sandbox.c`, `sandbox_probe.c`: a stand-in planner that tries to
    escape, and the self-test that requires every attempt refused. Run by
    every build.
  - `hop_ladder.c`: the host's side of a search, including the retries it
    allows.
- `src/update/`: the self-updater. Its version check goes through the
  egress; its download of a new release, with `curl`, is the one transfer
  outside it. It checks the release's signature against the release key in
  `release_pubkey.h`, and installs it, planner included.
- `src/macos/`: on macOS, the few OpenSSL calls the scanner makes,
  implemented over Apple's CommonCrypto, with the published test vectors
  that hold them correct.
- `src/common/`: the version and product constants, the shape of one
  encrypted search, a checked allocator and a bounded string append.

Beside `src/`:

- `build_auditable.sh`: compiles all of the above yourself, runs the two
  self-tests, and links the host.
- `fetch_release.sh`: downloads a signed release, checks it, and unpacks
  its planner and dependencies here.
- `SECURITY.md`: what is claimed, the command that checks each claim,
  what you are trusting, and the encryption parameters.
- `SOURCE`: the source revision this tree matches. A release's version
  (`<release>+<revision>.<date>`) names the same revision.

## What is closed, and why that is safe to run

The planner (`lib/skytale-planner` in a release) is the scanner's closed
search engine. It reads what you audit or scan, because finding packages
means reading them out of your manifest, source file or diff. It cannot
send any of it anywhere: the host starts it inside the sandbox in
`src/planner_ipc/`, with only a pipe back to the host, and the host does
everything that touches the outside. It encrypts each search the planner
names, builds the request, sends it, and decrypts the answer.

The key pair those searches are encrypted under is generated, loaded and
held by the open `src/crypto/crypto_pack.cpp`, and the planner never sees
it. Whatever the planner names, the server sees only ciphertext.

You do not have to take that on trust. The build compiles the sandbox and
runs a stand-in planner under it that attempts every escape (a network
connection, a file read, a file write, a new process, a signal to the host,
the environment) and fails unless each one is refused.

## Verify a release

1. Fetch the signed release. The script checks the release signature, then
   checks that the source shipped inside the release is byte-identical to
   `src/` here:

       bash fetch_release.sh

2. Build the host from your own copy of the source. The build runs the
   egress self-test and the sandbox self-test first and refuses to link if
   either fails:

       bash build_auditable.sh

   The build links the OpenFHE archives and headers the release ships
   (about 30 seconds). `bash build_auditable.sh --build-openfhe` instead
   downloads OpenFHE v1.4.2 and cereal v1.3.2 from upstream, checks each
   against the sha256 in the script, applies the one-line change the
   release makes (30-bit auxiliary primes for key switching), builds them
   and replaces the shipped archives and headers with the result (about 5
   minutes, needs curl, cmake and make). The host then no longer links the
   archives the release was built with, so expect the digest check at the
   end not to match.

   The release binary is this script's own output on both platforms, so the
   run ends in `DIGEST MATCH`: the host you run is the source you just
   compiled. On Linux it is built in the pinned toolchain image that ships
   with it. On macOS it is built with the clang and macOS SDK recorded in
   `MACOS_TOOLCHAIN` beside the script, for a fixed deployment target, and
   the two binaries are compared with their ad-hoc code signatures removed
   (Apple's `codesign` makes those, not your compiler). A Mac on a different
   Xcode ends in `DIGEST DIFFER`, and the script prints both toolchains so
   you know which one reproduces the release.

3. Read `src/egress/http_egress.c` and `src/planner_ipc/planner_pipe.h`.
   They are short, and they are the claim: the first is every way out of
   the host, the second is everything the planner can say or hear.

## Auto-update and what it may replace

The scanner updates itself. On startup, and every six hours while it runs,
it compares the version it has against the published one and installs a
newer signed release in the background.

An update replaces three things: the `skytale`
binary, the closed objects in `lib/`, and `VERSION`. It does not touch
`src/`, `build_auditable.sh` or anything else in this tree, so the sources
you read stay the sources you read. To move this tree to a newer release,
run `bash fetch_release.sh` yourself: it checks the release signature and
then checks the source inside the release against `src/` here, byte for
byte.

Because an update changes the binary and `lib/` underneath them, a build
you made with `build_auditable.sh` stops matching the installed binary
once one lands. To hold one audited version in place, turn auto-update
off:

    export SKYTALE_NO_UPDATE=1

Any value works, and the setting is permanent if you add
`auto_update=off` to `~/.skytale/config` instead.

## Licence

The source in this repository is under the Business Source License 1.1
([LICENSE](LICENSE)). You may read, build, modify and run it, in production
too: to audit your own projects and the projects you build for others. The
one use it reserves is offering it to others as a hosted scanning service.
Four years after each version is published, that version becomes Apache
2.0.

The closed search engine and the third-party libraries a release ships
(OpenFHE, cereal, libcurl, zstd and OpenSSL) are not part of this source and
come under their own licences. The `deps.lock` a release carries beside
its sources is the pin file of every Skytale client, so it also names
archives the scanner never links: tokenizers-cpp, mbedtls, yaml-cpp,
json.hpp, onnxruntime and the tokenizer and model files.

## Reporting a security issue

Email hello@skytalelabs.com.
