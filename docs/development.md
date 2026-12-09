# Development

## Checks

```sh
mise run check
```

Runs `cargo fmt --check`, clippy with `-D warnings` and the tests, with the tools pinned in `mise.toml`.

GitHub runs the same three steps on Linux and Windows for every push to `main` or `develop`, and on macOS too for pull requests to `main` (`.github/workflows/checks.yml`).

## Layout

- `crates/endorse-core`: key sources (file, PKCS#11, Certum, Azure, minisign key files, a signing server), hashing (behind a backend trait; RustCrypto by default), Authenticode and Minisign signature building, timestamps, the limits on calls to a service, ID token checks, and the audit log's Merkle tree and checkpoints. No network or config code: the Certum, Azure and server protocols are here, but the caller supplies the HTTP client.
- `crates/endorse-config`: finding, reading and resolving `endorse.toml`.
- `crates/endorse-keys`: opening a profile's key for the two programs, with the HTTP client and the saved Certum session.
- `crates/endorse`: the command-line tool, including terminal prompts and the agent.
- `crates/endorse-server`: the signing server. It is the only async code.

## What the tests cover

Each format endorse writes is checked against a tool that isn't endorse. The fixtures in `crates/endorse-core/tests/fixtures` are made by `make.sh` there; their keys are for tests only.

### Authenticode

- File hashes are compared with the values signtool printed for the same files: 64-bit and 32-bit PE files, and an MSI.
- A change to an MSI stream after signing must be caught.
- On Windows the tests also run signtool, `Get-AuthenticodeSignature` and imagehlp's checksum against files endorse signs, including MSIs with nested storages and an MSI signed by signtool that endorse then timestamps.

### Timestamps and intermediates

- Timestamps run against a fake RFC 3161 server in the test code, including replies with the wrong nonce, hash or signature, flaky and unreachable servers, and adding timestamps to signed files (one signed by signtool on Windows).
- Fetching intermediates is tested against a fake server, with an impostor that has the right name but the wrong key.
- `ENDORSE_LIVE_TSA=1` adds a test against Certum's real timestamp server, and `ENDORSE_LIVE_AIA=1` one that follows the AIA link from Certum's code signing intermediate to its root.

### Certum SimplySign

- It is tested against a fake service that follows the same login, redirects and tasks, and signs with the test key, so a file signed through it must match the same file signed from PEM.
- The fake also tries redirects and task links to other hosts, failed tasks, expired sessions and bad signatures.
- The fake holds a task open while more signatures are asked for. With a `batch` above 1, those must share the next task, one digest type to a task and each digest once, every caller getting the signature for its own digest.
- A digest missing from the reply, a task that fails or a caller that panics must reach every caller it should and no other.

### Azure Artifact Signing

- It is tested the same way, against a fake Entra token endpoint and signing service, including slow and failed operations, a refused secret or token, a missing role, and a certificate renewed mid-run.
- The OIDC login runs against a fake GitHub ID token service.
- The Azure CLI login is tested with a stand-in `az`.

### Limits on calls

- The pacer that keeps calls to one service in bounds is tested with real threads: never more calls at once than allowed, a slot freed when its holder panics, and the exact waits for each answer.
- Both providers' fakes answer HTTP 429 and 503. A request that starts a signature must be sent again only after a 429, and two threads signing through one key must take turns when its limit is one.
- Timestamp servers get the same treatment.

### Several files at once

- `endorse sign` is run over several files against a timestamp server on a local port that holds each request until another arrives. Two must be in progress at once by default, and one with `concurrent = 1` or `--jobs 1`.
- Answered last to first, the files' lines must still come out in the order given.
- A file that can't be signed must leave the others signed and its error in its place.

### Minisign

- Signatures must match, byte for byte, those the reference `minisign` (pinned in `mise.toml`) made over the same file with the same comments, for an encrypted and an unencrypted key.
- They must pass the separate `minisign-verify` crate, which also has to catch a changed file or trusted comment.
- Signing through the agent must give the same lines.

### The agent

- The agent's check must pass what endorse builds.
- It must refuse requests with an extra, repeated or reordered attribute, a hash that doesn't match, older signtool content, trailing bytes, the wrong scheme, or a Minisign signature that isn't the key's own.

### The client for a signing server

- It is tested against a fake server, including tickets that take a while or never finish, refused tokens, a busy server and a proxy's page.
- Signatures asked for together from many threads must go as lists of up to 64 in the order asked, each caller getting its own signature or error.
- Over real sockets against `endorse-server` itself, a file signed through it must match the same file signed from PEM, byte for byte.
- The client must refuse a proof that doesn't hold.

### The signing server

- Its token check is tested with ID tokens OpenSSL signed (RS256 and ES256), and must refuse the wrong audience, issuer, time, algorithm or key and any changed token.
- Its own tests cover the configuration, grants and policies, tickets, and an audit log that must stay chained, hold no part of a token, and stop signing when it can't be written.
- Lines written from many threads at once, with the disk slowed down, must share syncs and checkpoints, land in the file in the order of their places, and each come with a proof that holds.
- A group whose write fails, stops half way or whose writer panics must fail only its own lines and leave the file as it was.
- The server must refuse to start after a line is changed (with the chain mended or not), lines are cut from the end, the log is swapped for another, its key is lost, or a checkpoint is signed by another key.
- A failing anchor must not hold up signing.

### The log's tree and checkpoints

- The Merkle tree and signed notes are checked against Go's `golang.org/x/mod/sumdb`. Roots, inclusion proofs and consistency proofs for trees of up to 1000 lines, and a checkpoint signed with a test key, must match it byte for byte (fixtures made by `make.sh tlog`).
- A proof with a bit flipped, a hash too many or too few, or the wrong place or size must fail.
- The ML-DSA-44 signature is checked both ways against `filippo.io/torchwood` and Go's `crypto/mldsa`. endorse must derive the same public key from a test seed and open a checkpoint torchwood signed, and must refuse it with the time, the signature or the checkpoint changed, or the line cut short.
- `make.sh tlog` fails unless torchwood opens a checkpoint endorse signed, committed as `tlog-endorse.note`.
- `endorse log check` is tested against a fake server whose log lost lines, had an early line changed, or answers with a flipped bit, the wrong size, origin or key, and against the real server with checkpoints `endorse sign` printed.

## Token tests

The SoftHSM tests run only when `ENDORSE_TEST_SOFTHSM_MODULE` names SoftHSM's library. They need `softhsm2-util` and OpenSC's `pkcs11-tool`, which Debian and Ubuntu package (there's no current SoftHSM for Windows; WSL works). Each test builds its own token, and signing through it must give the same bytes as signing with the same key from PEM:

```sh
ENDORSE_TEST_SOFTHSM_MODULE=/usr/lib/softhsm/libsofthsm2.so mise run check
```
