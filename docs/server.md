# Signing through a server

`endorse-server` keeps keys on one machine and signs for others: build machines, CI jobs, other people's laptops. A client sends what the signature is made from (the signed attributes, which hold the file's hash, or for Minisign the hash itself) and gets the signature back. The file never leaves the client, and the key never leaves the server. As the agent does, the server rebuilds each request with endorse's own code and signs only what comes out the same. For Authenticode, that means it signs only what endorse builds. For Minisign, any 64-byte value passes as a file's hash, so whoever may use a Minisign key on the server can sign any file with it ([Minisign](minisign.md)).

## The client

A client's profile:

```toml
[profiles.codesign]
provider    = "remote"
server      = "https://sign.example.com"
key         = "codesign"      # the key's name on the server; default the profile's name
description = "My App"
```

```sh
endorse sign -p codesign app.exe
```

`server` must start with `https://`, or with `http://` for `localhost`, `127.0.0.1` or `[::1]`. `format`, `digest`, `description`, `url`, `timestamp`, `if_signed`, `public_key` and `trusted_comment` work as in any other profile; a Minisign profile needs `public_key`, as it does with the agent. The client timestamps each signature itself. `session = "agent"` is an error, since the server holds the key already.

The client proves who it is with a token. In a GitHub Actions job, endorse asks GitHub for the job's ID token, made out to the profile's `server`:

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - run: endorse sign -p codesign dist/MyApp.exe
```

Elsewhere, put a token in [your own file](profiles.md#your-own-file) under the server's URL, written as the profile writes it. Headers for a proxy in front of the server (Cloudflare Access, say) go there too:

```toml
[servers."https://sign.example.com"]
token = "${env.SIGN_TOKEN}"

[servers."https://sign.example.com".headers]
CF-Access-Client-Id     = "${env.CF_ACCESS_CLIENT_ID}"
CF-Access-Client-Secret = "${env.CF_ACCESS_CLIENT_SECRET}"
```

In CI, that file must come from somewhere a pull request can't change: a file the workflow writes outside the checkout, from a secret or variable, or one kept on the runner. Point endorse at it with `ENDORSE_USER_CONFIG`, and never at a file in the checkout of the code being built, since your own file may do everything a project's file may not. `[servers]` is an error in a project's `endorse.toml`, because the token and headers go to whatever address the table names. A project's file may name the `server`: GitHub's token is made out to that URL, so a file that points somewhere else gets a token only that other server would accept. Headers endorse sets itself, such as `Authorization`, `Content-Type` and `Idempotency-Key`, can't be set there.

When the server is busy it says when to check back, and endorse does, for up to 30 minutes; then it withdraws the request. A GitHub token the server refuses is fetched again once, and a server that answers 503 is tried again up to five times. A request sent again carries the same idempotency key, so nothing is signed twice. Redirects aren't followed, and an answer that isn't the server's own (a proxy's login page, say) is reported without its content. Text the server sends, such as its messages and its keys' names, is shown on one line, with each control character and each bidirectional or invisible formatting character written as its `\u{…}` escape, so a server, or anything answering in its place, can't act on your terminal or start a line a CI job would read as a command.

## Proof that a signature was logged

Each signature comes with proof that the server wrote it to its audit log ([below](#the-audit-log)), and endorse checks that proof before it uses the signature. The log signs its checkpoints twice: with Ed25519, and with ML-DSA-44, a post-quantum signature that still holds if Ed25519 falls to a quantum computer. The ML-DSA code is young and not yet audited, so the Ed25519 signature stays beside it rather than giving way to it. To check the log's signatures on the proof too, give the profile the log's public keys. The server prints them when it starts, and `GET /v1/log` returns them. They're public, so a project's file may hold them:

```toml
[profiles.codesign]
provider = "remote"
server   = "https://sign.example.com"
log_key = [
  "sign.example.com+5f1c09e2+AZ0x…",
  """\
    sign.example.com+9d04c1aa+BqK3…\
    …\
    """,
]
```

`endorse log show` prints that setting for the profile, ready to paste, then the log's latest checkpoint. The ML-DSA-44 key is some 1,800 characters, so it's wrapped, each line ending with `\`, which TOML joins back together. Without `log_key` in the profile, the keys it prints are as the server states them. `log_key` may also be a single key, as profiles from before the second key have it; `endorse log show` then says the log also signs with a key the profile doesn't pin.

A pin in your own file's `[profiles.codesign]` applies only to a project profile named `codesign`, so a project that renames its profile drops it, while the token still goes to the server. To pin the log's keys for the server itself, put `log_key` in its `[servers."URL"]`, a key or a list as in a profile:

```toml
[servers."https://sign.example.com"]
token   = "${env.SIGN_TOKEN}"
log_key = ["sign.example.com+5f1c09e2+AZ0x…", "sign.example.com+9d04c1aa+BqK3…"]
```

Those keys apply to every profile that signs through that server, together with the profile's own `log_key`: the server's checkpoints must be signed by all of them, for `endorse sign`, `endorse log show` and `endorse log check` alike. Pins that can't all be one log's keys (two names, or two keys of one kind) are an error.

A proof holds only if its log line records this signature, made with the key the profile asked for, over the file whose digest the request carries. With `log_key`, an answer with no proof, or with a checkpoint that isn't signed by every key the profile pins, is an error, and the file is left as it was. The second signature adds about 3.2 KB to each answer and to each checkpoint endorse prints.

A checkpoint that holds a control character other than a line break, or a bidirectional or invisible formatting character, isn't one endorse reads, so it proves nothing. Of the rest, endorse prints or saves a server's checkpoint, here and in `endorse log`, only when it's a checkpoint's three lines and its signature lines, with no other lines and no line that starts with `::`; otherwise it says the server's checkpoint isn't one it can show, without its content, and the signatures stand.

Once it has signed, `endorse sign` prints the log's checkpoint that covers this run's signatures. Keep it (a CI job's log does), and later check the server's log against it:

```sh
endorse-server check-log --checkpoint saved.checkpoint /srv/endorse/audit.jsonl
```

Or, without access to the server's disk, ask the server to prove its log has only grown since:

```sh
endorse log check saved.checkpoint
```

It says one of three things. The log still holds the lines the checkpoint covers, and how many it has now: it exits 0. The log has fewer lines than that, so lines were removed. Or the log's first lines aren't the ones the checkpoint was made over, so a line was changed or replaced. The last two are errors. With `log_key`, the server's checkpoint must be signed by every key it pins, and the saved one by one of them at least, since a checkpoint saved before the log had its ML-DSA-44 key carries only the Ed25519 signature; without `log_key`, their signatures aren't checked, and endorse says so. `-` reads the checkpoint from standard input.

For a scheduled job, `endorse log check --update log.checkpoint` replaces the file with the latest checkpoint once the check holds, and when the file isn't there yet, saves the latest checkpoint to start with. The file has to be kept between runs; after a check that fails, it's left as it was. Asking needs a token the server accepts, which today means a job's ID token, as for signing, though no key need be granted to it. The server answers this at `GET /v1/log/consistency?from=N`, with the proof from its first N lines to the latest checkpoint, or with 409 and the latest checkpoint when it has fewer than N.

## Running the server

The server has a file of its own:

```toml
# endorse-server.toml
[server]
url = "https://sign.example.com"   # tokens must be made out to exactly this
log = "audit.jsonl"
# log_name = "sign.example.com"    # the log's name, if not taken from url

[[listen]]
address = "127.0.0.1:8080"
tls = "off"

[issuers.github]
url = "https://token.actions.githubusercontent.com"

[workloads.release-ci]
issuer = "github"
claims = { repository_id = 812345678, ref = "refs/tags/v*", environment = "release" }

[profiles.codesign]                # an endorse.toml profile, nothing restricted
provider = "file"
key = "/srv/endorse/signer.pfx"
password = "${env.SIGNER_PASSWORD}"

[[allow]]
who = ["release-ci"]
keys = ["codesign"]

[[anchors]]                        # another copy of each checkpoint
type = "file"
path = "/mnt/backup/endorse.checkpoint"
```

```sh
endorse-server --config /srv/endorse/endorse-server.toml
endorse-server check-log /srv/endorse/audit.jsonl
```

A token must come from one of the `[issuers]`, signed with a key it publishes and made out to `url`; its claims make it one or more workloads, and `[[allow]]` says which keys they may use. A ticket belongs to the whole caller: the issuer, the token's subject and the workloads it matched, so two workflows whose tokens share a subject don't see or withdraw each other's tickets.

A GitHub Actions workload must match `repository_id` or `repository_owner_id` exactly, since a name can change hands. That holds for every GitHub issuer: `https://token.actions.githubusercontent.com`, an enterprise's own issuer under it (`https://token.actions.githubusercontent.com/NAME`), and GitHub Enterprise Server's, whose table says so with `kind = "github"` (the only kind there is yet). A workload that matches `repository_owner_id` but not `repository_id` matches every repository of that owner, and any of them can set the other claims, such as an environment or a ref, to what the workload asks for. Such a workload must say that's meant with `any_repository = true`; one that matches `repository_id` can't set it:

```toml
[workloads.any-of-ours]
issuer = "github"
claims = { repository_owner_id = 1234567, environment = "release" }
any_repository = true
```

The server serves plain HTTP. Put a proxy that ends TLS in front of it and listen on a loopback address; it warns when it listens on any other. `GET /v1/health` needs no token, for the proxy's health check.

The audit log records where each request came from, as two fields under `peer`: `address`, the connection the server saw itself, and, when that is the listener's `trusted_proxy`, `client_address_by_proxy`, the client's address as the proxy says it. Behind a proxy the first is always the proxy, and the second is its word. By default that is the last entry of the last `X-Forwarded-For` header, the one the trusted proxy added itself; the entries before it are whatever the client sent. Behind a chain of proxies (Cloudflare, then Traefik, say) the last entry is the proxy before the trusted one, not the client. For that, name the header the outer proxy sets and overwrites, and it is read in place of `X-Forwarded-For`:

```toml
[[listen]]
address = "127.0.0.1:8080"
tls = "off"
trusted_proxy = "127.0.0.1"
client_address_header = "CF-Connecting-IP"
```

Nothing is recorded then when the header is missing, given more than once, or isn't an IP address. Every proxy between it and the server must pass the header on unchanged, and nothing else may reach the trusted proxy, or a client can set the header itself. `client_address_header` needs `trusted_proxy`.

### In a container

Each release has an image, `ghcr.io/celarihq/endorse-server`, tagged with its version. It holds the server and the libraries it needs and nothing else: no shell and no package manager. It runs as a user that isn't root (number 65532), and carries its licence and the licences of what it's built with in `/usr/share/doc/endorse-server`.

```yaml
services:
  endorse-server:
    image: ghcr.io/celarihq/endorse-server:0.1.0   # better: add the image's digest, @sha256:…
    init: true              # so that stopping the container stops the server at once
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      SIGNER_PASSWORD: ${SIGNER_PASSWORD}
    volumes:
      - ./endorse-server.toml:/etc/endorse/endorse-server.toml:ro
      - ./signer.pfx:/etc/endorse/signer.pfx:ro
      - endorse-log:/var/lib/endorse                  # the audit log, its key and its checkpoint
      - /mnt/backup/endorse:/var/lib/endorse-anchor   # a copy of each checkpoint, on another disk

volumes:
  endorse-log:
```

The image looks for its file at `/etc/endorse/endorse-server.toml`. Three things in that file differ from a server run by hand:

- `log` names a file in a folder the container can write and that outlives it: `log = "/var/lib/endorse/audit.jsonl"`. The image has that folder, owned by its user, and a new volume mounted there takes that owner. A folder of your own mounted there, as for the anchor above, must be writable by user 65532.
- `[[listen]]` can't use a loopback address, since the proxy is in another container: use `address = "0.0.0.0:8080"`, set `trusted_proxy` to the proxy's address, and let only the proxy's network reach the port. The server still warns that the address isn't loopback.
- Paths to keys are the paths inside the container.

`init: true` matters because the server doesn't handle the stop signal itself, and the first process in a container ignores a signal it doesn't handle; without it, `docker stop` waits ten seconds and then kills the server. Either way no line of the log is lost: a signature is released only once its line is on disk.

A key on a token or an HSM hasn't been tried in a container.

## The audit log

Everything signed or failed is a line of JSON in the audit log, and so is a refusal, up to a limit: each caller's first 10 refusals in a minute, and the first in a minute of those refused before the server knows who they are (no token, or one it doesn't accept). The rest are counted, and once the minute is over one line says how many there were, for what reasons, and, for those the server didn't know, from where. A line holds the time, the key and its certificate's serial number, the file's hash, the description and URL or trusted comment, who asked (issuer, subject and workloads) and from where. Each line holds the SHA-256 of the line before it, so `check-log` finds a line that was changed or taken out, unless every line after it was rewritten to match. Nothing is signed while the log can't be written, not even what was asked for before it broke: those items fail without the key being used. The log, its checkpoint file and each anchor file are made readable and writable by their owner only on Unix (mode 0600), as the key file is; a file that is already there keeps its mode. While the server runs it has the log to itself: on Unix it holds an exclusive lock on it, and on Windows no one else may open it to write. A second server started on the same log says another endorse-server has it open and doesn't start. `check-log` only reads, so it works while the server runs.

The lines are also the leaves of a Merkle tree (RFC 6962). After each write the server signs a checkpoint, the tree's size and root, with the log's own keys: Ed25519 first, then ML-DSA-44, as a C2SP tlog-cosignature at the server's time. The keys are in `audit.jsonl.key`, one on each line, made at the first start: keep it with the log, and back it up. The keys are named then, after `log_name` in `[server]` if it's set and after `url` without `https://` if it isn't, and that name is the log's for good: it starts every checkpoint and every public key. A `log_name` that differs from it later stops the server from starting; a `url` that no longer gives it only makes the server say so at start. A log from before the second key has only the Ed25519 line there; at its next start the server adds an ML-DSA-44 key by the same name, rewriting the file in one step, and says so. The latest checkpoint goes to `audit.jsonl.checkpoint` and to each `[[anchors]]` file (`type = "file"` is the only kind yet; a relative `path` is taken from the config file's folder). Every signature's answer holds its log line, the line's place in the tree, and the checkpoint. Lines that arrive while the log is writing are written together, with one sync to disk and one checkpoint for them all, and each still gets its own proof, so a signature's checkpoint may cover lines after its own. A write that fails fails every line in it and leaves the log as it was, cut back to its last whole line if the write got part way. `GET /v1/log` returns `{"keys": [...], "checkpoint": "..."}`, the log's public keys, Ed25519 first, and its latest checkpoint, to anyone the server knows.

At start the server checks the log against `audit.jsonl.checkpoint` and each anchor, and won't start if lines were removed from the end, a line was changed or replaced, or a checkpoint isn't signed by the log's keys. One signature is enough there, so a checkpoint from before the second key still holds, but a signature by one of the log's keys that doesn't verify is an error. `check-log` does the same, with `--checkpoint` for each saved checkpoint and `--key` for each public key. Without `--key` it uses `audit.jsonl.key` if it's there, and otherwise says it didn't check the signatures. With no checkpoint at all, neither beside the log nor given, it says the lines are chained and exits 0, but warns that nothing shows whether lines were removed from the end.

A configured anchor that holds no checkpoint while the log has lines stops the server from starting, since the checkpoint there may have been taken away to hide lines removed from the end. When the anchor is new, name it for that start, once for each new anchor; the path must be one of the `[[anchors]]`:

```sh
endorse-server --config /srv/endorse/endorse-server.toml --new-anchor /mnt/backup/endorse.checkpoint
```

`audit.jsonl.checkpoint` beside the log is only noted when it's missing. Before an anchor's checkpoint is replaced, the one there is checked: it must be signed by one of the log's keys, cover no more lines than the new one, and be an earlier state of this log. One that isn't (a larger one, another log's, one not signed) is left as it is. An anchor's path is compared with the log, its key and its checkpoint file once its folder is resolved, so the log by another spelling (`sub/../audit.jsonl`) isn't taken as an anchor.

An anchor that can't be written, or that holds a checkpoint that isn't an earlier state of the log, doesn't stop signing; the log records it once (`anchor_failed`), and again when it works (`anchor_resumed`).

What this catches: an edit, a removal or a rewrite of anything a checkpoint already covers, by anyone who holds that checkpoint: the server at start, an anchor, or a CI job's log where endorse printed it. What it doesn't: changes after the last checkpoint someone outside holds, and someone who can rewrite the log, its key and every copy of the checkpoints. `audit.jsonl.checkpoint` sits beside the log, so against someone who can rewrite the server's own disk, only an anchor on another volume or machine helps.

Limits for now: the tree is held in memory (about 64 bytes a line) and rebuilt from the log at each start; only file anchors; one Ed25519 and one ML-DSA-44 key, with no way yet to replace either. Looking up a signature in the log, or reading its lines over HTTP, isn't there yet.

## Many signatures at once

A profile in the server's file may set its key's `concurrent`, `retries`, `retry_wait` and `max_wait`, and a Certum key's `batch`, which hold for every client of that key, as in endorse.toml; timestamp settings are refused there, timestamps being the client's. The server signs with each key up to its limit at once: an azure key's `concurrent`, or its provider's default; a certum key's `concurrent` times its `batch`, up to 64, so that signatures asked for together can share a task while the key still has no more than `concurrent` tasks in flight; a key file's `concurrent`, or one for each of the machine's processors, up to 64; a token, one at a time. Across all its keys it has at most `concurrent` signatures in progress, from `[server]` (16 unless it says, 1 to 256), handed out in the order they were asked for. A key whose login has ended is opened again once, however many signatures are waiting for it. If that fails, so do they, and so does every signature that needs the key in the next minute, without another login (for Certum, another one-time code); the first after that tries again. A signing request's ticket is kept for ten minutes after it finishes, so a client can come back for its signatures, but no more than 256 of one caller's and 4,096 in all, the oldest going first.

When `endorse sign` signs several files at once through a server, it sends their signatures as lists, up to 64 in a request: the first waits 5 ms for the others, and those asked for while a list is in flight go in the next. Each signature, and the proof that it is in the log, is still checked by itself, and one that fails fails only its own file.

## Not done yet

People signing in (only workloads with ID tokens can sign), approval (a key whose policy asks for it is refused for now), timestamps through the server, and TLS of its own.
