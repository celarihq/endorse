# endorse

Sign Windows binaries and other files from Linux, macOS or Windows, with the key wherever it lives: a file, a PKCS#11 token (tested with a YubiKey 4), or a cloud service (Certum SimplySign, Azure Artifact Signing).

Work in progress. It can sign PE files (EXE, DLL, SYS, ...) and Windows Installer files (MSI, MSP, MST) with an RSA, P-256 or P-384 key from a PEM or PFX file or a PKCS#11 token, with an RFC 3161 timestamp. It can also make Minisign signatures of any file with a minisign key ([below](#minisign)). The `go-prototype` branch has a working Go version for Certum SimplySign only, kept as a reference.

## Signing

```sh
endorse sign --key signer.key --cert chain.pem app.exe
ENDORSE_KEY_PASSWORD=... endorse sign --key signer.pfx --digest sha384 -o signed.exe app.exe
```

- Keys: RSA, or ECDSA on P-256 or P-384.
- PEM keys: PKCS#8, PKCS#1 (RSA) or SEC1 (`EC PRIVATE KEY`), or encrypted PKCS#8 (`ENCRYPTED PRIVATE KEY`, PBKDF2 or scrypt with AES or 3DES, as `openssl pkcs8 -topk8` writes). OpenSSL's older `Proc-Type` encryption isn't supported; convert such a key with `openssl pkcs8 -topk8`. `--cert` names a PEM file with the signing certificate and its intermediates; without it they're read from the key file.
- PFX files: modern (AES) or legacy (3DES, RC2).
- A key's password (PFX or encrypted PEM) comes from `ENDORSE_KEY_PASSWORD`, or the variable `--password-env` names.
- `--description` and `--url` set what Windows shows for the program, as signtool's `/d` and `/du` do.
- Files are signed in place unless `-o` is given. What happens to a file that's already signed is up to `--if-signed` ([below](#files-that-are-already-signed)); by default its signature is replaced.
- The format comes from the file's content, not its name, so one command can sign a mix: `endorse sign Setup.exe Setup.msi`.
- Signatures are timestamped. With `--timestamp-url` (repeatable), only the servers named are used, in order. Without it, `--key` uses DigiCert's server. A profile uses its provider's server: Certum's for `certum`, Microsoft's for `azure`, DigiCert's for `file` and `pkcs11`. Then come the servers the configuration's other profiles use, in profile-name order, then DigiCert's. A profile for a certificate from another CA should name that CA's server in `timestamp.urls` ([below](#profiles)). `--timestamp-digest` picks the request's digest (signtool's `/td`); `--no-timestamp` leaves the timestamp out.
- Missing intermediates are fetched (below); `--no-aia` turns that off.
- `-v` says which timestamp servers each step will use, in order, and what was done for each file and which server stamped it.
- Several files are signed at once: eight by default, or `--jobs N` (`-j`), from 1 to 64. Each file is still read, hashed, signed, timestamped and written by itself, so no more than that many are in memory. What `-v`, a warning or an error says about a file comes out in the order the files were given, as if they were signed one after another. A file named twice, in any spelling, is signed twice, in turn.
- A file that can't be signed doesn't stop the others: each one is tried, each error is printed in its file's place, and the run then fails with one line that counts them, such as `error: 1 of 3 files weren't signed`. A run of one file fails as it always has. `endorse timestamp` does the same with several files.

```sh
endorse sign --no-timestamp --key signer.key --cert chain.pem app.exe
endorse timestamp app.exe     # later, without the key
```

`endorse timestamp` adds a timestamp to files that are already signed, or replaces the one they have, without the signing key. The file's content and signature value stay the same. It refuses files changed since they were signed. It works on files signed by signtool too.

A PE file is read once, in one streaming pass that produces both the Authenticode hash and the PE checksum. An MSI is hashed as Windows hashes it: the content of every stream, plus a second hash over the streams' names, sizes and times, kept in the `MsiDigitalSignatureEx` stream as signtool writes it, so a renamed or added stream breaks the signature too. Nothing is written until the signature has been made and checked against the certificate; the signed file is then built beside the target and renamed over it, so a failure leaves the original as it was.

Timestamp servers are reached over plain HTTP, as usual: the token is signed by the server, so it can't be changed in transit. endorse checks that the reply covers its signature and nonce and that the token's signature verifies against the server's certificate; whether that certificate is trusted is for Windows to decide. HTTPS servers work too; their certificates are checked against the operating system's trust store.

A signature should carry the certificates between the signing certificate and the root, or Windows may not trust it offline. When the key comes with only its own certificate (Certum sends just that, and tokens may hold no intermediates), endorse downloads the missing ones from the certificate's Authority Information Access (AIA) link, as Windows does. A download is used only if it really issued the certificate below it: the names match, it's a CA, and its key verifies that certificate's signature. The root is left out, as signtool leaves it out. When intermediates are given (`--cert`, `cert` in a profile, or from the key file or token), nothing is fetched. If the chain can't be completed, endorse signs anyway and warns, since Windows may still find the intermediates itself. For builds without network access, give the intermediates with `cert` and pass `--no-aia`.

Before the key is used, `sign` checks that some timestamp server answers (`--no-preflight` skips this), so a server outage doesn't cost a signature. During signing, a server that can't be reached gets three attempts, 1 s and 2 s apart (`--timestamp-retries`), before the next is tried; a server whose reply fails the checks is skipped at once. A server that answers HTTP 429 (too many requests) or 5xx is tried again too. If it says how long to wait (`Retry-After`, in seconds), endorse waits that long instead, up to 30 seconds; a server that asks for longer is left for the next one, and the error says how long it asked for. Retries reuse the same signature value, so they never need the key again. After a server fails, the rest of the run starts with the one that last worked.

### How fast endorse calls a service

With several files at once, endorse keeps its calls to each service within limits:

| Calls to | At once | Tries of one request | First wait | Longest wait asked for |
| --- | --- | --- | --- | --- |
| Certum SimplySign, per key | 1 | 3 | 1 s | 30 s |
| Azure Artifact Signing, per certificate profile | 4 | 3 | 1 s | 30 s |
| Each timestamp server | 2 | 3 | 1 s | 30 s |
| A key file | no limit in endorse; on a server, one for each processor, up to 64 | - | - | - |
| A signing server, all its keys together | 16 | - | - | - |

A certum or azure profile changes its provider's with `concurrent`, `retries`, `retry_wait` and `max_wait`; the same names in the profile's `[timestamp]` table change its timestamp servers'. A certum profile also takes `batch`: how many digests one Certum task may carry. A file profile takes `concurrent` alone. A token (`pkcs11`) signs one at a time, so `concurrent` there is an error, as is any of the four with another provider. The server's own limit is `concurrent` in its `[server]` table, from 1 to 256.

On a signing server, a key's limit is shared by everyone who signs with it, not given to each.

```toml
[profiles.azure]
# ...
concurrent = 2          # signatures in progress at once, 1 to 64
retries    = 5          # tries of one request, up to 10
retry_wait = "500ms"    # the wait before the second try; it doubles after. Up to 60 s
max_wait   = "1m"       # the longest wait the service may ask for. Up to 10 minutes

[profiles.azure.timestamp]
concurrent = 1

[profiles.certum]
# ...
batch = 8               # certum only: digests one task may carry, 1 to 64. 16 unless set
```

- `retries` counts every try, the first included, both for a provider and for timestamps (`--timestamp-retries` too), up to 10; 0 or 1 means no second try. A provider's request is tried again when the service says to slow down (HTTP 429), and its polls after HTTP 503 too. Times are written as `"500ms"`, `"2s"`, `"1m"` or `"2h"`; zero is an error.
- When a service asks for a wait (`Retry-After`), every call to it waits, and the wait asked for replaces the next one endorse would make. One that asks for longer than `max_wait` gets no more tries: the error says how long it asked for, and a timestamp request moves on to the next server.
- Certum runs one task at a time unless `concurrent` says otherwise. One task can carry several digests, up to `batch`: the digests asked for while a task is in flight go together in the next, so a run of many files makes few tasks, and none waits for others to join it. `batch` is 16 unless set: that many in one task has been tried against the live service, and more hasn't. The first signature of a run goes alone, so 17 files make two tasks.
- With `-v`, `sign` ends with a line for each Certum or signing-server key saying what it was asked for, such as `release: 12 signatures in 3 tasks` or `codesign: 4 signatures in 2 requests`.
- The limits hold within one run of endorse. Two runs at once each keep their own, so together they may make twice as many calls. Sharing limits between runs is the signing server's job (`provider = "remote"`, [below](#signing-through-a-server)).

## Minisign

endorse can also sign any file the way [Minisign](https://jedisct1.github.io/minisign/) does, with a key made by `minisign -G`. The signature goes in a separate file beside the signed one, which is left as it is.

```sh
ENDORSE_KEY_PASSWORD=... endorse sign --format minisign --key minisign.key dist/app.tar.gz
minisign -V -p minisign.pub -m dist/app.tar.gz      # reads dist/app.tar.gz.minisig
```

- The signature is written to `FILE.minisig`; `-o` names it instead when there's one file.
- The key's password comes from `ENDORSE_KEY_PASSWORD`, or the variable `--password-env` names. A key made with `minisign -G -W` has none.
- `--public-key minisign.pub` names the key's public key file; the key must then match it. Without it, the key ID and public key are read from the secret key.
- `--trusted-comment` sets the comment that's signed with the file. The default is what minisign writes: `timestamp:<seconds>`, `file:<name>` and `hashed`, separated by tabs. The untrusted comment is `signature from endorse`.
- endorse writes Minisign's Ed25519 format (`ED`, over the file's BLAKE2b-512 hash), which Minisign 0.x and 2.x and minisign-verify all accept. Minisign 2's SLH-DSA keys and `.minisig2` signatures aren't supported yet; make an Ed25519 key pair with `minisign -G -E`.
- There's no certificate, digest choice or timestamp, so `--cert`, `--digest`, `--description`, `--url`, the timestamp flags and `--no-aia` are errors with `--format minisign`. A minisign key without `--format minisign` is refused too.

In a profile:

```toml
[profiles.release]
format          = "minisign"                    # default "authenticode"
provider        = "file"                        # or "remote" (a signing server, below)
key             = "keys/minisign.key"
password        = "${input.key_password}"
public_key      = "keys/minisign.pub"           # optional, but needed with the agent
trusted_comment = "release ${env.VERSION}"      # optional

[profiles.release.inputs.key_password]
env = "MINISIGN_PASSWORD"
prompt = "Password for minisign.key"
secret = true
```

`cert`, `digest`, `description`, `url` and `timestamp` are errors in such a profile, and `public_key` and `trusted_comment` are errors in any other. `--format` on the command line overrides the profile's.

With `session = "agent"` (below) the password is given once: the agent decrypts the key and holds it, and later runs send it the file's hash and get signatures back. A run that signs through the agent never opens the key file, so it needs `public_key` (or `--public-key`) to know the key ID.

Before anything is written, both signatures in the file (over the hash, and over the signature and trusted comment) are checked against the public key, so a signer that returns the wrong key's signature fails here. The signature file is written beside its target and renamed into place. Key files are read in both forms minisign writes, encrypted (scrypt, as minisign sets it) or not; settings in a key file that ask scrypt for more memory or time than minisign's own are refused.

## Files that are already signed

`--if-signed`, or `if_signed` in a profile, says what to do with a file that already has a signature of the kind being made:

- `replace` (the default): sign it anyway. An Authenticode signature in the file is replaced; an existing `.minisig` is overwritten.
- `refuse`: fail.
- `skip`: leave that file alone and carry on. The run still succeeds; `-v` names each file left alone.
- `append`: add the new signature beside the ones a PE file already has, as `signtool sign /as` does. An unsigned file is signed as usual.

```sh
endorse sign --if-signed skip dist/*.exe dist/*.dll
```

"Already signed" means a signature is there, nothing more. For Authenticode, that's a PE file with a certificate table, or an MSI with a `DigitalSignature` stream. For Minisign, it's the signature file the run would write (`FILE.minisig`, or the `-o` file) already existing. endorse doesn't check whether that signature is valid, matches the file, or whose it is.

Every file is looked at before any input is asked for, agent started or key opened. With `refuse`, one signed file stops the whole run: the error names every signed file, and nothing is signed. With `skip`, a key that has nothing to sign isn't opened at all, so a run over files that are all signed asks for no PIN, password or login.

`-o` can't be used with `skip` for Authenticode: the signed copy at `-o` is the point of the run, and a skipped file would leave nothing there. A Minisign-only run with `-o` and `skip` is fine; if the `-o` file exists, there's nothing to do.

### Adding a signature beside another

A file can hold several signatures, for example one from each of two certificates. To make both in one run, name both profiles ([below](#several-profiles-in-one-run)):

```sh
endorse sign -p certum,azure app.exe                  # both signatures in app.exe
```

`append` adds a signature to a file that was signed earlier, and keeps the ones it has:

```sh
endorse sign -p certum app.exe                        # the first signature
endorse sign -p azure --if-signed append app.exe      # a second one beside it
```

- It works for PE files and Authenticode only. A signed MSI is refused before anything is signed, because Windows Installer files hold one signature. A Minisign profile can't use it.
- An added signature is written as signtool writes it, with its own digest, certificates and timestamp.
- Before adding, endorse checks that the file still matches its first signature. It refuses a file that has changed since it was signed, and one whose signature uses a digest other than SHA-2, which it can't check.
- Running the same `--if-signed append` command twice adds the signature twice. Running `-p certum,azure` twice leaves two signatures: its first profile replaces the ones the file had.
- `replace` on a file with several signatures removes all of them and leaves the new one.
- `endorse timestamp` stamps the first signature. An added one keeps the timestamp it was made with.
- `signtool verify /pa /all /v` shows every signature. With two, PowerShell's `Get-AuthenticodeSignature` reports the added one, not the first, and does the same for a file signtool made.

## Profiles

A project can keep its signing setup in an `endorse.toml`, committed with the code. It never holds secrets: values come from environment variables or, at a terminal, a prompt.

```toml
default = "release"

[profiles.release]
provider = "file"
key = "keys/signer.pfx"              # relative to this file
password = "${input.pfx_password}"
description = "My App"
if_signed = "skip"                   # or "refuse" or "append"; default "replace" (see above)

[profiles.release.inputs.pfx_password]
env = "SIGN_PFX_PASSWORD"            # checked first
prompt = "Password for signer.pfx"   # asked at a terminal; leave out to never ask
secret = true                        # hidden while typed, never logged

[profiles.release.timestamp]         # or: timestamp = false
urls = ["http://time.certum.pl"]     # replaces the profile's own server, and means only these...
fallback = true                      # ...unless this adds the others after
retries = 3
preflight = true
```

```sh
endorse sign app.exe              # the default profile
endorse sign -p dev app.exe       # another profile
```

- The file is `--config`, then `ENDORSE_CONFIG`, then the nearest `endorse.toml` in the current folder or one above it.
- The profile is `--profile`, then `ENDORSE_PROFILE`, then `default`, then the file's only profile. A name there may also be a flow, a saved list of profiles. `sign` can take several ([below](#several-profiles-in-one-run)).
- `${input.name}` uses a declared input and `${env.NAME}` reads a variable; `$$` is a literal `$`. An input comes from `--input name=value`, then its environment variable, then a command from your own file (below), then a prompt.
- endorse never prints a value it filled in from a variable or an input. Errors, warnings and `-v` output show where it came from (`${env.NAME}`, `${input.name}`) instead. Values shorter than four characters are shown as they are.
- Prompts happen only when standard input is a terminal and `CI` isn't set, so a CI job fails at once, naming the variable to set, instead of waiting. Every input is resolved before the key is used, and all missing ones are reported together.
- Unknown settings are errors with their line number, so a typo can't be silently ignored.
- Flags override the profile for one run. `--key` still works without any `endorse.toml`.
- `if_signed` ([above](#files-that-are-already-signed)) works for both formats, except `append`, which is for Authenticode. An unknown value, or `append` in a Minisign profile, is an error when the file is read.
- `endorse timestamp` uses a profile's timestamp settings without needing its key inputs.
- A profile's timestamp servers are its own (`timestamp.urls`, else its provider's server), then, as fallbacks, the servers the file's other Authenticode profiles use, in profile-name order, then DigiCert's. No server is listed twice. Without `urls`, fallbacks are on; with `urls`, they're off unless `fallback = true`. Another profile's URL with a placeholder isn't used as a fallback, since it needs that profile's inputs. `-v` shows the servers each step will use.
- A fallback to another provider's server counts against that provider's limits on timestamp requests; `fallback = false` turns fallbacks off.

Settings that belong to one machine go in your own file, outside the project: `%APPDATA%\endorse\config.toml` on Windows, `~/Library/Application Support/endorse/config.toml` on macOS, `~/.config/endorse/config.toml` elsewhere, or the path in `ENDORSE_USER_CONFIG`. Its profiles change single settings of the profile with the same name in any project; tables such as `timestamp`, `env` and `module` merge key by key, and profiles a project doesn't have are ignored. Paths are still taken relative to the project's `endorse.toml`, so give absolute ones.

```toml
[profiles.yubikey]
module.windows = "D:/Tools/Yubico/libykcs11.dll"

[profiles.certum.inputs.seed]
command = ["op", "read", "op://Private/Certum/seed"]   # no shell; its output is the value
```

A command runs only when the input's variable isn't set; it may ask for approval at the terminal, and what it prints is never shown.

Some settings are allowed only in your own file. A project's file can't give an input a `command`, set `module` or `env` (PKCS#11), set a Certum `endpoint` or an Azure `endpoint` other than `https://REGION.codesigning.azure.net`, or use placeholders in `description`, `url`, `trusted_comment` and `timestamp.urls`. That way a repository, or a pull request to one, can't make endorse run a program or load code, send a credential to a server it chooses, or write an environment variable into a signature or a timestamp request, even in a CI job that holds the signing secrets. A project's file that sets one of these is an error, even when your own file sets it too. Your own file can set anything.

### Several profiles in one run

`sign` can apply several profiles in one run, in the order given, as a comma-separated list or a repeated `-p` (`ENDORSE_PROFILE` may be a list too). A run can hold several Authenticode profiles and at most one Minisign profile, which comes last:

```sh
endorse sign -p release,updates app.exe    # app.exe signed, then app.exe.minisig over the signed file
endorse sign -p certum,azure app.exe       # both signatures in app.exe
```

Order matters because Authenticode writes its signature into the file, and a Minisign signature covers every byte of it. The Minisign step therefore signs the file as it is once the Authenticode signatures are in it. The other way round, an Authenticode step would break the Minisign signature it came after, so `-p updates,release` is refused rather than reordered. Two Minisign profiles are refused (both would write the same `.minisig`), and so is a profile named twice. All this is checked before any input is asked for or any key is opened.

The Authenticode profiles in a run act as one on each file:

- The first Authenticode profile's `if_signed`, or `--if-signed`, decides what happens to the signatures the file had before the run: `replace` removes them, then every profile signs; `refuse` fails the run; `skip` leaves the file alone for every Authenticode profile; `append` keeps them, and every profile adds its own.
- Every later Authenticode profile adds its signature beside the ones the earlier profiles made in this run. Its own `if_signed` isn't used there, since that setting is about signatures the file had before the run. So `-p certum,azure` always leaves both signatures.
- A Windows Installer file holds one signature, so a run with two or more Authenticode profiles refuses an MSI it would sign, before anything is opened. Sign MSIs with one profile. An MSI the first profile skips, because it's signed already, is left alone.

To keep the list in the project's file, give it a name under `[flows]`. A flow's name works wherever a profile's does: `--profile`, `ENDORSE_PROFILE` and `default`.

```toml
default = "release"

[flows]
release = ["certum", "azure", "updates"]

[profiles.certum]
# ...

[profiles.azure]
# ...

[profiles.updates]
format = "minisign"
# ...
```

```sh
endorse sign app.exe               # the default flow: certum, azure, then updates
endorse sign -p release app.exe    # the same flow, by name
```

A flow lists profiles, not other flows, and a name can't be both a profile and a flow. The order rules above are checked when the file is read, so a wrong flow is an error on every run, whatever the run names. Flows go in the project's file, not your own file.

- `--format` can't be given with several profiles, or with a flow of several; each signs in its own profile's format.
- The flags for one format apply to that format's steps: `--digest`, `--description`, `--url`, the timestamp flags, `--no-preflight` and `--no-aia` to every Authenticode step, `--public-key` and `--trusted-comment` to the Minisign step. `--input name=value` goes to every profile with an input of that name.
- Each Authenticode step uses its own profile's digest, description, URL and timestamp settings, under those flags. Every timestamp server that will be used is checked before any key signs.
- Every profile's inputs are resolved before any key is opened, and the missing ones from all of them are reported together.
- `-o out.exe` names the signed file, as with Authenticode alone; the Minisign step then writes `out.exe.minisig`, over `out.exe`'s bytes.
- The Minisign step follows its own profile's `if_signed`, and the Authenticode steps follow the first one's, as above. `--if-signed` replaces both. If the Authenticode steps skip a signed file, the Minisign step signs it as it is. If the Minisign step skips a file because its `.minisig` is there and the Authenticode steps changed the file, endorse warns that the `.minisig` no longer matches. A step with nothing to do on any file is dropped: its inputs aren't asked for and its key isn't opened.
- With `-v`, a run with several Authenticode profiles names the profile on each line it prints for a signature.
- `endorse timestamp` takes one profile or flow; given a flow, it uses its first Authenticode profile's timestamp settings. `logout` and the `agent` commands work with one profile, so with a flow of several, name one of them.

It's all or nothing. Every key is opened and checked, then for each file the signed copy is built beside it, one signature after another, and the Minisign signature made over the last copy, and every signature is checked. Only then is the signed file renamed over the original, then the `.minisig` into place. A failure before the renames leaves the folder as it was. The one gap is between the two renames: if the second fails, the file is signed but its `.minisig` wasn't written, and endorse says so; running the same command again makes both.

When a run changes a file with Authenticode (`sign` without a Minisign step, or `endorse timestamp`) and a `.minisig` is beside it, endorse warns that it no longer matches the file and should be made again.

### Tokens (PKCS#11)

In the project's `endorse.toml`:

```toml
[profiles.yubikey]
provider = "pkcs11"
token = "YubiKey PIV #12345678"   # or serial = "…", or slot = 0; optional with one token
key   = { label = "X.509 Certificate for Digital Signature" }  # or id = "02"; optional with one key
cert  = "chain.pem"               # intermediates, or the certificate if the token has none
pin   = "${input.pin}"

[profiles.yubikey.inputs.pin]
env = "YUBIKEY_PIN"
prompt = "YubiKey PIN"
secret = true
```

In your own file, the module and its environment:

```toml
[profiles.yubikey]
module.windows = "C:/Program Files/Yubico/Yubico PIV Tool/bin/libykcs11.dll"
module.linux   = "/usr/lib/x86_64-linux-gnu/libykcs11.so"
env = { SOFTHSM2_CONF = "/path/softhsm2.conf" }  # set before the module loads
```

`module` must be the library's full path; a relative one is an error. The token's module is loaded at runtime, so nothing extra is needed to build endorse. The file is hashed here and only the hash goes to the token: RSA keys sign it with `CKM_RSA_PKCS`, P-256 and P-384 keys with `CKM_ECDSA`. A `key` label can name the key or its certificate (YubiKey labels them differently). The certificate comes from the token by ID, or from `cert` by matching public key (the RSA modulus, or the EC point from the token's public key object). Keys that need the PIN before every signature, such as YubiKey's signature slot, get it each time from the one PIN given, including keys whose module doesn't say so (a YubiKey 4 slot imported with PIN policy "always"). On Windows, the module's own folder is searched for the DLLs it needs.

Tried on a YubiKey 4 through Yubico's `libykcs11`: an RSA key signs the same bytes as the same key from PEM, and a P-256 key with PIN policy "always" signs several files from one PIN. OpenSC's module shows a YubiKey's retired slots (82 to 95) only when the card has a Key History object, which `ykman` doesn't write, so use Yubico's module for those.

### Certum SimplySign

```toml
[profiles.certum]
provider      = "certum"
email         = "${env.CERTUM_EMAIL}"
seed          = "${input.seed}"        # or otp = "${input.otp}" for a code typed in
client_id     = "${env.CERTUM_CLIENT_ID}"
client_secret = "${env.CERTUM_CLIENT_SECRET}"
cert          = "certum-code-signing-ca.pem"  # optional: else fetched from Certum
card          = "1234567"              # only when the account has several
session       = "cache"                # keep the login between runs; default "login"

[profiles.certum.inputs.seed]
env = "CERTUM_TOTP_SEED"
prompt = "Certum TOTP seed"
secret = true
```

endorse logs in to SimplySign the way SimplySign Desktop does, through Certum's login page, with the account's e-mail and a one-time code. The code comes from `otp`, or endorse makes it from `seed`: the secret from the QR code shown when the mobile app was set up, as base32 or as the whole `otpauth://` URI. A bare secret gets Certum's settings (SHA-256, 6 digits, 30 seconds).

The OAuth client ID and secret are yours to supply. endorse ships none; SimplySign Desktop's web login uses a public one, which other tools such as ssign also use. Keep them in the environment like any other secret.

Only the hash leaves the machine. Certum signs it in its HSM, and endorse checks the signature against the certificate before writing anything. Redirects, cookies and the session token stay on Certum's own address: a redirect or task link pointing anywhere else is refused.

Things to know:

- A one-time code works once. Two runs started within the same 30 seconds can't both log in, so sign many files in one run (`endorse sign a.exe b.dll …`), which logs in once, or keep the session (below).
- The one-time code (or seed) is asked for only when endorse actually logs in.
- Certum's keys are RSA; that's all endorse accepts from it for now.
- Certum sends only your certificate. endorse fetches Certum's intermediate from its AIA link; for offline builds, give it with `cert`.
- Another address for Certum's service (`endpoint`, for testing) can be set only in your own file.
- Timestamps come from Certum's server, `http://time.certum.pl`, unless the profile names others in `timestamp.urls`.
- When Certum says to slow down (HTTP 429), endorse waits as long as it asks, up to 30 seconds, and tries up to three times ([`max_wait` and `retries`](#how-fast-endorse-calls-a-service) change that). A request that starts a signature is never repeated after any other failure, so a signature isn't spent twice.
- One task is in progress at a time with a Certum key, however many files are signed at once, unless `concurrent` says otherwise.
- One task can carry several digests, up to the profile's `batch` (1 to 64). It is 16 unless set, the most that has been tried against the live service, so a run of many files makes few tasks. A digest the reply leaves out fails only its own file; a task that fails fails every file it carried, with the same error.

#### Keeping the session between runs

Tools such as Velopack run the signing command several times per build, seconds apart, and each run would need a new code. With `session = "cache"`, the first run keeps Certum's session token and later runs reuse it until it expires (Certum gives 30 minutes; endorse stops using it a minute early). It's kept only in the operating system's keystore:

- Windows: Credential Manager, for this logon only, so Windows deletes it at logoff and it never roams.
- macOS: the login keychain. endorse deletes it when it finds it expired.
- Linux: the kernel's session keyring, in memory only. The kernel deletes it when the token expires.

Where there's no keystore, nothing is kept and every run logs in. `endorse logout` deletes the saved session at once. A session Certum refuses (revoked, or ended early) is replaced by a new login. The keystore entry holds the token, its expiry and the card number, under a name derived from the endpoint, e-mail and client ID.

### Azure Artifact Signing

```toml
[profiles.azure]
provider            = "azure"
endpoint            = "https://eus.codesigning.azure.net"  # your account's region
account             = "contoso"
certificate_profile = "public-trust"
tenant_id           = "${env.AZURE_TENANT_ID}"
client_id           = "${env.AZURE_CLIENT_ID}"
client_secret       = "${input.secret}"

[profiles.azure.inputs.secret]
env = "AZURE_CLIENT_SECRET"
secret = true
```

endorse signs as a service principal: an app registration in Entra ID with a client secret, given the Artifact Signing Certificate Profile Signer role on the account or the certificate profile. It gets a token from Entra ID, fetches the profile's certificate chain, and sends only the hash to be signed. The secret goes only to Entra ID and the token only to the endpoint.

On your own machine you can skip the app registration and sign as yourself, through the Azure CLI:

```toml
[profiles.azure]
provider            = "azure"
auth                = "azure-cli"
endpoint            = "https://eus.codesigning.azure.net"
account             = "contoso"
certificate_profile = "public-trust"
tenant_id           = "contoso.onmicrosoft.com"   # optional: else az's current tenant
```

endorse runs `az account get-access-token` for the signing service (directly, with no shell), so run `az login` first. Your own account needs the Certificate Profile Signer role; owning the Artifact Signing account doesn't include it.

In GitHub Actions, the workflow can prove who it is instead of keeping a secret. Give the app registration a federated credential for GitHub Actions (Certificates & secrets → Federated credentials): issuer `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange`, and a subject naming what may sign, such as `repo:owner/name:ref:refs/heads/main` or `repo:owner/name:environment:release`. Then use `auth = "github-oidc"` with `tenant_id` and `client_id` and no secret, and let the job ask for an ID token:

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - run: endorse sign -p azure dist/MyApp.exe
```

endorse asks GitHub for the job's ID token (from `ACTIONS_ID_TOKEN_REQUEST_URL`, with Entra's audience) and gives it to Entra ID in place of a secret. The subject must match exactly: pull request jobs have a different one, and jobs from forks get no token at all.

Things to know:

- The endpoint must be in the account's region, or signing fails. In a project's file it must be Microsoft's service, `https://REGION.codesigning.azure.net`, once any placeholders are filled; another address goes in your own file.
- Microsoft renews the certificate every few days, so the chain is fetched on every run. If it's renewed during a run, the signature is refused and you sign again.
- Because the certificates are so short-lived, signatures from this provider must be timestamped; `timestamp = false` is an error.
- Timestamps come from Microsoft's server, `http://timestamp.acs.microsoft.com`, which Microsoft's documentation for Artifact Signing recommends, unless the profile names others in `timestamp.urls`.
- When the service says to slow down (HTTP 429), endorse waits as long as it asks, up to 30 seconds, and tries up to three times ([`max_wait` and `retries`](#how-fast-endorse-calls-a-service) change that). A request that starts a signature is never repeated after any other failure, so a signature isn't spent twice.
- Up to four signatures are in progress at once with one certificate profile. That's a cautious choice, not a published limit; `concurrent` changes it.
- Tried against the real service with the Azure CLI login: 64-bit and 32-bit PE files and an MSI, several in one run and through the agent, all accepted by Windows. The client-secret and GitHub Actions logins are tested only against the fake service so far.

### Agent

`endorse agent` keeps a profile's key open in the background, as ssh-agent does, so a PIN, password or Certum code is given once rather than on every run. It works with any provider but `remote`, whose server holds the key already.

```toml
[profiles.release]
provider = "pkcs11"            # or file, certum, azure
session  = "agent"
# ...
```

```sh
endorse sign app.exe       # starts the agent, logs in through it (asks for the PIN, password or code)
endorse sign other.exe     # signs through the agent; asks for nothing
endorse agent status       # what it holds, and when it stops
endorse agent stop
```

The first `endorse sign` with the profile starts an agent if none is running. Finding it empty, that run gathers the profile's inputs (at its terminal, or from the environment or `--input`) and hands them to the agent, which opens the key and keeps it; this is the only login. Later runs send what's to be signed (the signature's attributes, which hold the file's hash, or for Minisign the hash itself; never the file) to the agent and get signatures back, each checked against the certificate, or Minisign's public key, as usual. Runs that arrive while it's logging in wait, and don't log in themselves.

The agent signs only what endorse builds. It rebuilds what it is sent with endorse's own code and refuses anything that differs, so another program that can reach its socket can't have it sign arbitrary bytes.

`endorse agent start` logs in through the agent ahead of time, which suits tools that hide prompts, such as Velopack: run it at a terminal before the build. The agent stops on `endorse agent stop` or after 15 minutes with nothing to do (`agent start --idle 30s`, `2h`, …; an agent `sign` starts uses 15 minutes). When a Certum or Azure login ends, the agent holds nothing again and the next run logs in through it. Nothing is written to disk.

It listens on a Unix socket in a folder only you can open: `$XDG_RUNTIME_DIR/endorse` or `~/.cache/endorse/agents` on Linux, `$TMPDIR` on macOS, `%LOCALAPPDATA%\endorse\agents` on Windows (10 version 1803 or later), or `ENDORSE_AGENT_DIR`. Socket paths are limited to 107 characters, so keep that folder short. There's one agent per configuration file and profile.

## Signing through a server

`endorse-server` keeps keys on one machine and signs for others: build machines, CI jobs, other people's laptops. A client sends what the signature is made from (the signed attributes, which hold the file's hash, or for Minisign the hash itself) and gets the signature back. The file never leaves the client, and the key never leaves the server. As the agent does, the server rebuilds each request with endorse's own code and signs only what comes out the same.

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

Elsewhere, put a token in your own file under the server's URL, written as the profile writes it. Headers for a proxy in front of the server (Cloudflare Access, say) go there too:

```toml
[servers."https://sign.example.com"]
token = "${env.SIGN_TOKEN}"

[servers."https://sign.example.com".headers]
CF-Access-Client-Id     = "${env.CF_ACCESS_CLIENT_ID}"
CF-Access-Client-Secret = "${env.CF_ACCESS_CLIENT_SECRET}"
```

A CI system that hands out a token as a variable can keep such a file in the repository's CI folder and point endorse at it with `ENDORSE_USER_CONFIG=ci/endorse-user.toml`. `[servers]` is an error in a project's `endorse.toml`, because the token and headers go to whatever address the table names. A project's file may name the `server`: GitHub's token is made out to that URL, so a file that points somewhere else gets a token only that other server would accept. Headers endorse sets itself, such as `Authorization`, `Content-Type` and `Idempotency-Key`, can't be set there.

When the server is busy it says when to check back, and endorse does, for up to 30 minutes; then it withdraws the request. A GitHub token the server refuses is fetched again once, and a server that answers 503 is tried again up to five times. A request sent again carries the same idempotency key, so nothing is signed twice. Redirects aren't followed, and an answer that isn't the server's own (a proxy's login page, say) is reported without its content.

Each signature comes with proof that the server wrote it to its audit log (below), and endorse checks that proof before it uses the signature. The log signs its checkpoints twice: with Ed25519, and with ML-DSA-44, a post-quantum signature that still holds if Ed25519 falls to a quantum computer. The ML-DSA code is young and not yet audited, so the Ed25519 signature stays beside it rather than giving way to it. To check the log's signatures on the proof too, give the profile the log's public keys. The server prints them when it starts, and `GET /v1/log` returns them. They're public, so a project's file may hold them:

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

With `log_key`, an answer with no proof, or with a checkpoint that isn't signed by every key the profile pins, is an error, and the file is left as it was. The second signature adds about 3.2 KB to each answer and to each checkpoint endorse prints. Once it has signed, `endorse sign` prints the log's checkpoint that covers this run's signatures. Keep it (a CI job's log does), and later check the server's log against it:

```sh
endorse-server check-log --checkpoint saved.checkpoint /srv/endorse/audit.jsonl
```

Or, without access to the server's disk, ask the server to prove its log has only grown since:

```sh
endorse log check saved.checkpoint
```

It says one of three things. The log still holds the lines the checkpoint covers, and how many it has now: it exits 0. The log has fewer lines than that, so lines were removed. Or the log's first lines aren't the ones the checkpoint was made over, so a line was changed or replaced. The last two are errors. With `log_key`, the server's checkpoint must be signed by every key it pins, and the saved one by one of them at least, since a checkpoint saved before the log had its ML-DSA-44 key carries only the Ed25519 signature; without `log_key`, their signatures aren't checked, and endorse says so. `-` reads the checkpoint from standard input.

For a scheduled job, `endorse log check --update log.checkpoint` replaces the file with the latest checkpoint once the check holds, and when the file isn't there yet, saves the latest checkpoint to start with. The file has to be kept between runs; after a check that fails, it's left as it was. Asking needs a token the server accepts, which today means a job's ID token, as for signing, though no key need be granted to it. The server answers this at `GET /v1/log/consistency?from=N`, with the proof from its first N lines to the latest checkpoint, or with 409 and the latest checkpoint when it has fewer than N.

The server has a file of its own:

```toml
# endorse-server.toml
[server]
url = "https://sign.example.com"   # tokens must be made out to exactly this
log = "audit.jsonl"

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

A token must come from one of the `[issuers]`, signed with a key it publishes and made out to `url`; its claims make it one or more workloads, and `[[allow]]` says which keys they may use. A GitHub Actions workload must match `repository_id` or `repository_owner_id` exactly, since a name can change hands.

The server serves plain HTTP. Put a proxy that ends TLS in front of it and listen on a loopback address; it warns when it listens on any other. `GET /v1/health` needs no token, for the proxy's health check.

Everything signed, failed or refused is a line of JSON in the audit log: the time, the key and its certificate's serial number, the file's hash, the description and URL or trusted comment, who asked (issuer, subject and workloads) and from where. Each line holds the SHA-256 of the line before it, so `check-log` finds a line that was changed or taken out, unless every line after it was rewritten to match. Nothing is signed while the log can't be written.

The lines are also the leaves of a Merkle tree (RFC 6962). After each write the server signs a checkpoint, the tree's size and root, with the log's own keys: Ed25519 first, then ML-DSA-44, as a C2SP tlog-cosignature at the server's time. The keys are in `audit.jsonl.key`, one on each line, made at the first start: keep it with the log, and back it up. A log from before the second key has only the Ed25519 line there; at its next start the server adds an ML-DSA-44 key by the same name, rewriting the file in one step, and says so. The latest checkpoint goes to `audit.jsonl.checkpoint` and to each `[[anchors]]` file (`type = "file"` is the only kind yet; a relative `path` is taken from the config file's folder). Every signature's answer holds its log line, the line's place in the tree, and the checkpoint. Lines that arrive while the log is writing are written together, with one sync to disk and one checkpoint for them all, and each still gets its own proof, so a signature's checkpoint may cover lines after its own. A write that fails fails every line in it and leaves the log as it was, cut back to its last whole line if the write got part way. `GET /v1/log` returns `{"keys": [...], "checkpoint": "..."}`, the log's public keys, Ed25519 first, and its latest checkpoint, to anyone the server knows.

At start the server checks the log against `audit.jsonl.checkpoint` and each anchor, and won't start if lines were removed from the end, a line was changed or replaced, or a checkpoint isn't signed by the log's keys. One signature is enough there, so a checkpoint from before the second key still holds, but a signature by one of the log's keys that doesn't verify is an error. `check-log` does the same, with `--checkpoint` for each saved checkpoint and `--key` for each public key. Without `--key` it uses `audit.jsonl.key` if it's there, and otherwise says it didn't check the signatures. An anchor that can't be written doesn't stop signing; the log records it once (`anchor_failed`), and again when it works (`anchor_resumed`).

What this catches: an edit, a removal or a rewrite of anything a checkpoint already covers, by anyone who holds that checkpoint: the server at start, an anchor, or a CI job's log where endorse printed it. What it doesn't: changes after the last checkpoint someone outside holds, and someone who can rewrite the log, its key and every copy of the checkpoints. `audit.jsonl.checkpoint` sits beside the log, so against someone who can rewrite the server's own disk, only an anchor on another volume or machine helps.

Limits for now: the tree is held in memory (about 64 bytes a line) and rebuilt from the log at each start; only file anchors; one Ed25519 and one ML-DSA-44 key, with no way yet to replace either. Looking up a signature in the log, or reading its lines over HTTP, isn't there yet.

A profile in the server's file may set its key's `concurrent`, `retries`, `retry_wait` and `max_wait`, and a Certum key's `batch`, which hold for every client of that key, as in endorse.toml; timestamp settings are refused there, timestamps being the client's. The server signs with each key up to its limit at once: an azure key's `concurrent`, or its provider's default; a certum key's `concurrent` times its `batch`, up to 64, so that signatures asked for together can share a task while the key still has no more than `concurrent` tasks in flight; a key file's `concurrent`, or one for each of the machine's processors, up to 64; a token, one at a time. Across all its keys it has at most `concurrent` signatures in progress, from `[server]` (16 unless it says, 1 to 256), handed out in the order they were asked for. A key whose login has ended is opened again once, however many signatures are waiting for it.

When `endorse sign` signs several files at once through a server, it sends their signatures as lists, up to 64 in a request: the first waits 5 ms for the others, and those asked for while a list is in flight go in the next. Each signature, and the proof that it is in the log, is still checked by itself, and one that fails fails only its own file.

Not done yet: people signing in (only workloads with ID tokens can sign), approval (a key whose policy asks for it is refused for now), timestamps through the server, and TLS of its own.

## Checks

```sh
mise run check
```

Runs `cargo fmt --check`, clippy with `-D warnings` and the tests. The tests compare our file hashes with the values signtool printed for the same files (64-bit and 32-bit PE files, and an MSI), and timestamp against a fake RFC 3161 server in the test code, including replies with the wrong nonce, hash or signature, flaky and unreachable servers, and adding timestamps to signed files (one signed by signtool on Windows). MSI hashes are checked against signtool's for the same file, and a change to a stream after signing must be caught. On Windows they also run signtool, `Get-AuthenticodeSignature` and imagehlp's checksum against files we sign, including MSIs with nested storages and an MSI signed by signtool that endorse then timestamps. `ENDORSE_LIVE_TSA=1` adds a test against Certum's real timestamp server, and `ENDORSE_LIVE_AIA=1` one that follows the AIA link from Certum's code signing intermediate to its root. Fetching intermediates is tested against a fake server, with an impostor that has the right name but the wrong key. Certum SimplySign is tested against a fake service that follows the same login, redirects and tasks, and signs with the test key, so a file signed through it must match the same file signed from PEM; it also tries redirects and task links to other hosts, failed tasks, expired sessions and bad signatures. Azure Artifact Signing is tested the same way, against a fake Entra token endpoint and signing service, including slow and failed operations, a refused secret or token, a missing role, and a certificate renewed mid-run, and against a fake GitHub ID token service for the OIDC login; the Azure CLI login is tested with a stand-in `az`. The pacer that keeps calls to one service in bounds is tested with real threads (never more calls at once than allowed, a slot freed when its holder panics, and the exact waits for each answer), and both providers' fakes answer HTTP 429 and 503: a request that starts a signature must be sent again only after a 429, and two threads signing through one key must take turns when its limit is one; timestamp servers get the same treatment. The fake Certum also holds a task open while more signatures are asked for: with a `batch` above 1, those must share the next task, one digest type to a task and each digest once, every caller getting the signature for its own digest, and a digest missing from the reply, a task that fails or a caller that panics must reach every caller it should and no other. `endorse sign` is run over several files against a timestamp server on a local port that holds each request until another arrives: two must be in progress at once by default, and one with `concurrent = 1` or `--jobs 1`; answered last to first, the files' lines must still come out in the order given, and a file that can't be signed must leave the others signed and its error in its place. Minisign signatures must match, byte for byte, those the reference `minisign` (pinned in `mise.toml`) made over the same file with the same comments, for an encrypted and an unencrypted key, and must pass the separate `minisign-verify` crate, which also has to catch a changed file or trusted comment; signing through the agent must give the same lines. The agent's check must pass what endorse builds and refuse requests with an extra, repeated or reordered attribute, a hash that doesn't match, older signtool content, trailing bytes, the wrong scheme, or a Minisign signature that isn't the key's own. The client for a signing server is tested against a fake server, including tickets that take a while or never finish, refused tokens, a busy server and a proxy's page, and signatures asked for together from many threads, which must go as lists of up to 64 in the order asked, each caller getting its own signature or error; and over real sockets against `endorse-server` itself, where a file signed through it must match the same file signed from PEM, byte for byte. The server's token check is tested with ID tokens OpenSSL signed (RS256 and ES256), and must refuse the wrong audience, issuer, time, algorithm or key and any changed token. Its own tests cover the configuration, grants and policies, tickets, and an audit log that must stay chained, hold no part of a token, and stop signing when it can't be written. Lines written from many threads at once, with the disk slowed down, must share syncs and checkpoints, land in the file in the order of their places, and each come with a proof that holds; a group whose write fails, stops half way or whose writer panics must fail only its own lines and leave the file as it was. The log's Merkle tree and signed notes are checked against Go's `golang.org/x/mod/sumdb`: roots, inclusion proofs and consistency proofs for trees of up to 1000 lines, and a checkpoint signed with a test key, must match it byte for byte (fixtures made by `make.sh tlog`), and a proof with a bit flipped, a hash too many or too few, or the wrong place or size must fail. The ML-DSA-44 signature is checked both ways against `filippo.io/torchwood` and Go's `crypto/mldsa`: endorse must derive the same public key from a test seed and open a checkpoint torchwood signed, and must refuse it with the time, the signature or the checkpoint changed, or the line cut short; and `make.sh tlog` fails unless torchwood opens a checkpoint endorse signed, committed as `tlog-endorse.note`. The server must refuse to start after a line is changed (with the chain mended or not), lines are cut from the end, the log is swapped for another, its key is lost, or a checkpoint is signed by another key; a failing anchor must not hold up signing, and the client must refuse a proof that doesn't hold. `endorse log check` is tested against a fake server whose log lost lines, had an early line changed, or answers with a flipped bit, the wrong size, origin or key, and against the real server with checkpoints `endorse sign` printed. The fixtures in `crates/endorse-core/tests/fixtures` are made by `make.sh` there; their keys are for tests only.

The SoftHSM tests run only when `ENDORSE_TEST_SOFTHSM_MODULE` names SoftHSM's library. They need `softhsm2-util` and OpenSC's `pkcs11-tool`, which Debian and Ubuntu package (there's no current SoftHSM for Windows; WSL works). Each test builds its own token, and signing through it must give the same bytes as signing with the same key from PEM:

```sh
ENDORSE_TEST_SOFTHSM_MODULE=/usr/lib/softhsm/libsofthsm2.so mise run check
```

## Layout

- `crates/endorse-core`: key sources (file, PKCS#11, Certum, Azure, minisign key files), hashing (behind a backend trait; RustCrypto by default), Authenticode and Minisign signature building, and timestamps. No network or config code: the Certum and Azure protocols are here, but the caller supplies the HTTP client.
- `crates/endorse-config`: finding, reading and resolving `endorse.toml`.
- `crates/endorse`: the command-line tool, including HTTP and terminal prompts.

## Plan

1. ~~PE Authenticode with a file key (PFX or PEM), checked against `signtool`, with RFC 3161 timestamps.~~
2. ~~Profiles in a TOML file, with inputs that come from flags, environment variables or a prompt.~~
3. ~~PKCS#11 and EC keys, tested against SoftHSM and a YubiKey 4.~~
4. ~~Certum SimplySign login and signing, tested against a fake service and live, with sessions shared between runs (cache or agent)~~.
5. A PKCS#11 module backed by any key source, so other tools can use it.
6. ~~MSI~~, checked against signtool.
7. ~~Azure Artifact Signing: client secret, Azure CLI and GitHub Actions OIDC logins~~, tested against a fake service and (Azure CLI) live.
8. CNG and other cloud services as needed.

## Licence

Copyright (C) 2026 Sean Latimer

endorse is free software under the GNU Affero General Public License, version 3 only (`AGPL-3.0-only`). The text is in [LICENSE](LICENSE). Later versions of the licence don't apply, and there is no warranty.

The licence covers endorse, not the files it signs. [CONTRIBUTING.md](CONTRIBUTING.md) says how to report a bug or offer a change, and [SECURITY.md](SECURITY.md) how to report a security problem.
