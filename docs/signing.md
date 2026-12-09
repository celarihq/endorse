# Signing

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
- Signatures are timestamped. With `--timestamp-url` (repeatable), only the servers named are used, in order. Without it, `--key` uses DigiCert's server. A profile uses its provider's server: Certum's for `certum`, Microsoft's for `azure`, DigiCert's for `file` and `pkcs11`. Then come the servers the configuration's other profiles use, in profile-name order, then DigiCert's. A profile for a certificate from another CA should name that CA's server in `timestamp.urls` ([Profiles](profiles.md)). `--timestamp-digest` picks the request's digest (signtool's `/td`); `--no-timestamp` leaves the timestamp out.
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

A file can hold several signatures, for example one from each of two certificates. To make both in one run, name both profiles ([Several profiles in one run](profiles.md#several-profiles-in-one-run)):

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
