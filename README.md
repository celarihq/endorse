# endorse

Sign Windows binaries and other files from Linux, macOS or Windows, with the key wherever it lives: a file, a PKCS#11 token (YubiKey, Nitrokey, pico-hsm, SafeNet, Certum cards), or a cloud service such as Certum SimplySign.

Work in progress. It can sign PE files (EXE, DLL, SYS, ...) with a key from a PEM or PFX file. The `go-prototype` branch has a working Go version for Certum SimplySign only, kept as a reference.

## Signing

```sh
endorse sign --key signer.key --cert chain.pem app.exe
ENDORSE_KEY_PASSWORD=... endorse sign --key signer.pfx --digest sha384 -o signed.exe app.exe
```

- PEM keys: PKCS#8 or PKCS#1, unencrypted. `--cert` names a PEM file with the signing certificate and its intermediates; without it they're read from the key file.
- PFX files: modern (AES) or legacy (3DES, RC2). The password comes from `ENDORSE_KEY_PASSWORD`, or the variable `--password-env` names.
- `--description` and `--url` set what Windows shows for the program, as signtool's `/d` and `/du` do.
- Files are signed in place unless `-o` is given. An existing signature is replaced.

The file is read once, in one streaming pass that produces both the Authenticode hash and the PE checksum. Nothing is written until the signature has been made and checked against the certificate; the signed file is then built beside the target and renamed over it, so a failure leaves the original as it was.

There's no timestamping yet, so signatures stop verifying when the certificate expires.

## Checks

```sh
mise run check
```

Runs `cargo fmt --check`, clippy with `-D warnings` and the tests. The tests compare our file hashes with the values signtool printed for the same files. On Windows they also run signtool, `Get-AuthenticodeSignature` and imagehlp's checksum against files we sign. The fixtures in `crates/endorse-core/tests/fixtures` are made by `make.sh` there; their keys are for tests only.

## Layout

- `crates/endorse-core`: key sources, hashing (behind a backend trait; RustCrypto by default) and signature building.
- `crates/endorse`: the command-line tool.

## Plan

1. ~~PE Authenticode with a file key (PFX or PEM), checked against `signtool`.~~ RFC 3161 timestamps next.
2. Profiles in a TOML file, with inputs that come from flags, environment variables or a prompt.
3. PKCS#11, tested against SoftHSM and real tokens.
4. Certum SimplySign: both login flows and both signing APIs, with sessions shared between runs.
5. A PKCS#11 module backed by any key source, so other tools can use it.
6. MSI, Velopack support, then CNG and other cloud services as needed.
