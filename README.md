# endorse

Sign Windows binaries and other files from Linux, macOS or Windows, with the key wherever it lives: a file, a PKCS#11 token, a cloud service, or a signing server of your own.

endorse is pre-release. It hasn't had an independent security audit, there are no releases yet, and its commands and settings may still change. It is built and tested on Windows and Linux; the macOS code hasn't been built or run yet.

## What it does

- **Authenticode** signatures in PE files (EXE, DLL, SYS, ...) and Windows Installer files (MSI, MSP, MST), with RFC 3161 timestamps. The tests check them against signtool and Windows' own verification.
- **Minisign** signatures of any file, as `minisign` writes them.
- **Keys** in PEM or PFX files (RSA, P-256 or P-384), on PKCS#11 tokens (tested with a YubiKey 4), in Certum SimplySign or in Azure Artifact Signing. With a cloud service, only the file's hash leaves the machine.
- **Several files at once**, and several signatures on one file in one run.
- **An agent** that keeps a key open, so a PIN, password or one-time code is given once rather than on every run.
- **A signing server**, `endorse-server`, that keeps keys on one machine, signs for CI jobs, and proves that each signature is in its audit log.

## Signing a file

With a key file and nothing else:

```sh
endorse sign --key signer.key --cert chain.pem app.exe
ENDORSE_KEY_PASSWORD=... endorse sign --key signer.pfx Setup.exe Setup.msi
```

Each file is signed in place and timestamped. [Signing](docs/signing.md) has the rest.

## A project's setup

A project can keep its signing setup in an `endorse.toml`, committed with the code. It never holds secrets: values come from environment variables or, at a terminal, a prompt.

```toml
default = "release"

[profiles.release]
provider = "file"
key = "keys/signer.pfx"              # relative to this file
password = "${input.pfx_password}"
description = "My App"

[profiles.release.inputs.pfx_password]
env = "SIGN_PFX_PASSWORD"            # checked first
prompt = "Password for signer.pfx"   # asked at a terminal
secret = true                        # hidden while typed, never logged
```

```sh
endorse sign dist/MyApp.exe
```

The same file serves both places. On your own machine, endorse asks for the password. In a CI job it reads `SIGN_PFX_PASSWORD`, and if that isn't set the job fails at once, naming the variable, instead of waiting at a prompt. [Profiles](docs/profiles.md) has the rest.

A GitHub Actions job can sign without keeping a secret at all, through [Azure Artifact Signing](docs/azure.md) with `auth = "github-oidc"`, or through [a signing server](docs/server.md) of your own. In both, the job proves who it is with its GitHub ID token:

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - run: endorse sign -p codesign dist/MyApp.exe
```

## Documentation

- [Signing](docs/signing.md): key files, timestamps, files that are already signed, and a second signature beside the first.
- [Profiles](docs/profiles.md): `endorse.toml`, inputs, your own file, and several profiles in one run.
- [Minisign](docs/minisign.md)
- [Tokens (PKCS#11)](docs/tokens.md)
- [Certum SimplySign](docs/certum.md)
- [Azure Artifact Signing](docs/azure.md)
- [The agent](docs/agent.md)
- [Signing through a server](docs/server.md): the client, `endorse-server` and its audit log.
- [How fast endorse calls a service](docs/limits.md)
- [Development](docs/development.md): the checks, the layout, and what the tests cover.

## Building

There are no releases yet. Building needs Rust 1.100 or later and a C compiler:

```sh
cargo build --release
```

The programs are `endorse` and `endorse-server`, in `target/release`.

## Not done yet

- macOS builds, and releases to download.
- A PKCS#11 module backed by any key source, so other tools can sign through endorse.
- Windows CNG keys, and other cloud key services.
- Minisign 2's SLH-DSA keys.
- On the server: people signing in (only workloads with ID tokens can sign), approval before a signature, timestamps through the server, and TLS of its own.

## Licence

Copyright (C) 2026 Sean Latimer

endorse is free software under the GNU Affero General Public License, version 3 only (`AGPL-3.0-only`). The text is in [LICENSE](LICENSE). Later versions of the licence don't apply, and there is no warranty.

The licence covers endorse, not the files it signs. [CONTRIBUTING.md](CONTRIBUTING.md) says how to report a bug or offer a change, and [SECURITY.md](SECURITY.md) how to report a security problem.
