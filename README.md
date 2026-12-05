# endorse

Sign Windows binaries and other files from Linux, macOS or Windows, with the key wherever it lives: a file, a PKCS#11 token (YubiKey, Nitrokey, pico-hsm, SafeNet, Certum cards), or a cloud service such as Certum SimplySign.

Work in progress. The `go-prototype` branch has a working Go version for Certum SimplySign only, kept as a reference.

## Layout

- `crates/endorse-core`: key sources and signature building.
- `crates/endorse`: the command-line tool.

## Plan

1. PE Authenticode with a file key (PFX or PEM), checked against `signtool`.
2. Profiles in a TOML file, with inputs that come from flags, environment variables or a prompt.
3. PKCS#11, tested against SoftHSM and real tokens.
4. Certum SimplySign: both login flows and both signing APIs, with sessions shared between runs.
5. A PKCS#11 module backed by any key source, so other tools can use it.
6. MSI, Velopack support, then CNG and other cloud services as needed.
