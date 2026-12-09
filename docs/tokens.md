# Tokens (PKCS#11)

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

In [your own file](profiles.md#your-own-file), the module and its environment:

```toml
[profiles.yubikey]
module.windows = "C:/Program Files/Yubico/Yubico PIV Tool/bin/libykcs11.dll"
module.linux   = "/usr/lib/x86_64-linux-gnu/libykcs11.so"
env = { SOFTHSM2_CONF = "/path/softhsm2.conf" }  # set before the module loads
```

`module` must be the library's full path; a relative one is an error. The token's module is loaded at runtime, so nothing extra is needed to build endorse. The file is hashed here and only the hash goes to the token: RSA keys sign it with `CKM_RSA_PKCS`, P-256 and P-384 keys with `CKM_ECDSA`. A `key` label can name the key or its certificate (YubiKey labels them differently). The certificate comes from the token by ID, or from `cert` by matching public key (the RSA modulus, or the EC point from the token's public key object). Keys that need the PIN before every signature, such as YubiKey's signature slot, get it each time from the one PIN given, including keys whose module doesn't say so (a YubiKey 4 slot imported with PIN policy "always"). On Windows, the module's own folder is searched for the DLLs it needs.

Tried on a YubiKey 4 through Yubico's `libykcs11`: an RSA key signs the same bytes as the same key from PEM, and a P-256 key with PIN policy "always" signs several files from one PIN. OpenSC's module shows a YubiKey's retired slots (82 to 95) only when the card has a Key History object, which `ykman` doesn't write, so use Yubico's module for those.
