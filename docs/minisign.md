# Minisign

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

In a [profile](profiles.md):

```toml
[profiles.release]
format          = "minisign"                    # default "authenticode"
provider        = "file"                        # or "remote" (a signing server)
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

With `session = "agent"` ([The agent](agent.md)) the password is given once: the agent decrypts the key and holds it, and later runs send it the file's hash and get signatures back. A run that signs through the agent never opens the key file, so it needs `public_key` (or `--public-key`) to know the key ID.

The agent and a [signing server](server.md) sign any 64-byte value they're sent as a file's hash, since they can't tell a hash from any other 64 bytes. So whoever may use a Minisign key through the agent or a server can sign any file with it, not only files endorse has hashed. Two things follow:

- Don't use that Ed25519 key for anything but Minisign signatures. A signature it makes over 64 bytes for one purpose could be passed off as one over a file's hash.
- A signature over a 64-byte value also reads as a signature in Minisign's older format (`Ed`, over the file itself) of a file that is those 64 bytes. Tools that check your signatures should refuse the older format; minisign-verify, for one, does when its `allow_legacy` is false.

Before anything is written, both signatures in the file (over the hash, and over the signature and trusted comment) are checked against the public key, so a signer that returns the wrong key's signature fails here. The signature file is written beside its target and renamed into place. Key files are read in both forms minisign writes, encrypted (scrypt, as minisign sets it) or not; settings in a key file that ask scrypt for more memory or time than minisign's own are refused.
