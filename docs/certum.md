# Certum SimplySign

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
- Another address for Certum's service (`endpoint`, for testing) can be set only in [your own file](profiles.md#your-own-file).
- Timestamps come from Certum's server, `http://time.certum.pl`, unless the profile names others in `timestamp.urls`.
- When Certum says to slow down (HTTP 429), endorse waits as long as it asks, up to 30 seconds, and tries up to three times ([`max_wait` and `retries`](limits.md) change that). A request that starts a signature is never repeated after any other failure, so a signature isn't spent twice.
- One task is in progress at a time with a Certum key, however many files are signed at once, unless `concurrent` says otherwise.
- One task can carry several digests, up to the profile's `batch` (1 to 64). It is 16 unless set, the most that has been tried against the live service, so a run of many files makes few tasks. A digest the reply leaves out fails only its own file; a task that fails fails every file it carried, with the same error.

## Keeping the session between runs

Tools such as Velopack run the signing command several times per build, seconds apart, and each run would need a new code. With `session = "cache"`, the first run keeps Certum's session token and later runs reuse it until it expires (Certum gives 30 minutes; endorse stops using it a minute early). It's kept only in the operating system's keystore:

- Windows: Credential Manager, for this logon only, so Windows deletes it at logoff and it never roams.
- macOS: the login keychain. endorse deletes it when it finds it expired.
- Linux: the kernel's session keyring, in memory only. The kernel deletes it when the token expires.

Where there's no keystore, nothing is kept and every run logs in. `endorse logout` deletes the saved session at once. A session Certum refuses (revoked, or ended early) is replaced by a new login. The keystore entry holds the token, its expiry and the card number, under a name derived from the endpoint, e-mail and client ID.
