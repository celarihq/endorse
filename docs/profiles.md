# Profiles

A project can keep its signing setup in an `endorse.toml`, committed with the code. It never holds secrets: values come from environment variables or, at a terminal, a prompt.

```toml
default = "release"

[profiles.release]
provider = "file"
key = "keys/signer.pfx"              # relative to this file
password = "${input.pfx_password}"
description = "My App"
if_signed = "skip"                   # or "refuse" or "append"; default "replace"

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
- `${input.name}` uses a declared input and `${env.NAME}` reads a variable; `$$` is a literal `$`. An input comes from `--input name=value`, then its environment variable, then a command from your own file ([below](#your-own-file)), then a prompt.
- endorse never prints a value it filled in from a variable or an input. Errors, warnings and `-v` output show where it came from (`${env.NAME}`, `${input.name}`) instead. Values shorter than four characters are shown as they are.
- What your file wrote is shown as you wrote it. A message shows a setting as written, `${env.KEY_NAME}` or `ci+${env.USER}@example.com`, not what it was filled in to, and a name, a path or any other text from the file is never replaced, even when it happens to equal a value endorse filled in. The same goes for what a signing server or a timestamp server says.
- Prompts happen only when standard input is a terminal and `CI` isn't set, so a CI job fails at once, naming the variable to set, instead of waiting. Every input is resolved before the key is used, and all missing ones are reported together.
- Unknown settings are errors with their line number, so a typo can't be silently ignored.
- Flags override the profile for one run. `--key` still works without any `endorse.toml`.
- `provider` says where the key lives, and each has its own page: `file` (as above, and [Minisign](minisign.md) keys), `pkcs11` ([Tokens](tokens.md)), `certum` ([Certum SimplySign](certum.md)), `azure` ([Azure Artifact Signing](azure.md)) and `remote` ([Signing through a server](server.md)). `session = "agent"` keeps the key open between runs ([The agent](agent.md)).
- `if_signed` ([Files that are already signed](signing.md#files-that-are-already-signed)) works for both formats, except `append`, which is for Authenticode. An unknown value, or `append` in a Minisign profile, is an error when the file is read.
- `endorse timestamp` uses a profile's timestamp settings without needing its key inputs.
- A profile's timestamp servers are its own (`timestamp.urls`, else its provider's server), then, as fallbacks, the servers the file's other Authenticode profiles use, in profile-name order, then DigiCert's. No server is listed twice. Without `urls`, fallbacks are on; with `urls`, they're off unless `fallback = true`. Another profile's URL with a placeholder isn't used as a fallback, since it needs that profile's inputs. `-v` shows the servers each step will use.
- A fallback to another provider's server counts against that provider's limits on timestamp requests; `fallback = false` turns fallbacks off.

## Your own file

Settings that belong to one machine go in your own file, outside the project: `%APPDATA%\endorse\config.toml` on Windows, `~/Library/Application Support/endorse/config.toml` on macOS, `~/.config/endorse/config.toml` elsewhere, or the path in `ENDORSE_USER_CONFIG`. Its profiles change single settings of the profile with the same name in any project; tables such as `timestamp`, `env` and `module` merge key by key, and profiles a project doesn't have are ignored. Paths are still taken relative to the project's `endorse.toml`, so give absolute ones.

```toml
[profiles.yubikey]
module.windows = "D:/Tools/Yubico/libykcs11.dll"

[profiles.certum.inputs.seed]
command = ["op", "read", "op://Private/Certum/seed"]   # no shell; its output is the value
```

A command runs only when the input's variable isn't set; it may ask for approval at the terminal, and what it prints is never shown.

Some settings are allowed only in your own file. A project's file can't give an input a `command`, set `module` or `env` (PKCS#11), set a Certum `endpoint` or an Azure `endpoint` other than `https://REGION.codesigning.azure.net`, or use placeholders in `description`, `url`, `trusted_comment` and `timestamp.urls`. A file it names in `cert`, `public_key` or a key file's `key` must be either a relative path with no placeholders, such as `key = "keys/signer.pfx"` (`..` is fine), or one placeholder and nothing else, such as `key = "${env.DEV_KEY}"`, whose value is used as given and may be absolute. Anything else, such as `C:\keys\signer.pfx`, `\\host\share\signer.pfx` or `keys/${env.KEY_NAME}`, is refused on every system, because Windows opens a network path by logging in to its host, and a placeholder inside the path would go there too. That way a repository, or a pull request to one, can't make endorse run a program or load code, send a credential to a server it chooses, or write an environment variable into a signature or a timestamp request, even in a CI job that holds the signing secrets. A project's file that sets one of these is an error, even when your own file sets it too. Your own file can set anything.

## Several profiles in one run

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
