# The agent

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

The first `endorse sign` with the profile starts an agent if none is running. Finding it empty, that run gathers the profile's inputs (at its terminal, or from the environment or `--input`) and hands them to the agent, which opens the key and keeps it; this is the only login. Later runs send what's to be signed (the signature's attributes, which hold the file's hash, or for Minisign the hash itself; never the file) to the agent and get signatures back, each checked against the certificate, or Minisign's public key, as usual. Several runs are served at once. Runs that arrive while it's logging in wait, and don't log in themselves.

The agent rebuilds what it is sent with endorse's own code and refuses anything that differs. For Authenticode, that means it signs only what endorse builds, so another program that can reach its socket can't have it sign arbitrary bytes. For Minisign it doesn't go so far: a Minisign signature of a file is made over the file's 64-byte hash, and the agent can't tell a hash from any other 64 bytes, so it signs any 64-byte value. Whoever can reach the socket can therefore sign any file with a Minisign key the agent holds ([Minisign](minisign.md) says what follows from that).

`endorse agent start` logs in through the agent ahead of time, which suits tools that hide prompts, such as Velopack: run it at a terminal before the build. The agent stops on `endorse agent stop` or after 15 minutes with nothing to do (`agent start --idle 30s`, `2h`, …; an agent `sign` starts uses 15 minutes). When a Certum or Azure login ends, the agent holds nothing again and the next run logs in through it. Nothing is written to disk.

It listens on a Unix socket in a folder only you can open: `$XDG_RUNTIME_DIR/endorse` or `~/.cache/endorse/agents` on Linux, `$TMPDIR` on macOS, `%LOCALAPPDATA%\endorse\agents` on Windows (10 version 1803 or later), or `ENDORSE_AGENT_DIR`. On Linux and macOS endorse makes the folder private itself. On Windows the default folder is one only you can open, being in your own profile, but endorse doesn't change a folder's permissions there, so a folder you name in `ENDORSE_AGENT_DIR` must be one only you can open. Socket paths are limited to 107 characters, so keep that folder short. There's one agent per configuration file and profile.

A run keeps its connection to the agent while it signs. The agent serves up to 32 connections at once and closes any more at once. A request must arrive whole within two minutes of its first byte, and a connection that sends nothing for two minutes is closed.
